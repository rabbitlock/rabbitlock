# RabbitLock cloud API v1 (contract shared by the Action/CLI and rabbitlock.com)

Base URL: `https://rabbitlock.com/api/v1`, overridable with env `RABBITLOCK_CLOUD_URL` (CLI) for tests.
All bodies are JSON. Errors: `{ "error": "<code>", "message": "<human text>" }` with a 4xx/5xx status.

## Authentication (no customer secrets)

Every call from a workflow carries `Authorization: Bearer <GitHub Actions OIDC token>` requested with audience `rabbitlock` (the workflow needs `permissions: id-token: write`). The server verifies it against `https://token.actions.githubusercontent.com/.well-known/jwks` (issuer `https://token.actions.githubusercontent.com`, audience `rabbitlock`, not expired), and takes `repository`, `repository_id`, `repository_owner`, `repository_owner_id`, `run_id`, `run_attempt`, `job_workflow_ref`, `workflow_ref`, `ref`, `sha`, `actor` from its claims. Values the client sends that duplicate claims are ignored. The RabbitLock GitHub App must be installed on `repository_owner` with access to `repository`, else `403 {"error":"app_not_installed"}`.

## Org policy

Stored by the customer, not by RabbitLock: file `rabbitlock/policy.yml` in the org's `.github` repository (read by the server with the App's installation token; the App requests `contents: read` there). Format: a RabbitLock policy (version 2) plus optional top-level keys:

```yaml
version: 2
egress: [registry.npmjs.org]
secrets:
  GITHUB_TOKEN: { hosts: [api.github.com, github.com], requests: [...] }
  ANTHROPIC_API_KEY: { hosts: [api.anthropic.com] }
github_token:                 # ceiling for short-lived tokens minted per job
  permissions: { contents: read, pull_requests: write, issues: write }
approvers:                    # who may approve a blocked request
  codeowners: true            # code owners of the repo (CODEOWNERS paths matched against changed files is NOT required; any listed owner)
  teams: [platform-security]  # team slugs in the org
  users: [octocat]
required: true                # the dashboard flags agent workflows that don't use the guard
```

Repository policy (`.github/rabbitlock.yml`) may only tighten the org policy. The CLI enforces this with `policyWithin(org, repo)`: every repo secret must exist in the org policy; its hosts ⊆ org hosts; if the org rule has `requests`, every repo request must be covered by an org request (method ∈ org methods or org has no method limit; path equal or under an org path/path_prefix); repo `inject` ⊆ org `inject`; repo `egress` ⊆ org `egress` (when org egress is set); repo `approval` may not be weaker (never < once < every). Violations are listed and the run fails. With no repo policy, the org policy is used.

### GET /policy
200 `{ "policy": "<yaml text>" | null, "source": "<owner>/.github/rabbitlock/policy.yml" | null, "approval_url_base": "https://rabbitlock.com/approve" }`

## Short-lived GitHub token

### POST /token
Body: `{ "permissions": { "contents": "read", "pull_requests": "write" } }` (GitHub App permission names). Server checks each requested permission ≤ the org policy's `github_token.permissions` ceiling (read < write; absent ceiling ⇒ `contents: read, metadata: read` only), then mints an installation token restricted to `repository_ids: [repository_id]` and those permissions.
200 `{ "token": "ghs_…", "expires_at": "<ISO8601>", "permissions": {…} }`. 403 `{"error":"permission_exceeds_policy","message":…}`.
The Action passes the token to the guard as the GITHUB_TOKEN secret value; the agent still sees only a placeholder. The server never stores the token.

## Approvals (passkey page)

### POST /approvals
Body: `{ "request": { "secret": "GITHUB_TOKEN", "method": "DELETE", "host": "api.github.com", "path": "/repos/o/r/git/refs/heads/x", "body_sha256": "<hex>|null" }, "reason": "out_of_policy|approval_required", "expires_in": 600 }`
201 `{ "id": "apr_<random>", "url": "https://rabbitlock.com/approve/apr_…", "expires_at": "<ISO8601>" }`
The server stores the request bound to the OIDC claims (repository, run_id, run_attempt, workflow_ref).

### GET /approvals/{id}
OIDC-authenticated; only the same repository + run_id may poll.
200 `{ "id", "status": "pending|approved|denied|expired", "approver": { "login", "id" } | null, "decided_at": "<ISO8601>" | null, "assertion": { "credential_id", "client_data_json", "authenticator_data", "signature" } | null }`
The CLI treats anything but `approved` as deny, and records approver + assertion in the receipt.

### Page /approve/{id}
Approver signs in with GitHub (App user OAuth), the server checks they are allowed (org policy `approvers`, falling back to repo write permission via `GET /repos/{r}/collaborators/{login}/permission`), shows the exact request and the run link, and the decision is confirmed with a WebAuthn passkey assertion whose challenge is `sha256(id || method || host || path || body_sha256 || decision)`. First use registers a passkey for that GitHub user.

## Receipts

### POST /runs
Body: `{ "job": "<GITHUB_JOB>", "public_key": "<base64 raw Ed25519 public key>", "checkpoint": { … as written by the CLI }, "receipts": "<JSONL text>" }` (receipts at most 4 MB, so the request stays under the host's 4.5 MB body limit).
Server verifies the hash chain and signatures (same algorithm as packages/cli/src/receipts.mjs) and stores the run with `verified: true|false`.
201 `{ "id": "run_<random>", "url": "https://rabbitlock.com/app/<owner>/runs/<id>", "verified": true }`

## GitHub comment approvals (no cloud needed)

Not a cloud endpoint: the guard itself posts a comment on the PR or issue that triggered the run, using the real job token (needs `pull-requests: write` or `issues: write`), with the exact request and an id, then polls comments for `/rabbitlock approve <id>` or `/rabbitlock deny <id>` from a user whose permission (`GET /repos/{r}/collaborators/{login}/permission`) is `admin` or `write` (or `maintain`), excluding the comment author `github-actions[bot]` and the run's actor when the event came from a fork. Timeout ⇒ deny.
