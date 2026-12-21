# CI approvals and cloud features (`ci run`)

Implementation: `packages/cli/src/ci-approvals.mjs` (gate, channel choice, summary), `src/github-approvals.mjs` (PR/issue comment channel), `src/cloud.mjs` (cloud API client and passkey channel), `src/ci-cloud.mjs` (org policy, minted token, receipt upload), `policyWithin` and the `approvals` / org-only keys in `src/policy.mjs`, and an `approveOutOfPolicy` option plus an on-demand body reader in `src/proxy.mjs`. The cloud API is specified in `cloud-api.md`. Tests: `test/ci-approvals.test.mjs`, `test/cloud.test.mjs`, `test/policy-within.test.mjs`, against local fakes of the GitHub REST API (`test/cloud-helpers.mjs`), rabbitlock.com and the Actions OIDC endpoint.

## What can be asked

The proxy decides first, exactly as before: plain HTTP, a host outside the secret's `hosts`, a request authority that doesn't match the tunnel, a placeholder in the path of a path-scoped secret, and egress to an unlisted host are denied and never reach the gate. Two kinds of request reach it:

1. `approval: once|every` secrets on requests the rules allow (`reason: approval_required`).
2. With `approvals.out_of_policy: ask` and a channel: requests whose `requests` rules block every blocked secret that would be injected (`reason: out_of_policy`). `startProxy({ approveOutOfPolicy })` passes them to the gate as `outOfPolicy` instead of answering `403 blocked_request`. Without the option the proxy behaves as before.

## Binding

Each question is bound to `{ secret, method, host, port, path, bodySha256 }`. The proxy passes `body()`, which buffers the request body (up to `MAX_BODY_BYTES`, 1 MiB) if it hasn't been already and returns it, so the hash covers the bytes that are forwarded. A larger body is denied (`body_too_large`). An empty body binds as `null`. The cloud request omits `port` (the contract has none); the local binding keeps it.

Reuse: a grant is kept for an identical binding for the rest of the run unless the secret has `approval: every`. That covers `once`, and out-of-policy grants for `never` secrets.

The gate serializes questions (one at a time), stops asking after 20 per run (`too_many_approvals`), and bounds each with the timeout (`approvals.timeout`, default 10 minutes). An approval that arrives after the timeout or after the agent dropped the connection is a deny. The channel gets 5 seconds after the deadline to record the outcome (edit its comment).

## Channels

**`github-comment`** (default when `GITHUB_EVENT_PATH` has `pull_request.number` or `issue.number`). Token: `RABBITLOCK_GITHUB_TOKEN` (the Action's `github-token` input, default `github.token`), else the step's `GITHUB_TOKEN`, else the minted one. The agent never gets it: `RABBITLOCK_*` is never passed and the agent can't read the guard's environment.

- Posts `POST /repos/{r}/issues/{n}/comments` with the request (code spans with backticks, control characters and pipes neutralized, so the agent-controlled path can't add a command line, a mention or table cells) and a random id `rl-<8 hex>`.
- Polls `GET /repos/{r}/issues/{n}/comments?since=<post time − 60 s>` every 5 s, ×1.5 up to 30 s, honouring `retry-after` and `x-ratelimit-remaining: 0` / `x-ratelimit-reset`. Only comments with a larger id than the guard's are read; each (id, updated_at) once.
- A command `/rabbitlock approve|deny <id>` (its own line) counts if the author is not a bot (`type: Bot` or `[bot]` login), not excluded, and has `admin`, `maintain` or `write` (`GET /repos/{r}/collaborators/{login}/permission`, `permission` or `role_name`). With org `approvers`, the author must also be a listed user, a member of a listed team or a CODEOWNERS team (`GET /orgs/{org}/teams/{slug}/memberships/{login}`, active), or a CODEOWNERS user. CODEOWNERS is read when the guard starts, before the agent can edit the workspace.
- Excluded: on a fork PR (head repo differs from base, or is gone; for `issue_comment` events the PR is fetched, and a failed fetch counts as a fork), the PR author, `GITHUB_ACTOR` and `GITHUB_TRIGGERING_ACTOR`. Always: the owner of every token the agent can send to the GitHub API (`GITHUB_TOKEN`, and secrets whose hosts match the API host), found with `GET /user` using that token. 401/403 (installation tokens) adds nothing; any other failure denies (`approver_check_failed`), because the agent could otherwise approve its own request through the API.
- A comment with both commands from the same approver is a deny. The guard edits its comment with the outcome.
- Posting fails: deny with `comment_failed` and the HTTP status and message in `detail`; the log names the missing permission.

**`rabbitlock`** (needs `--cloud`; never a default). `POST /approvals` with the request, reason and the remaining time as `expires_in`; prints the URL as a `::notice` and lists it in the summary; polls `GET /approvals/{id}` every 3 s, ×1.5 up to 15 s. Only `approved` with an approver grants. The receipt stores the approver, the approval id and URL, `decided_at` and the WebAuthn assertion as returned. The CLI does not verify the assertion; it has no passkey public key. rabbitlock.com verifies it, and the receipt preserves it for audit.

## Cloud (`--cloud`)

- **OIDC:** `ACTIONS_ID_TOKEN_REQUEST_URL` with `audience=rabbitlock`, `Authorization: bearer ACTIONS_ID_TOKEN_REQUEST_TOKEN`. Cached until 60 s before its `exp`. Missing variables stop the run with the `id-token: write` hint.
- **Base URL:** `RABBITLOCK_CLOUD_URL`, default `https://rabbitlock.com/api/v1`; HTTPS, or HTTP on loopback for tests. Redirects are refused. GETs retry 3 times on network errors, 5xx and 429; POSTs don't (no duplicate approvals or runs).
- **Policy:** `GET /policy` first. Repository file (the `--policy` path, default `.github/rabbitlock.yml`) present: it must satisfy `policyWithin(org, repo)` or the run stops listing every violation; the enforced policy is the repository's, with the org's `approvals` when the repository has none, and the org's `approvers`. Absent: the org policy. No org policy: the repository policy.
- **Minted token:** `--github-token-permissions` → `POST /token`; requires `GITHUB_TOKEN` in the policy; the token becomes `GITHUB_TOKEN`'s real value (the step's value, if any, is ignored and is also kept out of the agent's environment). `::add-mask::` is written before anything else can print it; receipts redact it like any value. The summary states permissions and expiry.
- **Upload:** after the receipt check, `POST /runs` with `GITHUB_JOB`, the raw 32-byte Ed25519 public key (base64), the checkpoint JSON (as stored under `RABBITLOCK_HOME/receipt-checkpoints`) and the receipts file. Receipts over 4 MB, or any error: a `::warning` and a summary line; the exit code is the agent's.

## `policyWithin(org, repo)`

Per `cloud-api.md`: every repo secret exists in the org; each repo host is covered by an org host pattern (`*.a.com` covers `x.a.com` and `*.x.a.com`); when the org secret has `requests`, the repo secret must have them and each (rule, method) pair must be covered by one org rule (methods: org has none, or lists it; paths: org has none, or the same `path`, or the repo `path`/`path_prefix` equals the org `path_prefix` or is below it at a `/` boundary); `inject` ⊆; `approval` rank not lower (never < once < every); repo `egress` covered by org `egress` when the org sets it (an unset repo `egress` means none in CI). Addition beyond the contract: `approvals.out_of_policy: ask` in the repo needs the org policy to say `ask`, because asking about out-of-policy requests widens what can happen.

## Not verified here

Everything above is tested against local fakes. Not exercised: the real GitHub REST API (permission and membership responses, rate-limit headers, comment pagination beyond one page in tests), the real Actions OIDC endpoint, and rabbitlock.com.
