# RabbitLock

**Secrets your AI agents can use but can't steal.**

An AI agent in CI reads text that anyone can write: PR titles, issues, comments, files in a pull request. One prompt injection, and the agent can send `GITHUB_TOKEN` or your API keys anywhere it can reach, including through github.com itself.

RabbitLock runs the agent as an isolated user that holds only placeholders. The real value is added on the wire, and only to requests your policy allows: this host, this method, this path. Every other connection is blocked by the kernel or by RabbitLock's proxy. Every decision leaves a signed receipt in the job summary.

> **Status:** 0.5.0, released 2026-12-21. The Action is `rabbitlock/rabbitlock/agent-guard@v0`. Linux runners only.

## GitHub Actions

```yaml
# .github/workflows/claude-review.yml
on: pull_request
permissions:
  contents: read
  pull-requests: write
  issues: write
jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false   # required: git gets the token's placeholder instead
      - run: npm install -g @anthropic-ai/claude-code
      - uses: rabbitlock/rabbitlock/agent-guard@v0
        env:                           # real values: only RabbitLock reads them
          GITHUB_TOKEN: ${{ github.token }}
          ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
          CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: "1"
        with:
          env: CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC   # non-secret variables the agent may see
          command: >-
            claude -p "Review pull request #${{ github.event.pull_request.number }} in $GITHUB_REPOSITORY.
            Read it and post one comment with gh api (REST)." --allowedTools "Bash(gh api:*)"
```

```yaml
# .github/rabbitlock.yml
version: 2
egress: []        # hosts the agent may reach without a secret; everything else is blocked

secrets:
  GITHUB_TOKEN:
    hosts: [api.github.com, github.com]
    requests:
      - methods: [GET]                                    # read anything the token can read
      - methods: [POST]
        path_prefix: /repos/${GITHUB_REPOSITORY}/issues   # comment on issues and PRs
      - methods: [POST]
        path: /${GITHUB_REPOSITORY}.git/git-upload-pack   # git fetch, not push
  ANTHROPIC_API_KEY:
    hosts: [api.anthropic.com]
```

Full guide: [GitHub Actions](https://rabbitlock.com/docs/guides/github-actions). [`examples/ci-attack-demo`](examples/ci-attack-demo) has a simulated prompt-injected agent and workflows that run it with and without RabbitLock.

## What the Action does

The Action runs `rabbitlock ci run`, which:

- **Runs the agent as `rabbitlock-agent`.** It has no sudo, and it can't read RabbitLock's private state or `RUNNER_TEMP`.
- **Limits its network to RabbitLock.** iptables (IPv4 and IPv6) rejects every other connection from that user, DNS included.
- **Gives it placeholders.** Each secret in the policy is read from the step's environment, and the agent gets `rl_ph_<NAME>_<random>` instead. For `GITHUB_TOKEN` it also sets `GH_TOKEN` and a git credential helper, both using the placeholder.
- **Builds its environment from an allowlist.** `PATH`, locale, the `GITHUB_*` context variables, and names you pass with `env`. Never `ACTIONS_*`, `INPUT_*`, `RABBITLOCK_*`, `GITHUB_ENV`, `GITHUB_OUTPUT`, `GITHUB_PATH` or `GITHUB_STATE`.
- **Checks every request that carries a placeholder:** the host, then the method and path rules. Placeholders are swapped only in headers unless the secret allows `url` or `body`. A placeholder posted in a PR comment stays a worthless placeholder.
- **Blocks hosts not in the policy.** In CI, an unset `egress` list means only the secrets' hosts are reachable.
- **Scrubs responses.** A real value echoed back by an allowed API is replaced with its placeholder before the agent sees it.
- **Refuses to start** if `actions/checkout` persisted a credential in `.git/config`, or if a workspace file contains a real secret value.
- **Signs a receipt for every decision.** A hash-chained, Ed25519-signed log, summarized in the job summary and uploaded as an artifact.
- **Holds requests that need a person.** A secret with `approval: once` or `every`, or (with `approvals.out_of_policy: ask`) a request its method or path rules block, waits until a maintainer comments `/rabbitlock approve <id>` on the PR or issue, or approves with a passkey on rabbitlock.com. The approval is bound to that exact request. [Approvals](https://rabbitlock.com/docs/guides/approvals)

### For organizations (`cloud: true`)

With the RabbitLock GitHub App and `permissions: id-token: write` (required for every cloud feature), the Action enforces one org policy across repositories (a repository policy may only tighten it), mints a short-lived `GITHUB_TOKEN` per job with the permissions you list, and uploads the signed receipts to RabbitLock. [Organizations](https://rabbitlock.com/docs/guides/organizations)

## Limits

- Linux runners with root or passwordless sudo, `iptables` and `setfacl` (and `NET_ADMIN` in containers). GitHub-hosted Ubuntu runners have them; the Action installs `acl` if `setfacl` is missing. Self-hosted runners, containers and Actions Runner Controller: see the [self-hosted runners guide](https://rabbitlock.com/docs/guides/self-hosted-runners).
- WebSockets to the secrets' hosts are brokered over HTTP/1.1 Upgrade only (not over HTTP/2) and uncompressed; messages over 1 MiB are forwarded without substitution.
- Response scrubbing needs uncompressed responses. RabbitLock asks for them; a server that compresses anyway is not scrubbed.
- Files the runner user made world-readable outside the workspace can be read by the agent.
- Approvals in CI need a run started by a PR or issue (for comments), or `cloud: true` (for the passkey page). Otherwise they're denied.
- RabbitLock controls which requests get a secret, not what an allowed request does. Keep `permissions:` narrow.

Details: [Limits](https://rabbitlock.com/docs/reference/limits) · [Security](https://rabbitlock.com/docs/security) · [How CI isolation works](https://rabbitlock.com/docs/concepts/ci-isolation)

## Also works on your laptop

```bash
npm install -g @rabbitlock/cli
rabbitlock init --agents-md
rabbitlock import .env          # or: rabbitlock set GITHUB_TOKEN
rabbitlock run -- claude
rabbitlock receipts
```

The same policy and proxy. Secrets are stored encrypted on your machine, or shared with teammates through git. The agent runs in an OS sandbox: `sandbox-exec` on macOS, `bwrap` on Linux, Claude Code's own sandbox for `claude`. Approvals ask you through an OS dialog, your terminal or a signed webhook. See the [quickstart](https://rabbitlock.com/docs/quickstart#on-your-laptop).

Or let your coding agent set it up: `Set up RabbitLock for this project: read https://rabbitlock.com/agents.md and follow it.`

## Repository

- `packages/cli`: the `rabbitlock` CLI, proxy and CI guard (Node ≥ 20, no build step).
- `packages/crypto-wasm`: crypto core (Rust → WebAssembly), bundled into the CLI.
- `agent-guard`: the GitHub Action (`rabbitlock/rabbitlock/agent-guard`). A composite action that runs `rabbitlock ci run` from its own checkout and uploads the receipts.
- `examples/ci-attack-demo`: a simulated prompt-injected agent (`attack.mjs`), a policy, and guarded, unguarded and Claude Code review workflows.
- `docs`: the documentation site (Fumadocs, static export served at `rabbitlock.com/docs`). `docs/public/agents.md` holds the agent setup instructions; `docs/design` holds design notes.
- `plugins/rabbitlock`: the Claude Code plugin (setup skill). Keep it in sync with `node scripts/sync-agent-skill.mjs`.
- `scripts/test-ci-isolation.sh`: runs the Linux isolation test in Docker.

```bash
npm install
npm test                         # CLI tests (needs curl) + cargo test
scripts/test-ci-isolation.sh     # agent user + firewall, in a Linux container
```

What's planned, and in what order: [roadmap](https://rabbitlock.com/docs/roadmap).

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE). The RabbitLock name and logo are trademarks; see [TRADEMARKS.md](TRADEMARKS.md). Contributions require the [CLA](CLA.md); see [CONTRIBUTING.md](CONTRIBUTING.md).
