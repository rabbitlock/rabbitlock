# @rabbitlock/cli

Secrets your AI agents can use but can't steal.

The agent holds only placeholders. RabbitLock's proxy swaps in the real value on HTTPS requests the policy allows (this host, this method, this path), blocks everything else, and signs a receipt for every decision. It runs AI agents in CI (`rabbitlock ci run`, GitHub Actions first) and on your laptop (`rabbitlock run`).

## In GitHub Actions

Use the Action, which runs `rabbitlock ci run`:

```yaml
- uses: actions/checkout@v4
  with:
    persist-credentials: false      # required
- uses: rabbitlock/rabbitlock/agent-guard@v0
  env:
    GITHUB_TOKEN: ${{ github.token }}
    ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
  with:
    command: claude -p "Triage the new issue with gh api (REST)" --allowedTools "Bash(gh api:*)"
```

```yaml
# .github/rabbitlock.yml
version: 2
egress: []
secrets:
  GITHUB_TOKEN:
    hosts: [api.github.com, github.com]
    requests:
      - methods: [GET]
      - methods: [POST]
        path_prefix: /repos/${GITHUB_REPOSITORY}/issues
  ANTHROPIC_API_KEY:
    hosts: [api.anthropic.com]
```

Or call the CLI directly on a Linux runner:

```bash
rabbitlock ci run [--policy PATH] [--receipts PATH] [--env NAME]... -- CMD [ARGS...]
```

`ci run` reads the secrets from its own environment and runs the agent as the unprivileged user `rabbitlock-agent`, with no sudo. iptables limits that user's network to the proxy. The agent's environment is an allowlist that holds placeholders, `GH_TOKEN` and a git credential helper. Hosts not in the policy are blocked. Real values echoed in responses are replaced with placeholders. Receipts are summarized in `GITHUB_STEP_SUMMARY`. `ci run` needs Linux, root or passwordless sudo, `iptables` (`ip6tables` unless IPv6 is off) and `setfacl`, and `NET_ADMIN` in a container. It refuses checkouts that persisted credentials. `ci run --audit` records what the agent does instead of blocking it, `ci policy --from-receipts` turns that into the tightest policy, `ci init --agent <name>` writes a starting policy and workflow for Claude Code, Codex, Gemini CLI, OpenCode or Aider, and `receipts verify --key --checkpoint` checks a downloaded receipts artifact offline.

Guide: https://rabbitlock.com/docs/guides/github-actions

## On your laptop

```bash
npm install -g @rabbitlock/cli

rabbitlock init --agents-md     # identity, rabbitlock.agent.yaml, AGENTS.md
rabbitlock import .env          # or: echo -n "$TOKEN" | rabbitlock set GITHUB_TOKEN
rabbitlock status               # what's missing, what's next
rabbitlock run -- claude        # the agent sees rl_ph_GITHUB_TOKEN_…
rabbitlock receipts             # what was used, where
```

Secrets are stored encrypted (SOPS format, X25519 + ML-KEM-768), on your machine or shared with teammates through git. The agent runs in an OS sandbox so it can't read RabbitLock's keys or edit the policy. Secrets marked `approval: once` or `every` ask you first, through an OS dialog (default), your terminal (`--approval-channel terminal`) or a signed webhook (`--approval-channel webhook`).

Requires Node.js 20+, on macOS or Linux.

## Policy

```yaml
version: 2
egress: [registry.npmjs.org]        # optional: hosts reachable without a secret
secrets:
  STRIPE_API_KEY:
    hosts: [api.stripe.com]
    approval: once                  # never | once | every
    requests:
      - { methods: [GET], path_prefix: /v1/charges }
    inject: [header]                # where the placeholder is swapped: header (default), url, body
```

**Breaking change in 0.5.0:** placeholders are swapped only in headers by default. Earlier versions also swapped them in URLs and request bodies, so an agent that posted a placeholder in a request body to an allowed host (a PR comment, for example) published the real value. A secret that must go in a JSON body or a URL now needs `inject: [body]` or `inject: [url]`.

`rabbitlock policy migrate` upgrades a version 1 policy to version 2, which adds `requests` rules.

## Receipts

`rabbitlock receipts verify` checks the signed, hash-chained log against its local checkpoint. `rabbitlock receipts export --format jsonl|otlp|ocsf` writes a verified snapshot to stdout for log pipelines and SIEMs.

- Documentation: https://rabbitlock.com/docs
- Source, issues and security policy: https://github.com/rabbitlock/rabbitlock

Licensed under Apache-2.0. "RabbitLock" is a trademark of Rabbitlock Inc.
