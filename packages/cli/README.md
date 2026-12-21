# @rabbitlock/cli

One credential policy for every coding agent: where each API key may go, which uses need your approval, and a receipt of every use. The agent only ever holds placeholders.

`rabbitlock run -- <agent>` starts your agent with placeholders instead of real credentials. A local proxy swaps in the real value only on outbound requests to the hosts you allow, asks you first for secrets you mark as sensitive, and records a receipt of every use (never the value). The agent is sandboxed so it can't read RabbitLock's own key files.

```bash
npm install -g @rabbitlock/cli

rabbitlock init --agents-md                      # identity, rabbitlock.agent.yaml, AGENTS.md
rabbitlock import .env                           # or: echo -n "$TOKEN" | rabbitlock set GITHUB_TOKEN
rabbitlock status                                # what's missing, what's next
rabbitlock run -- claude                         # agent sees rl_ph_GITHUB_TOKEN_…
rabbitlock receipts                              # what was used, where

# A password the agent will use to create an admin account, shown once to you only:
rabbitlock set ADMIN_PASSWORD --generate --reveal
```

Requires Node.js 20+, on macOS or Linux.

Or let your agent set it up: "Set up RabbitLock for this project: read https://rabbitlock.com/agents.md and follow it."

## Policy v2 and native targets

Run `rabbitlock policy migrate` to upgrade an existing policy. Version 2 adds request rules with `methods`, `path`, and `path_prefix`, plus per-target overrides under each secret's `targets` field. The RabbitLock proxy enforces the base policy and provides per-use approvals and receipts.

Use `rabbitlock plan --target TARGET` to preview native configuration changes, `rabbitlock apply --target TARGET` to write them, and `rabbitlock check` to check previously applied targets for drift. Native launches record configuration and process receipts.

- Claude Code 2.1.331 runs as `rabbitlock run --target claude-code -- "PROMPT"` with sandboxed Bash. It supports exact host rules.
- Codex CLI 0.171.0 runs a command as `rabbitlock run --target codex -- CMD [ARGS...]`. It supports one HTTPS Bearer credential per exact host and optional method rules.

Native targets expose credentials to sandboxed commands as placeholders named `RL_NATIVE_<NAME>`. Each launch requires a current configuration. Use `rabbitlock run -- CMD` when the policy requires approval or path restrictions.

## Local approvals

Brokered runs use the OS dialog by default. For non-interactive commands, use `rabbitlock run --approval-channel terminal -- CMD` to answer in the operator's terminal. Terminal approvals require an OS sandbox. Use the dialog for Claude Code. Each approval prompt defaults to deny and expires after 120 seconds. Set `--approval-timeout SECONDS` to change the deadline. Signed receipts record the outcome, channel, and local operator UID when a person responds.

For a verified remote decision, use `rabbitlock run --approval-channel webhook -- CMD` with `RABBITLOCK_APPROVAL_WEBHOOK_URL` and `RABBITLOCK_APPROVAL_WEBHOOK_PUBLIC_KEY`. Share the output of `rabbitlock key approval` with the receiver so it can authenticate RabbitLock's requests.

`rabbitlock approvals slack serve` runs a Slack receiver on loopback behind an HTTPS reverse proxy. Configure the Slack app, approval conversation, approver allowlist, and relay keys before starting it. Signed receipts identify Slack operators by workspace and user ID.

The Claude Managed Agents beta adapter supports `plan`, `apply`, and `check` with `--target claude-managed-agents --vault ID` and an Anthropic Console API key in `ANTHROPIC_API_KEY`. It manages header substitution and exact host or wildcard scopes in the vault. Creating a vault credential or running `apply --rotate NAME` uploads the selected local credential value to Anthropic. Managed Agents live verification is pending.

## Signed receipts

`rabbitlock receipts verify` checks the signed log against its checkpoint in the local RabbitLock home without unlocking the identity. Existing unsigned receipts remain readable and are identified as legacy entries. `apply` and `check` unlock the identity to sign their audit receipts.

`rabbitlock receipts export --format jsonl|otlp|ocsf` writes a verified snapshot to stdout. `rabbitlock receipts ingest --source codex|docker-sbx|cursor|daytona FILE` imports supported platform audit exports. Imported records capture the platform's reported policy decision or administrative action.

- Documentation: https://rabbitlock.com/docs
- Source, issues and security policy: https://github.com/rabbitlock/rabbitlock

Licensed under Apache-2.0. "RabbitLock" is a trademark of Rabbitlock Inc.
