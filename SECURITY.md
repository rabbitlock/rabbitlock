# Security policy

## Reporting a vulnerability

Email **security@rabbitlock.com**. Please don't open a public issue for security problems. Include steps to reproduce and the version or commit. We aim to acknowledge reports within 3 business days.

## Threat model in brief

RabbitLock is designed against an AI agent that has been prompt-injected and can run any command: in CI (`rabbitlock ci run`, the agent guard Action) or on a developer's machine (`rabbitlock run`). Full threat model: [rabbitlock.com/docs/security](https://rabbitlock.com/docs/security). CI design: [docs/design/ci-guard.md](docs/design/ci-guard.md).

| Threat | Status |
| --- | --- |
| Agent prints, logs or pastes the token into its context | Protected: it only has a per-session placeholder |
| Agent sends the token to an attacker host | Protected: real values go only to that secret's allowed hosts; in CI, other hosts are blocked |
| Agent posts the placeholder through an allowed host (a PR comment) | Protected: placeholders are swapped only in headers unless the secret allows `url` or `body` |
| Agent uses the token for a request the policy doesn't allow | Protected: per-secret method and path rules |
| Allowed API echoes the token in a response | Protected for uncompressed responses: real values are replaced with placeholders |
| CI: agent reads the token from other processes, `.git/config` or the workspace | Protected: separate user; persisted checkout credentials and workspace copies stop the run |
| CI: agent bypasses the proxy (direct TCP, DNS, IPv6) or uses sudo | Protected: iptables owner-match firewall; the agent user has no sudo |
| Token sent over plain HTTP | Protected: never injected over cleartext |
| Spoofed `Host` header redirects an allowed secret | Protected: policy and delivery use the `CONNECT` target |
| Laptop: agent reads the identity key or CA key from disk | Protected by the default sandbox; not with `--sandbox off` or when no sandbox is available (RabbitLock warns) |
| Agent edits the policy or forges receipts | Protected: out of the agent's reach; receipts are hash-chained and signed |
| Tampered encrypted secrets file | Protected: integrity checked on every read |
| Agent misuses a request the policy allows | **Not covered.** Keep rules and token scopes narrow |
| HTTP/2 and WebSocket traffic to a secret's host | Protected: same checks, substitution, scrubbing and receipts as HTTP/1.1; WebSocket messages are inspected in both directions |

Every "Protected" row is covered by tests in `packages/cli/test/`. The CI rows are also exercised by `examples/ci-attack-demo/attack.mjs` under the Action.
