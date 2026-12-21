# CI guard design (`rabbitlock ci run`)

Implementation: `packages/cli/src/ci.mjs`, the `ci` command in `packages/cli/bin/rabbitlock.mjs`, and the composite Action in `agent-guard/action.yml`. Tests: `packages/cli/test/ci.test.mjs` (unit and an unisolated end-to-end run) and `packages/cli/test/ci-isolation.test.mjs` (real user and firewall; Linux, `RABBITLOCK_TEST_ISOLATION=1`, run in CI and by `scripts/test-ci-isolation.sh` in Docker). Acceptance: `examples/ci-attack-demo/attack.mjs` under the Action in the `agent-guard` job of `.github/workflows/ci.yml`. User documentation: `docs/content/docs/guides/github-actions.mdx` and `docs/content/docs/concepts/ci-isolation.mdx`.

## Goal

An AI agent on a CI runner can use the secrets the policy allows, for the requests the policy allows, and can't obtain a real value or send one anywhere else, even if it is fully controlled by an attacker through prompt injection.

## Threat model

**Adversary:** the agent process and everything it starts. It runs arbitrary commands, reads anything its user can read, and makes arbitrary network requests. Its instructions come from attacker-controlled text (PR titles and bodies, issues, comments, files in the PR, tool output).

**Assets:** the values of the secrets named in the policy (including `GITHUB_TOKEN`); the runner's own tokens (`ACTIONS_RUNTIME_TOKEN`, `ACTIONS_ID_TOKEN_REQUEST_TOKEN` and friends); the step-command files that affect later steps (`GITHUB_ENV`, `GITHUB_PATH`, `GITHUB_OUTPUT`, `GITHUB_STATE`); the receipts.

**Trusted:** the runner image, the kernel, root, the runner user and its processes, the workflow file, the steps before the guard step, RabbitLock's own code and dependencies, and the upstream hosts allowed by the policy (for what they do with requests the policy allows).

**Out of scope:** misuse of requests the policy allows; a malicious upstream on an allowed host; kernel or sudo vulnerabilities; side channels; earlier steps that leak secrets themselves.

### Exfiltration paths and controls

| Path | Control |
| --- | --- |
| Read the secret from the environment | Allowlisted environment with placeholders (`buildCiEnv`); any variable whose value equals a real value is dropped |
| Read `/proc/<pid>/environ` or memory of RabbitLock or the runner | Separate uid, no ptrace rights over other users' processes |
| Read `.git/config` credentials from `actions/checkout` | `persistedGitCredentials` refuses `extraheader` and `includeIf` entries; git gets a credential helper that returns the placeholder |
| Read a real value written into the workspace | `findExposedValues` scans before start and refuses |
| Read RabbitLock's CA key or receipt checkpoint, or the runner's temp files | Private `0700` directory; ACL `u:rabbitlock-agent:---` on it, on `RUNNER_TEMP` and on the receipts directory |
| sudo, or a privileged group (docker, lxd, adm…) | `ensureAgentUser` refuses a user with sudo rights or in a privileged group; runs the agent with `sudo -n -u` / `runuser` and `env -i` |
| Direct TCP/UDP, DNS, IPv6, other local services | iptables owner match: only TCP to `127.0.0.1:<proxy port>` on `lo`; everything else, and all IPv6, is rejected |
| Send the secret to another host through the proxy | Placeholder only; the proxy injects only for the secret's hosts and rejects non-policy hosts (`blocked_egress`) |
| Use the secret for an unintended request on an allowed host | `requests` method and path rules (`blocked_request`) |
| Post the placeholder in a body or URL to an allowed host so the proxy publishes the value | `inject` defaults to `[header]`; bodies and URLs are substituted only when a secret opts in |
| Make an allowed API echo the value back | Response scrubbing (`scrubbed_response`), over HTTP/1.1 and HTTP/2 and in WebSocket messages; the proxy asks for `accept-encoding: identity` and strips the WebSocket compression offer |
| Write `GITHUB_ENV` / `GITHUB_PATH` to affect later steps, or read runner tokens | Never passed (`isForbiddenEnv`), and their directory (`RUNNER_TEMP`) is denied |
| Edit receipts to hide attempts | Receipts are outside the agent's reach, hash-chained and signed with a per-run key |

## Sequence

1. **Policy:** `--policy`, else `.github/rabbitlock.yml`, else the nearest `rabbitlock.agent.yaml`. `${GITHUB_REPOSITORY}` is substituted in the text before parsing, after checking that the variable is `owner/repo`.
2. **Preconditions** (`--isolation user`): Linux; uid 0 or `sudo -n true` succeeds; `iptables`, `ip6tables`, `setfacl`, `useradd` on `PATH`. `--env` names must be valid and not forbidden.
3. **Secrets:** each policy name must be set and non-empty in `ci run`'s environment.
4. **Workspace checks:** persisted checkout credentials; workspace files (skipping `node_modules` and `.git` except `.git/config`, files over 2 MiB, after 20,000 files) containing any real value of 6 or more characters. The error names files and secrets, never values.
5. **Private state:** `mkdtemp` under `RUNNER_TEMP` (else the OS temp directory), mode `0700`. `RABBITLOCK_HOME` points inside it. Receipts default to it.
6. **Shared state:** a world-readable `mkdtemp` in the OS temp directory with the CA certificate, the CA bundle and a copy of `GITHUB_EVENT_PATH`.
7. **Keys:** a random 32-byte seed per run. It derives the CA (as on a laptop) and the receipt signing key (`rabbitlock receipt signing v1`). The public signing key is printed in the summary.
8. **Proxy:** `startProxy` with `egress: policy.egress ?? []`, the CI approval gate (`src/ci-approvals.mjs`: a PR/issue comment or the passkey page, else deny with `no_approver_in_ci`), and `approveOutOfPolicy` when `approvals.out_of_policy: ask` and a channel exists. See `ci-approvals.md`. With `--cloud`, the org policy check, a minted `GITHUB_TOKEN` and the receipt upload happen around this sequence (`src/ci-cloud.mjs`).
9. **Agent user:** `useradd --create-home --shell /bin/bash rabbitlock-agent` if missing (or `--user NAME`), then the privilege checks.
10. **Filesystem:** `setfacl` `--x` on every ancestor of the workspace; recursive `rwX` (and default ACLs for both the agent and the runner user) on the workspace; `---` on the private directory, `RUNNER_TEMP` and the receipts directory.
11. **Firewall:** a chain `RL<session prefix>` per run. IPv4: accept `-o lo -d 127.0.0.1 -p tcp --dport <port>`, reject the rest. IPv6: reject all. Jumped to from `OUTPUT` position 1 with `-m owner --uid-owner <uid>`.
12. **Run:** `sudo -n -u <user> -- /usr/bin/env -i <env> CMD ARGS` (or `runuser -u` without sudo), in the workspace, with stdio inherited. `SIGINT` and `SIGTERM` are forwarded.
13. **Teardown** (always): delete the `OUTPUT` jump, flush and delete the chains; close the proxy; `chown -R` the workspace back to the runner user; remove the shared directory.
14. **Report:** verify the receipt chain, filter this session's entries, append the Markdown summary to `GITHUB_STEP_SUMMARY` and print it to standard error. Exit with the agent's exit code.

## Environment

Built from nothing (`env -i`):

- `PASSED_ENV`: `PATH`, locale and terminal variables, `CI`, and the non-secret `GITHUB_*` and `RUNNER_OS`/`RUNNER_ARCH` context variables.
- `--env` names, minus forbidden names (`RABBITLOCK_*`, `ACTIONS_*`, `INPUT_*`, `GITHUB_ENV`, `GITHUB_PATH`, `GITHUB_OUTPUT`, `GITHUB_STATE`, `GITHUB_STEP_SUMMARY`, `GITHUB_EVENT_PATH`, which are an error) and minus policy secret names.
- Any value equal to a real secret value is dropped.
- Placeholders for every policy secret. For `GITHUB_TOKEN`: `GH_TOKEN`, and `GIT_CONFIG_COUNT=2` with an empty `credential.helper` (resetting inherited helpers) followed by a shell helper that prints `username=x-access-token` and `password=$GITHUB_TOKEN`.
- `GITHUB_EVENT_PATH` to the shared copy; `HOME`, `USER`, `LOGNAME` of the agent user; proxy variables with `NO_PROXY` empty; `NODE_USE_ENV_PROXY=1`; CA variables; `RABBITLOCK_ACTIVE`, `RABBITLOCK_SESSION`, `RABBITLOCK_SANDBOX=ci-user`.

## The Action

`agent-guard/action.yml` is a composite action:

1. Fails on non-Linux runners and Node older than 20; installs `acl` with `apt-get` if `setfacl` is missing; runs `npm ci --omit=dev --ignore-scripts` in its own checkout, under `env -i` with only `PATH` and `HOME`.
2. Creates a receipts directory under `RUNNER_TEMP`, converts the `env` input (comma or newline separated) into `--env` flags, and runs `ci run --policy <policy> --isolation <isolation> --receipts <file> -- bash -c "<command>"`. It sets the `exit-code` and `receipts` outputs and exits with the agent's code.
3. Uploads the receipts with `actions/upload-artifact@v4` (`if: always()`), named `rabbitlock-receipts-<job>-<attempt>-<suffix>`, unless `upload-receipts` is not `true`.

The secrets are set by the workflow as the guard step's `env:`; composite actions pass step environment to their steps. The install step would see them too, so it runs `npm ci` under `env -i` with only `PATH` and `HOME`.

## Decisions and trade-offs

- **Unprivileged user plus iptables, not containers or namespaces.** GitHub-hosted runners give passwordless sudo but no guarantee of user namespaces or a container runtime the agent can't control. A separate uid and an owner-match firewall need nothing beyond standard Ubuntu packages, and the agent keeps the runner's toolchain on `PATH`.
- **Refuse, don't repair, persisted credentials.** Rewriting `.git/config` would hide a misconfiguration and race with other steps. The error tells the user the one-line fix.
- **Allowlisted environment.** Blocklists miss new runner variables; an allowlist fails closed.
- **Approvals through authenticated human channels only.** A PR or issue comment from a user with write access (checked through the API with the job's token, which the agent never sees), or a passkey on rabbitlock.com. Without one, deny. See `ci-approvals.md`.
- **Per-run signing key.** There is no durable identity on an ephemeral runner. The key is printed in the summary, which GitHub stores outside the agent's reach. Offline verification of the artifact needs a verify-by-public-key command, which doesn't exist yet.
- **`--isolation none`.** Kept for tests and debugging on machines without root. The summary and standard error warn that the agent can bypass the proxy.

## Known limits

- Linux only; needs root or passwordless sudo, `iptables`, `ip6tables`, `setfacl`, `useradd`.
- Intercepted hosts speak HTTP/1.1 or HTTP/2 (ALPN offers `h2` and `http/1.1` on both sides). WebSockets are brokered over HTTP/1.1 Upgrade only (no RFC 8441), uncompressed; messages over 1 MiB are forwarded without substitution and frames over 16 MiB close the connection. Request trailers are dropped; response trailers pass only HTTP/2 to HTTP/2.
- Scrubbing needs an uncompressed response; values shorter than 6 characters are not scrubbed.
- World-readable files outside the workspace are readable by the agent user. Non-ephemeral self-hosted runners may hold files from earlier jobs.
- The workspace scan is bounded (see step 4).
- Approvals in CI need a PR or issue event (comment channel) or `--cloud` (passkey channel); otherwise they deny.
- Receipts are verified only on the runner.
