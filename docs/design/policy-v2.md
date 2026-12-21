# Policy v2 design

Policies without a version remain version 1. Migration adds `version: 2` while preserving the YAML document and its host, approval, storage, and recipient settings. New projects use version 2.

Every secret has a non-empty host allowlist and an approval mode. Its optional `requests` list further restricts which HTTPS requests may use it. An entry can specify methods, an exact path, or a path prefix. Entries are ORed. Conditions within an entry are ANDed. A path prefix matches at a slash boundary. Paths exclude the query string. Path-scoped requests use an unambiguous subset of HTTP paths and retain their path through substitution.

A secret can override `hosts`, `approval`, and `requests` under `targets.<name>`, or set `enabled: false` to omit it from that target. Each specified property replaces the inherited property. An empty override `requests` list explicitly clears the inherited restriction. The proxy uses the base policy.

Each adapter owns a generated, per-policy configuration beneath RabbitLock's local home. `plan` shows changes, `apply` writes configuration atomically, and `check` reports drift. Native launch requires the current configuration and isolates it from project settings. Native adapters must reject restrictions they cannot enforce. A native launch receipt records configuration and process outcomes. The RabbitLock proxy provides per-use approvals and request receipts.

## Local targets

Both adapters use exact host names and expose placeholders as `RL_NATIVE_<NAME>` inside the sandbox. Both require the policy to resolve to `approval: never` for each included secret.

| Target | Pinned client | Launch | Enforcement |
| --- | --- | --- | --- |
| `claude-code` | 2.1.331 | Non-interactive Claude Code with Bash and customizations disabled | Host-scoped masking, strict network allowlist |
| `codex` | 0.171.0 | Command inside `codex sandbox` with an isolated configuration | One Bearer credential per host over HTTPS on port 443, with an optional method allowlist |

The native client process receives the real credential. Its sandboxed commands use the placeholder. Provider-managed settings and the installed clients are trusted. An upstream response can reveal an echoed credential.

```yaml
version: 2
secrets:
  API_KEY:
    hosts: [api.example.com]
    approval: once
    requests:
      - { methods: [GET], path_prefix: /v1/orders }
    targets:
      claude-code:
        approval: never
        requests: []
      codex:
        approval: never
        requests:
          - { methods: [GET] }
```

These overrides deliberately grant both adapters broader credential use than the base policy. Keep the base rule for the proxy when per-use approval and path constraints are required.

```sh
rabbitlock plan --target codex
rabbitlock apply --target codex
rabbitlock check
rabbitlock run --target codex -- sh -c 'curl -fsS -H "Authorization: Bearer $RL_NATIVE_API_KEY" https://api.example.com/v1/orders'
```

Use `rabbitlock run --target claude-code -- "PROMPT"` after applying the Claude Code configuration. Running `check` without a target checks all previously applied local configurations for this policy. `check` exits with status 1 on drift. The `plan` output omits the prior contents of changed lines because a local edit may have added sensitive data.

## Claude Managed Agents

For a policy with a stable `project` ID, use Anthropic Console access in `ANTHROPIC_API_KEY` and supply an existing vault ID in the same workspace.

```sh
rabbitlock plan --target claude-managed-agents --vault "$VAULT_ID"
rabbitlock apply --target claude-managed-agents --vault "$VAULT_ID"
rabbitlock check --target claude-managed-agents --vault "$VAULT_ID"
```

The adapter creates environment-variable credentials keyed by the policy secret name. It limits substitution to request headers and the policy's hosts. It requires `approval: never` and host-only rules for the secrets included in this target. `plan` and `check` read credential metadata. `apply` sends local credential values to Anthropic when creating credentials or when invoked with `--rotate NAME`. Existing host rules update in place. RabbitLock manages entries tagged with its project ID. If the policy drops an entry, `apply --prune` archives it and Anthropic purges its stored value. Drift checks compare scope and ownership. Credential values are write-only, so checking their equality requires exercising the stored credential. [Vault lifecycle and session behavior](https://platform.claude.com/docs/en/managed-agents/vaults)

Managed Agents has a separate environment egress policy. To prevent connections to an unlisted host, configure the session environment with a limited network policy. The vault controls which hosts receive the real credential. [Managed Agents environments](https://platform.claude.com/docs/en/managed-agents/environments)

The adapter is verified against a mock vault. The opt-in integration test creates a random dummy credential in a disposable vault, changes its host list in place, verifies the stored scope, and archives the dummy credential. Session acceptance also needs a running session with the vault attached to verify that approved hosts receive the credential and disallowed hosts are blocked by egress. The API reference lists `networking` as an update field. [Credential update API](https://platform.claude.com/docs/en/api/http/beta/vaults/credentials/update)

```sh
RABBITLOCK_LIVE_MANAGED_VAULT="$VAULT_ID" node --test --test-name-pattern='^live Anthropic vault' packages/cli/test/claude-managed-agents.test.mjs
```
