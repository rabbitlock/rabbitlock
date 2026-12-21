# Policy v2 design

Policies without a version remain version 1. Migration (`rabbitlock policy migrate`) adds `version: 2` while preserving the YAML document, its comments, and its host, approval, storage, and recipient settings. New projects use version 2. User documentation: `docs/content/docs/reference/policy.mdx`.

## Request rules

Every secret has a non-empty host allowlist and an approval mode. In version 2, its optional `requests` list further restricts which HTTPS requests may use it. An entry can specify methods, an exact path, or a path prefix. Entries are ORed. Conditions within an entry are ANDed. A path prefix matches at a slash boundary. Paths exclude the query string.

Path-scoped rules use an unambiguous subset of HTTP paths: absolute, unencoded, only `[A-Za-z0-9_~.-]` segments, no dot or empty segments. A request whose path is outside that subset never matches a path rule. A request whose path contains any placeholder is blocked for a path-scoped secret, so a placeholder can't be used to construct a path that matches after substitution. Version 2 also requires the `Host` header to be the single, well-formed authority of the CONNECT tunnel, and the request target to be in origin form.

```yaml
version: 2
secrets:
  GITHUB_TOKEN:
    hosts: [api.github.com, github.com]
    requests:
      - methods: [GET]
      - { methods: [POST], path_prefix: /repos/o/r/issues }
      - { methods: [POST], path: /o/r.git/git-upload-pack }
```

## Injection locations (`inject`)

Each secret lists where its placeholder may be replaced with the real value: `header`, `url`, `body`. The default is `[header]`. Header substitution includes the decoded credential of `Authorization: Basic`, which is how git sends tokens over HTTPS. URL substitution percent-encodes the value. Body substitution applies to JSON (`application/json`, `*+json`), form, and `text/*` bodies of at most 1 MiB without a content encoding, and escapes the value for the format.

The proxy detects placeholders in all three locations. Every detected secret is checked against hosts, request rules and approval, whether or not it will be substituted. Only secrets whose `inject` allows the location are substituted there. Others are forwarded as placeholders and listed as `passthrough` on the `injected` receipt.

Rationale: before 0.5.0 all three locations were substituted for every secret. An agent that can write to an allowed host (a PR comment through api.github.com, an issue, a log) could then publish the real value by sending its placeholder in a body. Headers are where credentials normally travel and are rarely echoed into stored content, so they are the only default. Flows that need a credential in a body or URL (account provisioning, APIs that take keys in a query string) opt in per secret.

## Egress (`egress`)

A top-level list of host patterns that non-secret traffic may reach, with the same syntax as `hosts`. The secrets' hosts are always reachable. Traffic to an `egress` host is tunneled without TLS interception; it can carry only placeholders.

| `egress` | `ci run` | `run` |
| --- | --- | --- |
| unset (`null`) | `[]`: only the secrets' hosts | any host |
| `[]` | only the secrets' hosts | only the secrets' hosts |
| list | the secrets' hosts and the list | the secrets' hosts and the list |

A denied connection gets a 403 (for CONNECT, a 403 tunnel response) and a `blocked_egress` receipt. On a laptop, `egress` constrains proxied traffic only; there is no firewall. In `ci run`, the firewall makes the proxy the only way out, so `egress` is a boundary.

## `${GITHUB_REPOSITORY}`

`ci run` replaces the literal `${GITHUB_REPOSITORY}` in the policy text before parsing. It refuses to run if the policy uses it and `GITHUB_REPOSITORY` is not `owner/repo` (`[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+`), so the substituted text can't introduce YAML structure or path segments that fail validation in surprising ways. Other commands don't expand it.

## Validation

Unknown fields at any level, malformed hosts, methods, paths or `inject` values, an empty `requests` list, and `requests` in a version 1 policy are errors. A typo must never widen or silently drop a restriction.

## Removed

Per-target overrides (`targets.<name>`), the native adapters (`plan`, `apply`, `check`, `run --target`) for Claude Code, Codex and Claude Managed Agents were removed in 0.5.0 before release. They configured vendors' experimental or beta credential features and produced only configuration receipts. The code is in tag `snapshot-pre-ci-pivot`.
