# Signed receipts v1

`rabbitlock receipts verify` checks a project's JSONL receipts against a signed checkpoint under `RABBITLOCK_HOME/receipt-checkpoints/`. It returns status 1 for an integrity failure, a missing log with a checkpoint, or a log with no signed entries. `rabbitlock receipts` continues to list recent entries across both formats. Reading and verification use the local checkpoint's public key without unlocking the identity.

## Format

Version 1 keeps the existing event fields such as `ts`, `session`, `decision`, and the applicable request, launch or configuration metadata. The proxy, native CLI adapters, Managed Agents adapter, and secret generator all use the same format:

| Field | Encoding | Meaning |
| --- | --- | --- |
| `version` | Integer | Schema version, currently 1 |
| `logId` | UUID string | Identifies the chain |
| `sequence` | Integer | One-based position among signed entries |
| `previousHash` | Hex SHA-256 or null | Digest of the full previous record including its newline, or of the entire pre-existing legacy prefix for the first signature. Null for an empty log |
| `signature` | Unpadded base64url | Ed25519 signature of the UTF-8 JSON object with the final `signature` property omitted, followed by a newline |

The CLI uses Node's compact JSON serialization and the emitted property order. It redacts credential values before serialization and signing. It derives the Ed25519 seed from the existing 32-byte identity seed with HKDF-SHA256, an empty salt, and the UTF-8 domain string `rabbitlock receipt signing v1`. The signing key stays in process memory. The checkpoint stores the DER SubjectPublicKeyInfo as unpadded base64url and signs its own document with the same serialization.

## Checkpoint and recovery

The checkpoint is named with the SHA-256 of the receipt file's absolute path after resolving its parent directory. It contains the chain ID, public key, legacy prefix digest and length, and the committed sequence, byte length, and head hash. The CLI preserves the legacy prefix byte for byte. Later signatures anchor those bytes and report the prefix as unsigned because the original events lacked signatures.

Writers serialize appends using a per-log lock. Before appending, a writer saves the exact next signed line as pending in the checkpoint. It appends and flushes the log, then atomically advances the checkpoint. After an interruption, the next writer can complete an append when the bytes after the committed head are an exact prefix of the pending line. Verification only reads the files.

The protected local checkpoint is the trust anchor for detecting a truncated or missing log. Keep it with the log when making local backups. Replacing the log and checkpoint together with an older valid snapshot requires an independent head or checkpoint to detect. Each local chain is tied to one RabbitLock signing identity.

Target configuration commands that write receipts unlock the identity. `plan` retains its read-only workflow and needs no signing key.

## Local approval receipts

The proxy verifies the request against the host and method/path rules before it asks for approval. It records `approval_granted` or `denied_approval` before forwarding a gated credential. The receipt has a unique `approvalId` and an `approval` object with the channel, result, and reason. An explicit answer in the terminal or OS dialog records the invoking OS user ID as `actor`. Automated overrides use the actor label `environment`. Timeouts, unavailable prompts, and cancelled requests carry the reason and omit an actor.

For `approval: once`, an explicit session grant can cover subsequent requests within the same session that satisfy the policy. An allow-once answer covers only the current request. For `approval: every`, each use needs a fresh approval. The corresponding `injected` or `upstream_error` receipt carries the applicable `approvalIds`.

The terminal channel uses a fresh prompt code in the operator's controlling terminal. The command runs non-interactively in an OS sandbox with its terminal descriptors disconnected. RabbitLock relays plain-text command output and pauses that relay while an approval prompt is active. The dialog remains the default, including for Claude Code.

## Export

Choose output paths distinct from the configured receipt file.

```sh
rabbitlock receipts export --format jsonl > rabbitlock-receipts.export.jsonl
rabbitlock receipts export --format otlp > rabbitlock-receipts.otlp.json
rabbitlock receipts export --format ocsf > rabbitlock-receipts.ocsf.jsonl
```

Export reads and verifies one local snapshot before writing to stdout. The JSONL format copies the original bytes, including any unsigned legacy prefix. For independent verification retain the original JSONL and the trusted checkpoint. OTLP writes a single OpenTelemetry `ExportLogsServiceRequest` in protobuf JSON encoding. It puts the receipt in the log body and adds searchable attributes for the decision, target, and network endpoint where available. The event time comes from the source when present and the observed time comes from the local receipt. [OTLP specification](https://opentelemetry.io/docs/specs/otlp/) · [OpenTelemetry Logs data model](https://opentelemetry.io/docs/specs/otel/logs/data-model/)

OCSF writes one 1.7.0 event per line. Proxy HTTP decisions map to HTTP Activity (4002), imported network policy observations with an endpoint to Network Activity (4001), and local session lifecycle to Application Lifecycle (6002). Configuration events and administrative audit observations map to Entity Management (3004), which also carries network policy snapshots that have no identifiable source or destination endpoint. The original receipt is preserved under `unmapped.rabbitlock`. Configuration receipts contain the effective credential scopes and configuration digest. Local drift receipts also include the observed digest when a config exists. Managed vault drift receipts identify which fields differ. [OCSF 1.7.0 source](https://github.com/ocsf/ocsf-schema/tree/v1.7.0)

The integration test uses the OCSF Toolkit against the published schema compiled with the OCSF Schema Compiler. Set `RABBITLOCK_OCSF_SCHEMA` to the compiled schema JSON and `RABBITLOCK_OCSF_TOOLKIT` to the validator executable to run it with `node --test packages/cli/test/receipt-interop.test.mjs`. [OCSF Toolkit](https://github.com/ocsf/ocsf-toolkit) · [OCSF Schema Compiler](https://github.com/ocsf/ocsf-schema-compiler)

## Import native audit events

Use `rabbitlock receipts ingest --source SOURCE FILE` on a collected log. Pass `-` to read from stdin. Import signs the normalized observation with the local identity, records the source event time, and deduplicates repeated events. The local signature authenticates the imported receipt bytes. Provider logs require their own provenance. The importer omits raw messages, user emails, and arbitrary payloads.

| Source | Accepted input | Evidence retained |
| --- | --- | --- |
| `codex` | OTLP JSON log envelope or JSONL envelopes containing `codex.network_proxy.policy_decision` | Network policy decisions from the managed proxy. A local `codex sandbox` 0.172.0 probe returned a policy denial and emitted zero OTLP batches |
| `docker-sbx` | JSON from `sbx policy log --json` | Cumulative allow and deny snapshots. Use the most recent snapshot per `sourceGroupId` when reporting counts |
| `cursor` | Admin API audit pages or streamed JSONL messages | Cloud Agent secret lifecycle and load counts |
| `daytona` | Organization audit API pages or exported audit entry JSON/JSONL | Sandbox, secret, and API key administration and the reported operation status |

These sources report policy decisions, snapshots, or administrative actions. Use RabbitLock proxy receipts to establish where a credential was used. [Codex proxy events](https://github.com/openai/codex/blob/rust-v0.171.0/codex-rs/network-proxy/README.md#otel-audit-events-embeddedmanaged) · [Docker sandbox policy logs](https://docs.docker.com/ai/governance/local/test-monitor/) · [Cursor audit logs](https://cursor.com/docs/enterprise/compliance-and-monitoring) · [Daytona audit logs](https://www.daytona.io/docs/audit-logs/)
