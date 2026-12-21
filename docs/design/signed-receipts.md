# Signed receipts v1

`rabbitlock receipts verify` checks a project's JSONL receipts against a signed checkpoint under `RABBITLOCK_HOME/receipt-checkpoints/`. It returns status 1 for an integrity failure, a missing log with a checkpoint, or a log with no signed entries. `rabbitlock receipts` continues to list recent entries across both formats. Reading and verification use the local checkpoint's public key without unlocking the identity.

## Format

Version 1 keeps the existing event fields such as `ts`, `session`, `decision`, and the applicable request or launch metadata. The proxy (under both `run` and `ci run`), the approval engine, and the secret generator all use the same format:

| Field | Encoding | Meaning |
| --- | --- | --- |
| `version` | Integer | Schema version, currently 1 |
| `logId` | UUID string | Identifies the chain |
| `sequence` | Integer | One-based position among signed entries |
| `previousHash` | Hex SHA-256 or null | Digest of the full previous record including its newline, or of the entire pre-existing legacy prefix for the first signature. Null for an empty log |
| `signature` | Unpadded base64url | Ed25519 signature of the UTF-8 JSON object with the final `signature` property omitted, followed by a newline |

The CLI uses Node's compact JSON serialization and the emitted property order. It redacts credential values before serialization and signing. It derives the Ed25519 seed from a 32-byte seed with HKDF-SHA256, an empty salt, and the UTF-8 domain string `rabbitlock receipt signing v1`. On a laptop that seed is the identity seed. `ci run` uses a random seed per run (see [CI runs](#ci-runs)). The signing key stays in process memory. The checkpoint stores the DER SubjectPublicKeyInfo as unpadded base64url and signs its own document with the same serialization.

## Checkpoint and recovery

The checkpoint is named with the SHA-256 of the receipt file's absolute path after resolving its parent directory. It contains the chain ID, public key, legacy prefix digest and length, and the committed sequence, byte length, and head hash. The CLI preserves the legacy prefix byte for byte. Later signatures anchor those bytes and report the prefix as unsigned because the original events lacked signatures.

Writers serialize appends using a per-log lock. Before appending, a writer saves the exact next signed line as pending in the checkpoint. It appends and flushes the log, then atomically advances the checkpoint. After an interruption, the next writer can complete an append when the bytes after the committed head are an exact prefix of the pending line. Verification only reads the files.

The protected local checkpoint is the trust anchor for detecting a truncated or missing log. Keep it with the log when making local backups. Replacing the log and checkpoint together with an older valid snapshot requires an independent head or checkpoint to detect. Each local chain is tied to one RabbitLock signing identity.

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

Export reads and verifies one local snapshot before writing to stdout. The JSONL format copies the original bytes, including any unsigned legacy prefix. For independent verification retain the original JSONL and the trusted checkpoint. OTLP writes a single OpenTelemetry `ExportLogsServiceRequest` in protobuf JSON encoding. It puts the receipt in the log body and adds searchable attributes for the decision, session, approval, and network endpoint where available. [OTLP specification](https://opentelemetry.io/docs/specs/otlp/) · [OpenTelemetry Logs data model](https://opentelemetry.io/docs/specs/otel/logs/data-model/)

OCSF writes one 1.7.0 event per line. Proxy HTTP decisions (including `blocked_egress` and `scrubbed_response`) map to HTTP Activity (4002) and session lifecycle to Application Lifecycle (6002). Other events, such as `generated`, map to Entity Management (3004). Blocked and denied decisions carry the `security_control` profile with a deny outcome; `injected`, `approval_granted` and `scrubbed_response` carry an allow outcome. The original receipt is preserved under `unmapped.rabbitlock`. [OCSF 1.7.0 source](https://github.com/ocsf/ocsf-schema/tree/v1.7.0)

The integration test uses the OCSF Toolkit against the published schema compiled with the OCSF Schema Compiler. Set `RABBITLOCK_OCSF_SCHEMA` to the compiled schema JSON and `RABBITLOCK_OCSF_TOOLKIT` to the validator executable to run it with `node --test packages/cli/test/receipt-interop.test.mjs`. [OCSF Toolkit](https://github.com/ocsf/ocsf-toolkit) · [OCSF Schema Compiler](https://github.com/ocsf/ocsf-schema-compiler)

## CI runs

`ci run` sets `RABBITLOCK_HOME` to a fresh `0700` directory under `RUNNER_TEMP`, so the checkpoint lives there, and signs with a key derived from 32 random bytes generated for the run. The key exists only in the `ci run` process. The agent user can't open the private directory or the receipts directory.

When the agent exits, `ci run` verifies the log against the checkpoint and writes the result (`N signed, chain verified` or the failure) and the signing public key (DER SPKI, unpadded base64url) into the job summary. The Action uploads the log, not the checkpoint.

This gives integrity within the run, anchored to a key printed in the job summary. It does not yet allow offline verification of a downloaded artifact: `receipts verify` needs the checkpoint, and there is no command that verifies a log against a given public key. A planned control plane will receive receipts directly from the run.

## Removed

Importing platform audit logs (Codex, Docker Sandboxes, Cursor, Daytona) into the chain, with deduplication, and configuration and drift receipts from the native adapters were removed in 0.5.0 before release. The code is in tag `snapshot-pre-ci-pivot`.
