# Authenticated approval webhooks

RabbitLock can ask an HTTPS receiver to decide an approval for a brokered credential use. This channel is available to `rabbitlock run` on a laptop or workstation. `rabbitlock ci run` has no approver yet: it denies gated secrets with reason `no_approver_in_ci`. Approvals in CI (a PR comment or passkey page bound to the exact request) are planned. The shared approval engine handles the deadline, approval modes, and signed receipts. Run `rabbitlock key approval` to export the request verification key. Configure that key in the receiver and configure the receiver's Ed25519 public key as `RABBITLOCK_APPROVAL_WEBHOOK_PUBLIC_KEY`. Both keys use DER SubjectPublicKeyInfo encoded as unpadded base64url. The receiver keeps its private signing key on its own system.

```sh
export RABBITLOCK_APPROVAL_WEBHOOK_URL=https://approvals.example.com/rabbitlock
export RABBITLOCK_APPROVAL_WEBHOOK_PUBLIC_KEY='<receiver public key>'
rabbitlock run --approval-channel webhook --approval-timeout 120 -- COMMAND
```

The receiver URL must use HTTPS and omit credentials, query strings, and fragments. Local test receivers can use HTTP on a loopback IP. RabbitLock rejects redirects. The webhook is selected for the current brokered run and does not use the local `RABBITLOCK_APPROVER` override.

## Request

The broker sends a `POST` with `Content-Type: application/json`. The header `X-RabbitLock-Signature` is `ed25519=` followed by an unpadded base64url signature. The signature covers the UTF-8 prefix `rabbitlock.approval.request.v1\n` followed by the exact request body bytes. The prefix ends with a single LF. RabbitLock derives the request signing key from the local identity under a domain separate from receipt signing.

```json
{
  "version": 1,
  "requestId": "5e7cdbf0-1106-4ff2-8a9b-b8be2ba389bb",
  "expiresAt": "2026-12-02T19:00:00.000Z",
  "project": "example-project",
  "secret": "SERVICE_TOKEN",
  "host": "api.example.com",
  "port": 443,
  "method": "POST",
  "path": "/jobs",
  "allowedDecisions": ["once", "deny"]
}
```

`project` is included when the policy has a project ID. RabbitLock sends an eligible path without the query. It replaces an ambiguous or sensitive path with `"pathRedacted": true`. It keeps credential values, placeholders, headers, and bodies out of the webhook payload. The receiver should verify the request signature and expiry before presenting the request to its authenticated operator. It can use the request ID to deduplicate its own handling. When the path is redacted, the receiver can deny if the remaining context is insufficient to make a decision.

## Response

Return HTTP 200 with `Content-Type: application/json` and the same signature header format. Sign the exact response body using the receiver key and the UTF-8 prefix `rabbitlock.approval.response.v1\n`, including its final LF.

```json
{
  "version": 1,
  "requestId": "5e7cdbf0-1106-4ff2-8a9b-b8be2ba389bb",
  "decision": "once",
  "actor": "operator-42"
}
```

The receiver must echo the request ID and choose one of the offered decisions. `session` is offered for `approval: once`. The actor is the receiver's stable operator identifier. Use a non-email ID consisting of letters, digits, colons, periods, underscores, or hyphens, beginning with a letter or digit and at most 128 characters. The response may include `"channel": "webhook"`; any other channel value is rejected. Replies without a channel use `webhook`. RabbitLock accepts responses up to 8 KiB. Missing, malformed, invalidly signed, mismatched, or late responses deny the request. A receiver-signed denial records the actor. An unverified response records the failure reason.

The signed approval receipt uses the request ID as `approvalId`, and resulting credential-use receipts link back to that ID. The receiver is the authority for the operator's identity and decision.

## Removed

A built-in Slack relay that turned these requests into Slack messages with buttons was removed in 0.5.0 before release. The code is in tag `snapshot-pre-ci-pivot`. A receiver for Slack or any other system can be built on this protocol.
