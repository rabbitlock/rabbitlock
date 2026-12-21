# Authenticated approval webhooks

RabbitLock can ask an HTTPS receiver to decide an approval for a brokered credential use. The shared approval engine handles the deadline, approval modes, and signed receipts. Run `rabbitlock key approval` to export the request verification key. Configure that key in the receiver and configure the receiver's Ed25519 public key as `RABBITLOCK_APPROVAL_WEBHOOK_PUBLIC_KEY`. Both keys use DER SubjectPublicKeyInfo encoded as unpadded base64url. The receiver keeps its private signing key on its own system.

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

The receiver must echo the request ID and choose one of the offered decisions. `session` is offered for `approval: once`. The actor is the receiver's stable operator identifier. Use a non-email ID consisting of letters, digits, colons, periods, underscores, or hyphens, beginning with a letter or digit and at most 128 characters. The Slack relay adds `"channel": "slack"` and uses an actor of the form `slack:<workspace-id>:<user-id>`. Replies without a channel use `webhook`. RabbitLock accepts responses up to 8 KiB. Missing, malformed, invalidly signed, mismatched, or late responses deny the request. A receiver-signed denial records the actor. An unverified response records the failure reason.

The signed approval receipt uses the request ID as `approvalId`, and resulting credential-use receipts link back to that ID. The receiver is the authority for the operator's identity and decision.

## Run the Slack relay

Use a Slack app with the bot scope `chat:write`. Install it in the workspace and add the bot to the approval conversation. Enable Interactivity and set the Slack Request URL to `https://approvals.example.com/slack/actions`. The relay listens on loopback. Put an HTTPS reverse proxy on the same host and forward `/slack/actions` and `/approvals` to the relay. Preserve request bodies and headers and set the proxy response timeout above the broker's approval timeout. [Slack message API](https://docs.slack.dev/reference/methods/chat.postMessage/) · [Slack interactivity](https://docs.slack.dev/interactivity/handling-user-interaction/)

Set these variables in the relay's environment.

| Setting | Value |
| --- | --- |
| `RABBITLOCK_SLACK_TEAM_ID` | Slack workspace ID |
| `RABBITLOCK_SLACK_APP_ID` | Slack app ID |
| `RABBITLOCK_SLACK_CHANNEL_ID` | Conversation ID where the bot posts the approval |
| `RABBITLOCK_SLACK_APPROVER_IDS` | Comma-separated Slack user IDs authorized to decide |
| `RABBITLOCK_SLACK_BOT_TOKEN` | Bot token with `chat:write` |
| `RABBITLOCK_SLACK_SIGNING_SECRET` | Slack app signing secret used to verify callbacks |
| `RABBITLOCK_SLACK_BROKER_PUBLIC_KEY` | Output of `rabbitlock key approval` on the broker |
| `RABBITLOCK_SLACK_RELAY_PRIVATE_KEY` | Ed25519 PKCS#8 DER in unpadded base64url |

Keep the relay private key in its secret store. For a new relay, Node can generate a key directly into a local shell variable. Use the same key each time the relay starts.

```sh
export RABBITLOCK_SLACK_RELAY_PRIVATE_KEY="$(node --input-type=module -e '
  import { generateKeyPairSync } from "node:crypto";
  const { privateKey } = generateKeyPairSync("ed25519");
  process.stdout.write(privateKey.export({ format: "der", type: "pkcs8" }).toString("base64url"));
')"
rabbitlock approvals slack public-key
rabbitlock approvals slack serve --port 8731
```

On the broker, point `RABBITLOCK_APPROVAL_WEBHOOK_URL` at `https://approvals.example.com/approvals` and set `RABBITLOCK_APPROVAL_WEBHOOK_PUBLIC_KEY` to the relay's `public-key` output. Keep using `rabbitlock run --approval-channel webhook -- COMMAND`.

The relay verifies Slack's signature and timestamp before checking the workspace, app, conversation, posted message, and user allowlist. It acknowledges valid callbacks immediately and removes the buttons after a decision or expiry. Each broker request can accept one decision. Run one relay instance per dedicated broker key and route both endpoints to that instance. Pending requests expire on restart, and the broker denies if its connection to the relay closes. [Slack signature verification](https://docs.slack.dev/authentication/verifying-requests-from-slack/) · [Slack button payloads](https://docs.slack.dev/reference/interaction-payloads/block_actions-payload/)
