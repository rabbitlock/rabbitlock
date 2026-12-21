import { APPROVAL_SIGNATURE, signApproval, verifyApproval } from "./approval-protocol.mjs";
import { isPolicyPath } from "./policy.mjs";
import { deriveEd25519, exportSigningPublicKey, importSigningKey } from "./signing.mjs";

const PURPOSE = "rabbitlock approval webhook v1";
const MAX_RESPONSE_BYTES = 8192;

export function approvalWebhookPublicKey(seed) {
  return exportSigningPublicKey(deriveEd25519(seed, PURPOSE));
}

function parseEndpoint(value) {
  let url;
  try {
    url = new URL(value);
  } catch {
    throw new Error("Set RABBITLOCK_APPROVAL_WEBHOOK_URL to the approval endpoint.");
  }
  const loopback = url.protocol === "http:" && ["127.0.0.1", "[::1]"].includes(url.hostname);
  if ((!loopback && url.protocol !== "https:") || url.username || url.password || url.search || url.hash) {
    throw new Error("Approval webhook requires an HTTPS URL without credentials, query or fragment. Loopback HTTP is allowed.");
  }
  return url;
}

async function readDecision(response) {
  if (!response.body) return null;
  const reader = response.body.getReader();
  const chunks = [];
  let length = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) return Buffer.concat(chunks, length);
      length += value.byteLength;
      if (length > MAX_RESPONSE_BYTES) {
        await reader.cancel();
        return null;
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
}

function parseDecision(bytes, requestId, allowedDecisions) {
  try {
    const { version, requestId: replyId, decision, actor, channel = "webhook", ...extra } = JSON.parse(bytes.toString("utf8"));
    const validChannel = channel === "webhook" || (channel === "slack" && /^slack:T[A-Z0-9]+:[UW][A-Z0-9]+$/.test(actor));
    if (version === 1 && replyId === requestId && allowedDecisions.includes(decision) &&
      typeof actor === "string" && /^[A-Za-z0-9][A-Za-z0-9:._-]{0,127}$/.test(actor) &&
      actor.trim() === actor && validChannel && !Object.keys(extra).length) return { decision, actor, channel };
  } catch {
    // A malformed response cannot grant anything.
  }
  return null;
}

export function createWebhookApprover({ seed, project, values, placeholders }) {
  const endpoint = parseEndpoint(process.env.RABBITLOCK_APPROVAL_WEBHOOK_URL);
  const setting = "RABBITLOCK_APPROVAL_WEBHOOK_PUBLIC_KEY";
  const receiverKey = importSigningKey(process.env[setting], "spki", setting);
  const senderKey = deriveEd25519(seed, PURPOSE);
  const sensitive = [...Object.values(values), ...placeholders.values()].filter(Boolean);
  const containsSensitive = (value) => sensitive.some((secret) => value.includes(secret));
  const denied = (reason) => ({ channel: "webhook", result: "deny", reason });

  return async ({ secret, host, port, method, path }, { signal, allowSession, approvalId, deadline }) => {
    if (signal.aborted || Date.now() >= deadline) return denied(signal.reason ?? "timeout");
    if ([secret, host, method, ...(project ? [project] : [])].some(containsSensitive)) return denied("sensitive_context");
    const includePath = isPolicyPath(path) && !containsSensitive(path);
    const allowedDecisions = ["once", ...(allowSession ? ["session"] : []), "deny"];
    const body = Buffer.from(JSON.stringify({
      version: 1, requestId: approvalId, expiresAt: new Date(deadline).toISOString(),
      ...(project && { project }),
      secret, host, port, method, ...(includePath ? { path } : { pathRedacted: true }), allowedDecisions,
    }));
    try {
      const response = await fetch(endpoint, {
        method: "POST",
        redirect: "error",
        headers: { "content-type": "application/json", [APPROVAL_SIGNATURE]: signApproval(senderKey, "request", body) },
        body,
        signal,
      });
      if (response.status !== 200 || response.headers.get("content-type")?.split(";")[0].trim() !== "application/json") {
        await response.body?.cancel();
        return denied("invalid_response");
      }
      const reply = await readDecision(response);
      if (signal.aborted || Date.now() >= deadline) return denied(signal.reason ?? "timeout");
      if (!reply) return denied("invalid_response");
      if (!verifyApproval(receiverKey, "response", reply, response.headers.get(APPROVAL_SIGNATURE))) return denied("invalid_signature");
      const decision = parseDecision(reply, approvalId, allowedDecisions);
      if (!decision) return denied("invalid_response");
      return { channel: decision.channel, result: decision.decision, reason: "receiver", actor: decision.actor };
    } catch {
      return denied(signal.aborted ? signal.reason : "unavailable");
    }
  };
}
