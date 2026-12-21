import { isIP } from "node:net";

import { parseReceiptLines, verifiedReceiptSnapshot } from "./receipts.mjs";

export const EXPORT_FORMATS = ["jsonl", "otlp", "ocsf"];
const OCSF_VERSION = "1.7.0";
const METHODS = new Map([
  ["CONNECT", 1], ["DELETE", 2], ["GET", 3], ["HEAD", 4], ["OPTIONS", 5],
  ["POST", 6], ["PUT", 7], ["TRACE", 8], ["PATCH", 9],
]);
const product = { name: "RabbitLock", vendor_name: "RabbitLock" };

function anyValue(value) {
  if (typeof value === "string") return { stringValue: value };
  if (typeof value === "boolean") return { boolValue: value };
  if (typeof value === "number") return Number.isSafeInteger(value)
    ? { intValue: String(value) } : { doubleValue: value };
  if (Array.isArray(value)) return { arrayValue: { values: value.map(anyValue) } };
  if (value && typeof value === "object") return { kvlistValue: { values: attributes(value) } };
  return {};
}

function attributes(fields) {
  return Object.entries(fields).filter(([, value]) => value !== undefined)
    .map(([key, value]) => ({ key, value: anyValue(value) }));
}

function outcome(entry) {
  if (entry.decision.startsWith("blocked_") || entry.decision === "denied_approval") return "deny";
  if (entry.decision === "platform_event" && entry.platformOutcome) return entry.platformOutcome;
  if (entry.decision === "injected" || entry.decision === "approval_granted") return "allow";
  return undefined;
}

function failed(entry) {
  return entry.decision === "upstream_error" || entry.decision === "session_error" ||
    entry.status === "unverified" || (Number.isInteger(entry.exitCode) && entry.exitCode !== 0) ||
    (Number.isInteger(entry.status) && entry.status >= 400);
}

function timestamps(entry) {
  const observed = Date.parse(entry.ts);
  const event = entry.sourceTime === undefined ? observed : Date.parse(entry.sourceTime);
  if (!Number.isSafeInteger(event) || event < 0 || !Number.isSafeInteger(observed) || observed < 0) {
    throw new Error("Receipt contains an invalid event timestamp.");
  }
  return { event, observed };
}

function otlpEntry(entry) {
  const { event, observed } = timestamps(entry);
  const policyOutcome = outcome(entry);
  const [severityNumber, severityText] = failed(entry) ? [17, "ERROR"] :
    policyOutcome === "deny" || policyOutcome === "ask" || ["modified", "missing", "drift"].includes(entry.status)
      ? [13, "WARN"] : [9, "INFO"];
  return {
    eventName: `rabbitlock.receipt.${entry.decision}`,
    timeUnixNano: entry.sourceTimeUnixNano ?? String(BigInt(event) * 1000000n),
    observedTimeUnixNano: String(BigInt(observed) * 1000000n),
    severityNumber,
    severityText,
    body: anyValue(entry),
    attributes: attributes({
      "rabbitlock.receipt.decision": entry.decision,
      "rabbitlock.receipt.session": entry.session,
      "rabbitlock.receipt.signed": entry.version === 1,
      "rabbitlock.target": entry.target,
      "rabbitlock.policy.outcome": policyOutcome,
      "rabbitlock.approval.channel": entry.approval?.channel,
      "rabbitlock.approval.actor": entry.approval?.actor,
      "rabbitlock.platform.event_id": entry.sourceEventId,
      "rabbitlock.platform.group_id": entry.sourceGroupId,
      "server.address": entry.host,
      "server.port": entry.port,
      "http.request.method": entry.method,
      "http.response.status_code": Number.isInteger(entry.status) ? entry.status : undefined,
    }),
  };
}

function otlp(entries) {
  return {
    resourceLogs: [{
      resource: { attributes: attributes({ "service.name": "rabbitlock" }) },
      scopeLogs: [{ scope: { name: "rabbitlock.receipts" }, logRecords: entries.map(otlpEntry) }],
    }],
  };
}

function entityActivity(entry) {
  switch (entry.platformAction ?? entry.action ?? entry.decision) {
    case "generated":
    case "create":
      return 1;
    case "config_check":
    case "read":
      return 2;
    case "config_apply":
    case "update":
      return 3;
    case "delete":
      return 4;
    case "archive":
    case "disable":
      return 9;
    default:
      return 99;
  }
}

function endpoint(host, port) {
  return { ...(isIP(host) ? { ip: host } : { hostname: host }), ...(port > 0 && { port }) };
}

function classification(entry) {
  if (entry.host && entry.method && entry.decision !== "platform_event") {
    const activity = METHODS.get(entry.method) ?? 99;
    return [4, 4002, activity, {
      ...(activity === 99 && { activity_name: entry.method }),
      dst_endpoint: endpoint(entry.host, entry.port),
      http_request: {
        ...(activity !== 99 && { http_method: entry.method }),
        url: { hostname: entry.host, ...(entry.path && { path: entry.path }) },
      },
      ...(Number.isInteger(entry.status) && { http_response: { code: entry.status } }),
    }];
  }
  if (entry.sourceKind === "network_policy" || entry.sourceKind === "network_snapshot") {
    const activity_name = entry.sourceKind === "network_snapshot" ? "Network Policy Snapshot" : "Network Policy Decision";
    if (!entry.host && !entry.sourceEndpointId) {
      return [3, 3004, 99, { activity_name, entity: { name: "Network Policy" } }];
    }
    return [4, 4001, 99, {
      activity_name,
      ...(entry.host && { dst_endpoint: endpoint(entry.host, entry.port) }),
      ...(entry.sourceEndpointId && { src_endpoint: { uid: entry.sourceEndpointId } }),
      ...(entry.requestCount > 0 && { count: entry.requestCount }),
      ...(entry.firstSeen && { start_time: Date.parse(entry.firstSeen), end_time: Date.parse(entry.sourceTime) }),
    }];
  }
  if (["session_start", "session_end", "session_error"].includes(entry.decision)) {
    return [6, 6002, entry.decision === "session_start" ? 3 : 4, { app: product }];
  }
  const name = entry.platformResource ?? (entry.decision === "generated" ? "Credential" : "Credential Policy");
  return [3, 3004, entityActivity(entry), { entity: { name } }];
}

function ocsfEntry(entry) {
  const { event } = timestamps(entry);
  const [category_uid, class_uid, activity_id, details] = classification(entry);
  const policyOutcome = outcome(entry);
  const failure = failed(entry);
  const denied = policyOutcome === "deny";
  const succeeded = policyOutcome === "allow" || entry.status === "current" || entry.exitCode === 0
    || (Number.isInteger(entry.status) && entry.status >= 200 && entry.status < 300);
  const status = failure || denied ? 2 : succeeded ? 1 : 0;
  return {
    category_uid, class_uid, activity_id, type_uid: class_uid * 100 + activity_id,
    time: event,
    severity_id: failure ? 4 : denied ? 3 : 1,
    status_id: status,
    ...(policyOutcome === "allow" && { action_id: 1, disposition_id: entry.decision === "approval_granted" ? 8 : 1 }),
    ...(denied && { action_id: 2, disposition_id: 2 }),
    metadata: {
      version: OCSF_VERSION,
      product,
      ...((policyOutcome === "allow" || denied) && { profiles: ["security_control"] }),
      event_code: entry.platformEvent ?? entry.decision,
      ...(entry.logId && { uid: `${entry.logId}:${entry.sequence}` }),
    },
    ...details,
    unmapped: { rabbitlock: entry },
  };
}

export function exportReceipts(file, format) {
  if (!EXPORT_FORMATS.includes(format)) throw new Error(`Expected receipt format ${EXPORT_FORMATS.join(", ")}.`);
  const { bytes } = verifiedReceiptSnapshot(file);
  if (format === "jsonl") return bytes;
  const entries = parseReceiptLines(bytes);
  if (entries.some(({ decision }) => typeof decision !== "string" || !decision)) {
    throw new Error("Receipt contains an invalid decision.");
  }
  if (format === "otlp") return JSON.stringify(otlp(entries)) + "\n";
  return entries.map((entry) => JSON.stringify(ocsfEntry(entry)) + "\n").join("");
}
