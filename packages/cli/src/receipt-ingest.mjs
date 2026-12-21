import { createHash } from "node:crypto";
import { isIP } from "node:net";

const CODEX_EVENT = "codex.network_proxy.policy_decision";
const MAX_NANOS = (1n << 64n) - 1n;
const AUDIT_ACTIONS = new Set(["create", "update", "delete"]);
const DAYTONA_RESOURCES = new Set(["api_key", "sandbox", "secret"]);

const stableId = (target, evidence) => createHash("sha256").update(JSON.stringify([target, evidence])).digest("hex");

function sourceTime(value) {
  if (typeof value !== "string" || !/^\d{4}-\d\d-\d\dT/.test(value)) {
    throw new Error("Platform event is missing an ISO 8601 timestamp.");
  }
  const timestamp = Date.parse(value);
  if (!Number.isSafeInteger(timestamp) || timestamp < 0) throw new Error("Platform event has an invalid timestamp.");
  return new Date(timestamp).toISOString();
}

function opaqueId(value) {
  if (typeof value !== "string" || !value.trim() || value.length > 256) {
    throw new Error("Platform audit event is missing a usable event ID.");
  }
  return value;
}

function observation(target, evidence, fields) {
  return { decision: "platform_event", target, sourceEventId: stableId(target, evidence), ...fields };
}

function structuredDocuments(text) {
  const content = text.trim();
  if (!content) return [];
  try {
    return [JSON.parse(content)];
  } catch {
    return content.split("\n").flatMap((row, index) => {
      if (!row.trim()) return [];
      try {
        return [JSON.parse(row)];
      } catch {
        throw new Error(`Invalid platform log JSON on line ${index + 1}.`);
      }
    });
  }
}

function auditRows(doc, wrapper) {
  if (Array.isArray(doc)) return doc;
  if (Array.isArray(doc?.[wrapper])) return doc[wrapper];
  if (doc && typeof doc === "object" && !Object.hasOwn(doc, wrapper)) return [doc];
  throw new Error("Invalid platform audit log page.");
}

function endpoint(address) {
  if (typeof address !== "string" || address.length > 260) return {};
  const ipv6 = /^\[([a-fA-F0-9:.]+)\](?::([0-9]+))?$/.exec(address);
  const hostname = /^([a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*\.?)(?::([0-9]+))?$/.exec(address);
  const match = ipv6 ?? hostname;
  if (isIP(address)) return { host: address.toLowerCase() };
  if (!match || match[0] !== address || (ipv6 && isIP(match[1]) !== 6)) return {};
  const host = match[1].replace(/\.$/, "").toLowerCase();
  const port = Number(match[2]);
  return { host, ...(Number.isInteger(port) && port > 0 && port <= 65535 && { port }) };
}

function fields(list) {
  return new Map((list ?? []).map(({ key, value }) => [key, value?.stringValue ?? value?.intValue ?? value?.boolValue]));
}

function codexEvent(record, resource) {
  const values = fields(record.attributes);
  if (record.eventName !== CODEX_EVENT && values.get("event.name") !== CODEX_EVENT) return [];
  const platformOutcome = values.get("network.policy.decision");
  if (!["allow", "deny", "ask"].includes(platformOutcome)) throw new Error("Invalid Codex network policy outcome.");
  const time = record.timeUnixNano;
  const parsed = typeof time === "string" && /^[0-9]{1,20}$/.test(time) ? BigInt(time) : 0n;
  if (parsed > MAX_NANOS) throw new Error("Codex event timestamp is out of range.");
  const timestamp = parsed
    ? { sourceTime: new Date(Number(parsed / 1000000n)).toISOString(), sourceTimeUnixNano: String(parsed) }
    : { sourceTime: sourceTime(values.get("event.timestamp")) };
  const method = values.get("http.request.method");
  const port = Number(values.get("server.port"));
  const context = {
    ...((values.get("server.address") !== "unix-socket") && endpoint(values.get("server.address"))),
    ...(Number.isInteger(port) && port > 0 && port <= 65535 && { port }),
    ...(typeof method === "string" && /^[A-Z][A-Z0-9-]{0,31}$/.test(method) && method.trim() === method && { method }),
  };
  const scope = values.get("network.policy.scope");
  const policySource = values.get("network.policy.source");
  const eventFields = {
    sourceKind: "network_policy", platformEvent: CODEX_EVENT, platformOutcome, ...timestamp, ...context,
    ...(["domain", "non_domain"].includes(scope) && { platformScope: scope }),
    ...(["baseline_policy", "mode_guard", "proxy_state", "decider"].includes(policySource) && { platformPolicySource: policySource }),
  };
  const eventId = values.get("event.id");
  const evidence = typeof eventId === "string" && eventId
    ? eventId
    : [eventFields, resource.get("service.instance.id"), values.get("conversation.id"), record.traceId, record.spanId,
      values.get("network.policy.reason")];
  return [observation("codex", evidence, eventFields)];
}

function codex(doc) {
  if (!Array.isArray(doc?.resourceLogs)) throw new Error("Expected a Codex OTLP JSON Logs export.");
  return doc.resourceLogs.flatMap((group) => {
    const resource = fields(group.resource?.attributes);
    return (group.scopeLogs ?? []).flatMap(({ logRecords }) => (logRecords ?? []).flatMap((record) => codexEvent(record, resource)));
  });
}

function docker(doc) {
  if (!Array.isArray(doc?.allowed) || !Array.isArray(doc?.blocked)) {
    throw new Error("Expected Docker sbx policy log JSON with allowed and blocked arrays.");
  }
  return [["allow", doc.allowed], ["deny", doc.blocked]].flatMap(([platformOutcome, rows]) => rows.map((row) => {
    if (!Number.isSafeInteger(row?.count) || row.count < 1) throw new Error("Invalid Docker policy log request count.");
    const last = sourceTime(row.last_seen ?? doc.updated_at);
    const first = row.first_seen == null ? null : sourceTime(row.first_seen);
    if (first && first > last) throw new Error("Docker policy log starts after its last event.");
    const target = row.host === "<further blocked attempts>" ? {} : endpoint(row.host);
    if (!target.host && row.host !== "<further blocked attempts>") throw new Error("Invalid Docker policy log host.");
    const group = [platformOutcome, row.sandbox_id, row.host, row.proxy_type, row.rule, row.reason, first];
    return observation("docker-sbx", [group, row.count, last], {
      sourceKind: "network_snapshot", platformEvent: "sbx.policy.log", platformOutcome,
      sourceGroupId: stableId("docker-sbx", group),
      ...(typeof row.sandbox_id === "string" && row.sandbox_id && { sourceEndpointId: stableId("docker-sbx", row.sandbox_id) }),
      sourceTime: last, ...(first && { firstSeen: first }),
      requestCount: row.count, ...target,
    });
  }));
}

function cursor(doc) {
  return auditRows(doc, "events").flatMap((row) => {
    if (!row || typeof row !== "object" || Array.isArray(row) || !(row.event_type || row.metadata?.id)) {
      throw new Error("Expected Cursor Admin API audit events or streamed audit messages.");
    }
    const type = row.event_type ?? ["cloud_agent_secret", "cloud_agent_secret_read"].find((name) => Object.hasOwn(row, name));
    if (!["cloud_agent_secret", "cloud_agent_secret_read"].includes(type)) return [];
    const body = row.event_data ?? row[type] ?? {};
    const action = type === "cloud_agent_secret_read" ? "read" : body.action;
    if (action !== "read" && !AUDIT_ACTIONS.has(action)) throw new Error("Invalid Cursor secret audit action.");
    return [observation("cursor", opaqueId(row.event_id ?? row.metadata?.id), {
      sourceKind: "administrative_audit", platformEvent: type, platformAction: action, platformResource: "secret",
      sourceTime: sourceTime(row.timestamp ?? row.metadata?.timestamp),
      ...(type === "cloud_agent_secret_read" && Number.isSafeInteger(body.secret_count) &&
        body.secret_count >= 0 && { secretsLoaded: body.secret_count }),
    })];
  });
}

function daytona(doc) {
  return auditRows(doc, "items").flatMap((row) => {
    if (!row || typeof row !== "object" || Array.isArray(row) || typeof row.action !== "string" || !row.id || !row.createdAt) {
      throw new Error("Expected Daytona organization audit log entries.");
    }
    if (!DAYTONA_RESOURCES.has(row.targetType)) return [];
    if (!/^[a-z][a-z0-9_]{0,60}$/.test(row.action) || row.action.trim() !== row.action ||
      !Number.isInteger(row.statusCode) || row.statusCode < 100 || row.statusCode > 599) {
      throw new Error("Invalid Daytona audit action or status.");
    }
    return [observation("daytona", opaqueId(row.id), {
      sourceKind: "administrative_audit", platformEvent: `daytona.${row.targetType}.${row.action}`,
      platformAction: row.action, platformResource: row.targetType,
      sourceTime: sourceTime(row.createdAt), status: row.statusCode,
    })];
  });
}

const parsers = new Map([["codex", codex], ["docker-sbx", docker], ["cursor", cursor], ["daytona", daytona]]);
export const INGEST_SOURCES = [...parsers.keys()];

export function parsePlatformReceipts(source, text) {
  const parser = parsers.get(source);
  if (!parser) throw new Error(`Expected platform log source ${INGEST_SOURCES.join(", ")}.`);
  return structuredDocuments(text).flatMap(parser);
}
