import { createHmac, timingSafeEqual } from "node:crypto";
import http from "node:http";

import { APPROVAL_SIGNATURE, signApproval, verifyApproval } from "./approval-protocol.mjs";
import { isPolicyPath, PROJECT_PATTERN, SECRET_NAME_PATTERN } from "./policy.mjs";
import { exportSigningPublicKey, importSigningKey } from "./signing.mjs";

const MAX_BODY = 64 * 1024;
const MAX_WAIT = 3600000;
const MAX_TRACKED_REQUESTS = 512;
const SLACK_WINDOW = 300000;
const ACTION_PREFIX = "rabbitlock.approval.";
const REQUEST_ID = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
const ACTOR_ID = /^[UW][A-Z0-9]{2,40}$/;
const decisions = { once: "Approve once", session: "Approve for session", deny: "Deny" };

function required(env, setting, pattern) {
  const value = env[setting];
  if (typeof value !== "string" || value.trim() !== value || !pattern.test(value)) {
    throw new Error(`Set ${setting} for the Slack approval relay.`);
  }
  return value;
}

function relayKey(env) {
  const setting = "RABBITLOCK_SLACK_RELAY_PRIVATE_KEY";
  return importSigningKey(env[setting], "pkcs8", setting);
}

export function slackRelayPublicKey(env = process.env) {
  return exportSigningPublicKey(relayKey(env));
}

function relayConfig(env) {
  const brokerSetting = "RABBITLOCK_SLACK_BROKER_PUBLIC_KEY";
  const approvers = (env.RABBITLOCK_SLACK_APPROVER_IDS ?? "").split(",").map((id) => id.trim());
  if (!approvers.length || approvers.some((id) => !ACTOR_ID.test(id))) {
    throw new Error("Set RABBITLOCK_SLACK_APPROVER_IDS to one or more comma-separated Slack user IDs.");
  }
  return {
    team: required(env, "RABBITLOCK_SLACK_TEAM_ID", /^T[A-Z0-9]{2,40}$/),
    app: required(env, "RABBITLOCK_SLACK_APP_ID", /^A[A-Z0-9]{2,40}$/),
    channel: required(env, "RABBITLOCK_SLACK_CHANNEL_ID", /^[CGD][A-Z0-9]{2,40}$/),
    token: required(env, "RABBITLOCK_SLACK_BOT_TOKEN", /^xoxb-[A-Za-z0-9-]+$/),
    signingSecret: required(env, "RABBITLOCK_SLACK_SIGNING_SECRET", /^[\x21-\x7e]{1,256}$/),
    approvers: new Set(approvers),
    brokerKey: importSigningKey(env[brokerSetting], "spki", brokerSetting),
    receiverKey: relayKey(env),
  };
}

function validRequest(text) {
  const body = JSON.parse(text);
  if (!body || typeof body !== "object" || Array.isArray(body)) return null;
  const { version, requestId, expiresAt, project, secret, host, port, method, path, pathRedacted, allowedDecisions, ...extra } = body;
  const expiry = Date.parse(expiresAt);
  const now = Date.now();
  if (version !== 1 || typeof requestId !== "string" || requestId.length !== 36 || !REQUEST_ID.test(requestId) ||
    !Number.isFinite(expiry) || new Date(expiry).toISOString() !== expiresAt || expiry <= now || expiry - now > MAX_WAIT ||
    (project !== undefined && (typeof project !== "string" || project.trim() !== project || !PROJECT_PATTERN.test(project))) ||
    typeof secret !== "string" || secret.trim() !== secret || !SECRET_NAME_PATTERN.test(secret) ||
    typeof host !== "string" || host.trim() !== host || !/^[a-z0-9.-]{1,253}$/.test(host) ||
    !Number.isInteger(port) || port < 1 || port > 65535 ||
    typeof method !== "string" || method.trim() !== method || !/^[A-Z][A-Z0-9-]{0,31}$/.test(method) ||
    (path === undefined ? pathRedacted !== true : pathRedacted !== undefined || !isPolicyPath(path)) ||
    ![JSON.stringify(["once", "deny"]), JSON.stringify(["once", "session", "deny"])].includes(JSON.stringify(allowedDecisions)) ||
    Object.keys(extra).length) return null;
  return { ...body, expiry };
}

function validSlackSignature(headers, bytes, secret) {
  const ts = headers["x-slack-request-timestamp"];
  const signature = headers["x-slack-signature"];
  if (typeof ts !== "string" || !/^[0-9]{10}$/.test(ts) || Math.abs(Date.now() - Number(ts) * 1000) > SLACK_WINDOW ||
    typeof signature !== "string" || !/^v0=[a-f0-9]{64}$/.test(signature)) return false;
  const expected = createHmac("sha256", secret).update(`v0:${ts}:`).update(bytes).digest();
  const received = Buffer.from(signature.slice(3), "hex");
  return received.length === expected.length && timingSafeEqual(expected, received);
}

async function readBody(req) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > MAX_BODY) return null;
    chunks.push(chunk);
  }
  return Buffer.concat(chunks, size);
}

function plain(text) {
  return { type: "plain_text", text };
}

function messageBlocks(approval, status) {
  const target = `${approval.method} https://${approval.host}${approval.port === 443 ? "" : `:${approval.port}`}`;
  const text = [
    `Credential: ${approval.secret}`, ...(approval.project ? [`Project: ${approval.project}`] : []),
    `Request: ${target}${approval.path ?? " (path withheld)"}`, `Expires: ${approval.expiresAt}`,
  ].join("\n");
  const blocks = [];
  for (let offset = 0; offset < text.length; offset += 2500) {
    blocks.push({ type: "section", text: plain(text.slice(offset, offset + 2500)) });
  }
  if (status) {
    blocks.push({ type: "section", text: plain(status) });
  } else {
    blocks.push({
      type: "actions", block_id: approval.requestId,
      elements: approval.allowedDecisions.map((decision) => ({
        type: "button", action_id: ACTION_PREFIX + decision, value: approval.requestId, text: plain(decisions[decision]),
      })),
    });
  }
  return blocks;
}

function send(res, status, body, headers) {
  if (res.destroyed || res.writableEnded) return;
  res.writeHead(status, headers);
  res.end(body);
}

/** Serve a signed broker request and Slack's independently authenticated click. */
export function createSlackApprovalRelay({ env = process.env, fetcher = fetch, warn = () => {} } = {}) {
  const config = relayConfig(env);
  const requests = new Map();
  const slackCalls = new Set();

  async function slack(method, payload) {
    const controller = new AbortController();
    slackCalls.add(controller);
    const timer = setTimeout(() => controller.abort(), 5000);
    try {
      const response = await fetcher(`https://slack.com/api/${method}`, {
        method: "POST", redirect: "error", signal: controller.signal,
        headers: { authorization: `Bearer ${config.token}`, "content-type": "application/json" },
        body: JSON.stringify(payload),
      });
      if (!response.ok) {
        await response.body?.cancel();
        return null;
      }
      const result = await response.json();
      return result?.ok === true ? result : null;
    } catch {
      return null;
    } finally {
      clearTimeout(timer);
      slackCalls.delete(controller);
    }
  }

  function updateMessage(entry) {
    if (!entry.messageTs || !entry.status) return;
    void slack("chat.update", {
      channel: config.channel, ts: entry.messageTs, text: `RabbitLock approval: ${entry.status}`,
      blocks: messageBlocks(entry.approval, entry.status),
    }).then((result) => {
      if (!result) warn("Slack could not update an approval message.");
    });
  }

  function finish(entry, status, httpStatus, decision, user) {
    if (entry.status) return;
    entry.status = status;
    if (decision) {
      const body = Buffer.from(JSON.stringify({
        version: 1, requestId: entry.approval.requestId, decision, actor: `slack:${config.team}:${user}`, channel: "slack",
      }));
      send(entry.response, 200, body, {
        [APPROVAL_SIGNATURE]: signApproval(config.receiverKey, "response", body),
        "content-type": "application/json", "cache-control": "no-store",
      });
    } else send(entry.response, httpStatus);
    updateMessage(entry);
  }

  async function brokerRequest(req, res, bytes) {
    if (!verifyApproval(config.brokerKey, "request", bytes, req.headers[APPROVAL_SIGNATURE])) return send(res, 401);
    let approval;
    try {
      approval = validRequest(bytes.toString("utf8"));
    } catch {
      return send(res, 400);
    }
    if (!approval) return send(res, 400);
    if (requests.has(approval.requestId)) return send(res, 409);
    if (requests.size >= MAX_TRACKED_REQUESTS) return send(res, 503);
    const entry = { approval, response: res };
    requests.set(approval.requestId, entry);
    entry.timer = setTimeout(() => {
      requests.delete(approval.requestId);
      finish(entry, "Expired", 408);
    }, Math.max(0, approval.expiry - Date.now()));
    res.once("close", () => finish(entry, "Cancelled", 408));

    const posted = await slack("chat.postMessage", {
      channel: config.channel, text: "RabbitLock credential approval request",
      blocks: messageBlocks(approval), unfurl_links: false, unfurl_media: false,
    });
    if (posted?.channel !== config.channel || typeof posted.ts !== "string" || !/^\d+\.\d{6}$/.test(posted.ts)) {
      finish(entry, "Delivery failed", 502);
      return;
    }
    entry.messageTs = posted.ts;
    updateMessage(entry);
  }

  function slackAction(req, res, bytes) {
    if (!validSlackSignature(req.headers, bytes, config.signingSecret)) return send(res, 401);
    let payload;
    try {
      const form = new URLSearchParams(bytes.toString("utf8"));
      if (form.getAll("payload").length !== 1) return send(res, 400);
      payload = JSON.parse(form.get("payload"));
    } catch {
      return send(res, 400);
    }
    const action = payload?.actions?.[0];
    const user = payload?.user?.id;
    const container = payload?.container;
    if (payload?.type !== "block_actions" || payload.team?.id !== config.team || payload.api_app_id !== config.app ||
      !config.approvers.has(user) || !Array.isArray(payload.actions) || payload.actions.length !== 1 ||
      container?.type !== "message" || container.channel_id !== config.channel ||
      (payload.channel !== undefined && payload.channel?.id !== config.channel) ||
      action?.type !== "button" || typeof action.action_id !== "string" || !action.action_id.startsWith(ACTION_PREFIX)) return send(res, 200);
    const entry = requests.get(action.value);
    const decision = action.action_id.slice(ACTION_PREFIX.length);
    if (!entry || entry.status || Date.now() >= entry.approval.expiry || !entry.messageTs ||
      container.message_ts !== entry.messageTs || action.block_id !== entry.approval.requestId ||
      !entry.approval.allowedDecisions.includes(decision)) return send(res, 200);

    send(res, 200);
    const status = decision === "deny" ? "Denied" : decision === "session" ? "Approved for session" : "Approved once";
    finish(entry, `${status} by ${user}`, 200, decision, user);
  }

  async function handle(req, res) {
    if (req.method !== "POST") return send(res, 404);
    const type = req.headers["content-type"]?.split(";")[0].trim();
    const route = req.url === "/approvals" && type === "application/json" ? brokerRequest :
      req.url === "/slack/actions" && type === "application/x-www-form-urlencoded" ? slackAction : null;
    if (!route) return send(res, 404);
    const bytes = await readBody(req);
    if (!bytes) return send(res, 413);
    if (!res.destroyed) await route(req, res, bytes);
  }

  const server = http.createServer({ headersTimeout: 15000, requestTimeout: 15000 }, (req, res) => {
    handle(req, res).catch(() => send(res, 500));
  });
  return {
    server,
    async close() {
      for (const entry of requests.values()) {
        clearTimeout(entry.timer);
        finish(entry, "Relay stopped", 503);
      }
      requests.clear();
      for (const controller of slackCalls) controller.abort();
      await new Promise((resolve) => {
        server.close(resolve);
        server.closeAllConnections();
      });
    },
  };
}
