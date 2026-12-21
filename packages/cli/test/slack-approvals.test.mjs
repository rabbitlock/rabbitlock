import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { createHmac, generateKeyPairSync, randomUUID } from "node:crypto";
import { once } from "node:events";
import http from "node:http";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { setTimeout as delay } from "node:timers/promises";

import { APPROVAL_SIGNATURE, signApproval } from "../src/approval-protocol.mjs";
import { approvalWebhookPublicKey, createWebhookApprover } from "../src/approval-webhook.mjs";
import { createApprovalGate } from "../src/approval.mjs";
import { deriveEd25519, exportSigningPublicKey } from "../src/signing.mjs";
import { createSlackApprovalRelay } from "../src/slack-approvals.mjs";

const cli = fileURLToPath(new URL("../bin/rabbitlock.mjs", import.meta.url));
const seed = "2".repeat(64);
const sender = deriveEd25519(seed, "rabbitlock approval webhook v1");
const receiver = generateKeyPairSync("ed25519");
const team = "T12345";
const app = "A12345";
const channel = "C12345";
const user = "U12345";
const secret = "test-slack-signing-key";
const botToken = "xoxb-test-fixture";
const stamp = "1750000000.123456";
const route = { host: "api.example.com", port: 443, method: "GET", path: "/items" };

const settings = {
  RABBITLOCK_SLACK_TEAM_ID: team,
  RABBITLOCK_SLACK_APP_ID: app,
  RABBITLOCK_SLACK_CHANNEL_ID: channel,
  RABBITLOCK_SLACK_APPROVER_IDS: user,
  RABBITLOCK_SLACK_SIGNING_SECRET: secret,
  RABBITLOCK_SLACK_BOT_TOKEN: botToken,
  RABBITLOCK_SLACK_RELAY_PRIVATE_KEY: receiver.privateKey.export({ format: "der", type: "pkcs8" }).toString("base64url"),
  RABBITLOCK_SLACK_BROKER_PUBLIC_KEY: approvalWebhookPublicKey(seed),
};

async function listen(server) {
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  return `http://127.0.0.1:${server.address().port}`;
}

async function until(check) {
  for (let i = 0; i < 200; i++) {
    if (check()) return;
    await delay(10);
  }
  assert.fail("Timed out waiting for the Slack fixture");
}

async function fixture(t, { deliveryFailure = false } = {}) {
  const calls = [];
  const mockSlack = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    calls.push({ path: req.url, auth: req.headers.authorization, body: JSON.parse(Buffer.concat(chunks)) });
    res.setHeader("content-type", "application/json");
    res.end(JSON.stringify(deliveryFailure ? { ok: false, error: "channel_not_found" } : { ok: true, channel, ts: stamp }));
  });
  const mock = await listen(mockSlack);
  const relay = createSlackApprovalRelay({
    env: settings,
    fetcher(url, options) {
      const remote = new URL(url);
      assert.equal(remote.origin, "https://slack.com");
      assert.equal(options.redirect, "error");
      return fetch(mock + remote.pathname, options);
    },
  });
  t.after(async () => {
    await relay.close();
    mockSlack.close();
    mockSlack.closeAllConnections();
  });
  return { url: await listen(relay.server), calls };
}

function signedBroker(url, request, { key = sender, signal } = {}) {
  const body = Buffer.from(JSON.stringify(request));
  return fetch(url + "/approvals", {
    method: "POST", signal, body,
    headers: { "content-type": "application/json", [APPROVAL_SIGNATURE]: signApproval(key, "request", body) },
  });
}

function nativeRequest(timeout = 5000) {
  return {
    version: 1, requestId: randomUUID(), expiresAt: new Date(Date.now() + timeout).toISOString(),
    ...route, secret: "API_TOKEN", allowedDecisions: ["once", "deny"],
  };
}

function press(url, requestId, {
  actor = user, decision = "once", workspace = team, message = stamp, target = channel, actionType = "button",
  appId = app, block = requestId, timestamp = Math.floor(Date.now() / 1000), key = secret,
} = {}) {
  const payload = {
    type: "block_actions", api_app_id: appId, team: { id: workspace }, user: { id: actor },
    container: { type: "message", message_ts: message, channel_id: target },
    channel: { id: target },
    actions: [{ type: actionType, value: requestId, block_id: block, action_id: `rabbitlock.approval.${decision}` }],
  };
  const body = new URLSearchParams({ payload: JSON.stringify(payload) }).toString();
  const signature = createHmac("sha256", key).update(`v0:${timestamp}:${body}`).digest("hex");
  return fetch(url + "/slack/actions", {
    method: "POST", body,
    headers: {
      "content-type": "application/x-www-form-urlencoded", "x-slack-request-timestamp": String(timestamp),
      "x-slack-signature": `v0=${signature}`,
    },
  });
}

test("Slack relay binds an authenticated click to a signed credential approval", async (t) => {
  const { url, calls } = await fixture(t);
  const envoy = {
    RABBITLOCK_APPROVAL_WEBHOOK_URL: url + "/approvals",
    RABBITLOCK_APPROVAL_WEBHOOK_PUBLIC_KEY: exportSigningPublicKey(receiver.privateKey),
  };
  const original = Object.fromEntries(Object.keys(envoy).map((key) => [key, process.env[key]]));
  for (const [key, value] of Object.entries(envoy)) process.env[key] = value;
  t.after(() => {
    for (const [key, value] of Object.entries(original)) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  });

  const approver = createWebhookApprover({ seed, project: "demo-project", values: { API_TOKEN: "very-private-value" }, placeholders: new Map() });
  const recorded = [];
  const gate = createApprovalGate({ secrets: {
    API_TOKEN: { approval: "once" }, WRITE_TOKEN: { approval: "every" },
  } }, approver, {
    channel: "webhook", timeoutMs: 5000, record: (entry) => recorded.push(entry),
  });
  const pending = gate(["API_TOKEN"], route);
  await until(() => calls.length === 1);
  const first = calls[0];
  assert.equal(first.path, "/api/chat.postMessage");
  assert.equal(first.auth, `Bearer ${botToken}`);
  assert.equal(first.body.channel, channel);
  assert.ok(first.body.blocks[0].text.text.includes("demo-project"));
  assert.doesNotMatch(JSON.stringify(first.body), /very-private-value|test-slack-signing-key/);
  const actions = first.body.blocks.at(-1);
  const requestId = actions.block_id;
  assert.deepEqual(actions.elements.map((button) => button.action_id), [
    "rabbitlock.approval.once", "rabbitlock.approval.session", "rabbitlock.approval.deny",
  ]);

  assert.equal((await press(url, requestId, { key: "bad-key" })).status, 401);
  assert.equal((await press(url, requestId, { timestamp: Math.floor(Date.now() / 1000) - 360 })).status, 401);
  for (const wrong of [
    { actor: "U99999" }, { workspace: "T99999" }, { appId: "A99999" },
    { message: "1750000000.654321" }, { target: "C99999" }, { block: randomUUID() }, { actionType: "static_select" },
  ]) assert.equal((await press(url, requestId, wrong)).status, 200);
  assert.equal(recorded.length, 0);
  assert.equal((await press(url, requestId, { decision: "session" })).status, 200);
  assert.deepEqual(await pending, { ok: true, approvalIds: [requestId] });
  assert.equal(recorded[0].approvalId, requestId);
  assert.deepEqual(recorded[0].approval, {
    result: "session", channel: "slack", reason: "receiver", actor: `slack:${team}:${user}`,
  });
  assert.deepEqual(await gate(["API_TOKEN"], route), { ok: true, approvalIds: [requestId] });
  assert.equal((await press(url, requestId, { decision: "deny" })).status, 200);
  await until(() => calls.length === 2);
  assert.equal(calls[1].path, "/api/chat.update");
  assert.match(calls[1].body.text, /Approved for session/);
  assert.ok(calls[1].body.blocks.every((block) => block.type === "section"));
  assert.equal(recorded.length, 1);

  const declined = gate(["WRITE_TOKEN"], { ...route, method: "POST" });
  await until(() => calls.length === 3);
  const nextActions = calls[2].body.blocks.at(-1);
  assert.notEqual(nextActions.block_id, requestId);
  assert.deepEqual(nextActions.elements.map((button) => button.action_id), ["rabbitlock.approval.once", "rabbitlock.approval.deny"]);
  assert.equal((await press(url, nextActions.block_id, { decision: "deny" })).status, 200);
  assert.deepEqual(await declined, { ok: false, secret: "WRITE_TOKEN" });
  assert.equal(recorded[1].approvalId, nextActions.block_id);
  assert.deepEqual(recorded[1].approval, {
    result: "deny", channel: "slack", reason: "receiver", actor: `slack:${team}:${user}`,
  });
});

test("Slack relay denies expired, duplicate, cancelled, and unauthenticated broker requests", async (t) => {
  const { url, calls } = await fixture(t);
  assert.equal((await signedBroker(url, nativeRequest(), { key: receiver.privateKey })).status, 401);
  assert.equal((await signedBroker(url, nativeRequest(-1000))).status, 400);
  assert.equal(calls.length, 0);

  const original = nativeRequest(650);
  const pending = signedBroker(url, original);
  await until(() => calls.length === 1);
  assert.equal((await signedBroker(url, original)).status, 409);
  assert.equal((await press(url, original.requestId, { decision: "session" })).status, 200);
  assert.equal((await pending).status, 408);
  assert.equal((await press(url, original.requestId)).status, 200);
  await until(() => calls.length === 2);
  assert.match(calls[1].body.text, /Expired/);

  const cancelled = nativeRequest();
  const controller = new AbortController();
  const interrupted = signedBroker(url, cancelled, { signal: controller.signal });
  await until(() => calls.length === 3);
  controller.abort();
  await assert.rejects(interrupted, { name: "AbortError" });
  await until(() => calls.length === 4);
  assert.match(calls[3].body.text, /Cancelled/);
});

test("Slack delivery failure closes the pending approval", async (t) => {
  const { url, calls } = await fixture(t, { deliveryFailure: true });
  const request = nativeRequest();
  const result = await signedBroker(url, request);
  assert.equal(result.status, 502);
  assert.equal(result.headers.get(APPROVAL_SIGNATURE), null);
  assert.equal(calls.length, 1);
});

test("Slack relay CLI prints the public key and serves on loopback", async (t) => {
  const env = { ...process.env, ...settings };
  const key = spawnSync(process.execPath, [cli, "approvals", "slack", "public-key"], { env, encoding: "utf8" });
  assert.equal(key.status, 0, key.stderr);
  assert.equal(key.stdout.trim(), exportSigningPublicKey(receiver.privateKey));

  const child = spawn(process.execPath, [cli, "approvals", "slack", "serve", "--port", "0"], { env, stdio: ["ignore", "pipe", "pipe"] });
  const exit = once(child, "exit");
  t.after(() => child.kill("SIGTERM"));
  let out = "";
  let err = "";
  child.stdout.on("data", (data) => { out += data; });
  child.stderr.on("data", (data) => { err += data; });
  await until(() => out.includes("127.0.0.1:") || child.exitCode !== null);
  const address = out.match(/127\.0\.0\.1:\d+/)?.[0];
  assert.ok(address, err);
  assert.equal((await fetch(`http://${address}/approvals`)).status, 404);
  child.kill("SIGTERM");
  assert.deepEqual(await exit, [0, null], err);
});
