import assert from "node:assert/strict";
import { execFile, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

import { createReceiptWriter, readReceipts } from "../src/receipts.mjs";

const cli = fileURLToPath(new URL("../bin/rabbitlock.mjs", import.meta.url));
const seed = "a".repeat(64);
const stamp = "2026-11-24T20:00:00.123Z";
const stampNanos = String(BigInt(Date.parse(stamp)) * 1000000n + 457n);
const privateValue = "test-private-payload";
const privateEmail = "private@example.invalid";
const codexName = "codex.network_proxy.policy_decision";

function fixture(t) {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "rl-receipt-interop-"));
  const previous = process.env.RABBITLOCK_HOME;
  const home = path.join(cwd, "home");
  process.env.RABBITLOCK_HOME = home;
  t.after(() => {
    if (previous === undefined) delete process.env.RABBITLOCK_HOME;
    else process.env.RABBITLOCK_HOME = previous;
    fs.rmSync(cwd, { recursive: true, force: true });
  });
  fs.writeFileSync(path.join(cwd, "rabbitlock.agent.yaml"), "version: 2\nreceipts: receipts.jsonl\n");
  const env = { ...process.env, RABBITLOCK_HOME: home, RABBITLOCK_SEED_HEX: seed };
  return {
    cwd,
    env,
    log: path.join(cwd, "receipts.jsonl"),
    run: (args, input) => spawnSync(process.execPath, [cli, "receipts", ...args], { cwd, env, input, encoding: "utf8" }),
  };
}

function ok(result) {
  assert.equal(result.status, 0, result.stderr);
  return result.stdout;
}

function codexExport(eventName = codexName) {
  const record = {
    eventName,
    timeUnixNano: stampNanos,
    attributes: [
      { key: "network.policy.decision", value: { stringValue: "deny" } },
      { key: "network.policy.scope", value: { stringValue: "domain" } },
      { key: "network.policy.source", value: { stringValue: "baseline_policy" } },
      { key: "server.address", value: { stringValue: "api.example.com" } },
      { key: "server.port", value: { intValue: "443" } },
      { key: "http.request.method", value: { stringValue: "CONNECT" } },
      { key: "user.account_id", value: { stringValue: privateEmail } },
    ],
    body: { stringValue: privateValue },
  };
  return { resourceLogs: [{ scopeLogs: [{ logRecords: [record] }] }] };
}

function dockerExport() {
  return {
    allowed: [{
      count: 4, host: "[2001:db8::1]:443", first_seen: "2026-11-24T19:00:00Z", last_seen: stamp, sandbox_id: "sandbox-a",
    }],
    blocked: [{ count: 2, host: "<further blocked attempts>", last_seen: stamp }],
  };
}

function cursorPage() {
  return { events: [
    {
      event_type: "cloud_agent_secret", event_id: "some-credential-event", timestamp: stamp, user_email: privateEmail,
      event_data: { action: "update", secret_name: privateValue },
    },
    { event_type: "login", event_id: "irrelevant", timestamp: stamp },
  ] };
}

function daytonaPage() {
  return {
    items: [{
      id: "some-daytona-event", createdAt: stamp, action: "create", targetType: "secret",
      statusCode: 201, actorEmail: privateEmail, metadata: { secret_value: privateValue },
    }],
    total: 1, page: 1, totalPages: 1,
  };
}

test("exports the verified snapshot as exact JSONL, OTLP logs, and OCSF", (t) => {
  const work = fixture(t);
  const { log, run } = work;
  const legacy = '{"ts":"2026-11-24T20:00:00.123Z","session":"old","decision":"generated"}\n';
  fs.writeFileSync(log, legacy);
  const receipt = createReceiptWriter(log, "session", {}, seed);
  receipt({ decision: "session_start" });
  receipt({ decision: "injected", host: "api.example.com", method: "GET", path: "/items", status: 202, secrets: ["API_KEY"] });
  receipt({ decision: "blocked_request", host: "api.example.com", method: "POST", path: "/items" });
  receipt({ decision: "config_check", status: "modified", target: "codex" });

  const binary = ok(run(["export", "--format", "jsonl"]));
  assert.equal(binary, fs.readFileSync(log, "utf8"));

  const lines = JSON.parse(ok(run(["export", "--format", "otlp"]))).resourceLogs[0].scopeLogs[0].logRecords;
  assert.equal(lines.length, 5);
  assert.equal(lines[0].timeUnixNano, String(BigInt(Date.parse(stamp)) * 1000000n));
  assert.deepEqual(lines[0].attributes.find(({ key }) => key === "rabbitlock.receipt.signed").value, { boolValue: false });
  assert.equal(lines[2].eventName, "rabbitlock.receipt.injected");
  assert.equal(lines[3].severityNumber, 13);
  assert.equal(lines[4].severityNumber, 13);
  assert.deepEqual(
    lines[2].attributes.find(({ key }) => key === "http.response.status_code").value, { intValue: "202" },
  );

  const events = ok(run(["export", "--format", "ocsf"])).trim().split("\n").map(JSON.parse);
  assert.deepEqual(events.map(({ type_uid }) => type_uid), [300401, 600203, 400203, 400206, 300402]);
  assert.equal(events[2].metadata.version, "1.7.0");
  assert.equal(events[2].http_request.url.path, "/items");
  assert.equal(events[2].action_id, 1);
  assert.equal(events[3].action_id, 2);
  assert.equal(events[2].unmapped.rabbitlock.signature, readReceipts(log)[2].signature);

  fs.writeFileSync(log, binary.replace("/items", "/replacement"));
  for (const format of ["jsonl", "otlp", "ocsf"]) {
    const result = run(["export", "--format", format]);
    assert.equal(result.status, 1);
    assert.equal(result.stdout, "");
    assert.match(result.stderr, /receipt chain/i);
  }
});

test("imports four native sources as signed observations, strips unrelated fields, and deduplicates", (t) => {
  const { cwd, log, run } = fixture(t);
  const docker = path.join(cwd, "docker.json");
  fs.writeFileSync(docker, JSON.stringify(dockerExport()));
  const ingest = (source, value) => ok(run(["ingest", "--source", source, "-"], JSON.stringify(value)));
  assert.match(ingest("codex", codexExport()), /Imported 1 codex/);
  assert.match(ingest("codex", codexExport()), /Imported 0 codex.*1 already recorded/);
  assert.match(ingest("codex", codexExport("codex.message")), /No matching platform events/);
  assert.match(ok(run(["ingest", "--source", "docker-sbx", docker])), /Imported 2 docker-sbx/);
  assert.match(ingest("cursor", cursorPage()), /Imported 1 cursor/);
  const cursorStream = [
    { metadata: { id: "some-credential-event", timestamp: stamp }, cloud_agent_secret: { action: "update" } },
    { metadata: { id: "one-read", timestamp: stamp }, cloud_agent_secret_read: { secret_count: 3, environment_id: privateValue } },
  ].map((row) => JSON.stringify(row)).join("\n");
  assert.match(ok(run(["ingest", "--source", "cursor", "-"], cursorStream)), /Imported 1 cursor.*1 already recorded/);
  assert.match(ingest("daytona", daytonaPage()), /Imported 1 daytona/);

  assert.match(ok(run(["verify"])), /Verified 6 signed/);
  const entries = readReceipts(log);
  assert.deepEqual(entries.map(({ target }) => target), ["codex", "docker-sbx", "docker-sbx", "cursor", "cursor", "daytona"]);
  for (const { decision, target, secrets, sourceEventId } of entries) {
    assert.equal(decision, "platform_event", target);
    assert.equal(secrets, undefined, target);
    assert.match(sourceEventId, /^[a-f0-9]{64}$/);
  }
  assert.equal(entries[0].sourceTimeUnixNano, stampNanos);
  assert.equal(entries[1].requestCount, 4);
  assert.match(entries[1].sourceGroupId, /^[a-f0-9]{64}$/);
  assert.match(entries[1].sourceEndpointId, /^[a-f0-9]{64}$/);
  assert.equal(entries[2].host, undefined);
  assert.equal(entries[4].secretsLoaded, 3);
  for (const format of ["jsonl", "otlp", "ocsf"]) {
    const payload = ok(run(["export", "--format", format]));
    assert.ok(!payload.includes(privateValue));
    assert.ok(!payload.includes(privateEmail));
  }
  const records = JSON.parse(ok(run(["export", "--format", "otlp"]))).resourceLogs[0].scopeLogs[0].logRecords;
  assert.equal(records[0].timeUnixNano, stampNanos);
  const display = ok(run([]));
  assert.match(display, /CONNECT api\.example\.com/);
  assert.doesNotMatch(display, /undefined/);

  const invalid = run(["ingest", "--source", "cursor", "-"], JSON.stringify({ events: [{ event_type: "cloud_agent_secret" }] }));
  assert.equal(invalid.status, 1);
  assert.equal(readReceipts(log).length, 6);
});

test("concurrent imports write one receipt for the same native event", async (t) => {
  const { cwd, env, log } = fixture(t);
  const input = path.join(cwd, "daytona-page.json");
  fs.writeFileSync(input, JSON.stringify(daytonaPage()));
  const run = promisify(execFile);
  await Promise.all(Array.from({ length: 3 }, () => run(
    process.execPath, [cli, "receipts", "ingest", "--source", "daytona", input], { cwd, env },
  )));
  assert.equal(readReceipts(log).length, 1);
});

test("exported events validate against compiled upstream OCSF 1.7.0", {
  skip: !process.env.RABBITLOCK_OCSF_SCHEMA || !process.env.RABBITLOCK_OCSF_TOOLKIT,
}, (t) => {
  const { log, run } = fixture(t);
  const receipt = createReceiptWriter(log, "session", {}, seed);
  receipt({ decision: "session_start" });
  receipt({ decision: "injected", host: "api.example.com", method: "GET", path: "/items", status: 200 });
  receipt({ decision: "blocked_request", host: "api.example.com", method: "POST", path: "/items" });
  receipt({
    decision: "approval_granted", host: "api.example.com", method: "POST", path: "/items",
    approval: { channel: "terminal", result: "once", reason: "operator", actor: "uid:1001" },
  });
  receipt({ decision: "config_check", status: "current", target: "codex" });
  for (const [source, doc] of [["codex", codexExport()], ["docker-sbx", dockerExport()], ["cursor", cursorPage()], ["daytona", daytonaPage()]]) {
    ok(run(["ingest", "--source", source, "-"], JSON.stringify(doc)));
  }
  const lines = ok(run(["export", "--format", "ocsf"])).trim().split("\n");
  assert.equal(lines.length, 10);
  for (const line of lines) {
    const result = spawnSync(process.env.RABBITLOCK_OCSF_TOOLKIT, [
      "--schema", process.env.RABBITLOCK_OCSF_SCHEMA, "--event", "-", "--validate",
      "--fail-on-validation-errors", "--report-output", "-",
    ], { input: line + "\n", encoding: "utf8" });
    assert.equal(result.status, 0, result.stderr + result.stdout);
  }
});
