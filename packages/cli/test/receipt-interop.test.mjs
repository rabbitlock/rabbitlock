import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { createReceiptWriter, readReceipts } from "../src/receipts.mjs";

const cli = fileURLToPath(new URL("../bin/rabbitlock.mjs", import.meta.url));
const seed = "a".repeat(64);
const stamp = "2026-11-24T20:00:00.123Z";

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

test("exports the verified snapshot as exact JSONL, OTLP logs, and OCSF", (t) => {
  const work = fixture(t);
  const { log, run } = work;
  const legacy = '{"ts":"2026-11-24T20:00:00.123Z","session":"old","decision":"generated"}\n';
  fs.writeFileSync(log, legacy);
  const receipt = createReceiptWriter(log, "session", {}, seed);
  receipt({ decision: "session_start" });
  receipt({ decision: "injected", host: "api.example.com", method: "GET", path: "/items", status: 202, secrets: ["API_KEY"] });
  receipt({ decision: "blocked_request", host: "api.example.com", method: "POST", path: "/items" });
  receipt({ decision: "blocked_egress", host: "evil.example", port: 443, method: "CONNECT" });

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
  assert.deepEqual(events.map(({ type_uid }) => type_uid), [300401, 600203, 400203, 400206, 400201]);
  assert.equal(events[2].metadata.version, "1.7.0");
  assert.equal(events[2].http_request.url.path, "/items");
  assert.equal(events[2].action_id, 1);
  assert.equal(events[3].action_id, 2);
  assert.equal(events[4].action_id, 2);
  assert.equal(events[4].dst_endpoint.hostname, "evil.example");
  assert.equal(events[2].unmapped.rabbitlock.signature, readReceipts(log)[2].signature);

  fs.writeFileSync(log, binary.replace("/items", "/replacement"));
  for (const format of ["jsonl", "otlp", "ocsf"]) {
    const result = run(["export", "--format", format]);
    assert.equal(result.status, 1);
    assert.equal(result.stdout, "");
    assert.match(result.stderr, /receipt chain/i);
  }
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
  receipt({ decision: "blocked_egress", host: "evil.example", port: 443, method: "CONNECT" });
  receipt({ decision: "scrubbed_response", host: "api.example.com", method: "GET", path: "/echo", status: 200, count: 1 });
  receipt({ decision: "session_end", exitCode: 0 });
  const lines = ok(run(["export", "--format", "ocsf"])).trim().split("\n");
  assert.equal(lines.length, 7);
  for (const line of lines) {
    const result = spawnSync(process.env.RABBITLOCK_OCSF_TOOLKIT, [
      "--schema", process.env.RABBITLOCK_OCSF_SCHEMA, "--event", "-", "--validate",
      "--fail-on-validation-errors", "--report-output", "-",
    ], { input: line + "\n", encoding: "utf8" });
    assert.equal(result.status, 0, result.stderr + result.stdout);
  }
});
