import assert from "node:assert/strict";
import { execFile, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

import { createReceiptWriter, readReceipts, verifyReceipts } from "../src/receipts.mjs";

const seed = "8".repeat(64);
const cli = fileURLToPath(new URL("../bin/rabbitlock.mjs", import.meta.url));
const implementation = new URL("../src/receipts.mjs", import.meta.url).href;

function fixture(t) {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "rl-receipts-"));
  const previous = process.env.RABBITLOCK_HOME;
  const home = path.join(cwd, "home");
  process.env.RABBITLOCK_HOME = home;
  t.after(() => {
    if (previous === undefined) delete process.env.RABBITLOCK_HOME;
    else process.env.RABBITLOCK_HOME = previous;
    fs.rmSync(cwd, { recursive: true, force: true });
  });
  fs.writeFileSync(path.join(cwd, "rabbitlock.agent.yaml"), "version: 2\nreceipts: receipts.jsonl\n");
  const env = { ...process.env };
  delete env.RABBITLOCK_SEED_HEX;
  delete env.RABBITLOCK_PASSPHRASE;
  return {
    cwd, env, log: path.join(cwd, "receipts.jsonl"),
    checkpoint: () => {
      const dir = path.join(home, "receipt-checkpoints");
      return path.join(dir, fs.readdirSync(dir).find((name) => name.endsWith(".json")));
    },
    run: (args) => spawnSync(process.execPath, [cli, ...args], { cwd, env, encoding: "utf8" }),
  };
}

test("signed receipts preserve legacy rows, redact before signing, and verify without a private key", (t) => {
  const { log, run, checkpoint } = fixture(t);
  const legacy = '{"ts":"2026-01-01T00:00:00.000Z","session":"old","decision":"session_start"}\n';
  fs.writeFileSync(log, legacy);
  const before = run(["receipts", "verify"]);
  assert.equal(before.status, 1);
  assert.match(before.stdout, /1 unsigned legacy/);

  const secret = 'test-value-"with quotes"';
  const receipt = createReceiptWriter(log, "session-new", { FIRST: secret }, seed);
  receipt({ decision: "injected", secrets: ["FIRST"], host: "api.example.com", path: "/" + secret });
  receipt({ decision: "session_end", exitCode: 0 });
  assert.ok(fs.readFileSync(log, "utf8").startsWith(legacy));
  const entries = readReceipts(log);
  assert.equal(entries[1].path, "/[REDACTED]");
  assert.ok(!fs.readFileSync(checkpoint(), "utf8").includes(secret));
  assert.equal(entries[1].version, 1);
  assert.equal(entries[1].sequence, 1);
  assert.equal(entries[2].sequence, 2);
  assert.equal(entries[2].logId, entries[1].logId);
  assert.match(entries[2].previousHash, /^[a-f0-9]{64}$/);
  const result = run(["receipts", "verify"]);
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /Verified 2 signed/);
  assert.match(result.stdout, /1 unsigned legacy/);

  const differentIdentity = createReceiptWriter(log, "new", {}, "9".repeat(64));
  assert.throws(() => differentIdentity({ decision: "session_start" }), /different RabbitLock identity/);
});

test("receipts verify rejects edits, deletion, reordering, forged checkpoints, and missing logs", (t) => {
  const { log, run, checkpoint } = fixture(t);
  const writer = createReceiptWriter(log, "session-one", {}, seed);
  for (const decision of ["session_start", "injected", "session_end"]) writer({ decision });
  const original = fs.readFileSync(log, "utf8");
  const [first, second, third] = original.trimEnd().split("\n");
  const attempts = [
    [first, second.replace("injected", "modified"), third],
    [first, third],
    [first, second],
    [second, third],
    [first, third, second],
    [first, second, third.replace("session_end", "session_end ")],
  ];
  for (const lines of attempts) {
    fs.writeFileSync(log, lines.join("\n") + "\n");
    const result = run(["receipts", "verify"]);
    assert.equal(result.status, 1, lines.join(", "));
    assert.match(result.stderr, /receipt chain|checkpoint|truncated/i);
  }
  fs.unlinkSync(log);
  assert.equal(run(["receipts", "verify"]).status, 1);

  fs.writeFileSync(log, original);
  const anchor = checkpoint();
  const saved = fs.readFileSync(anchor, "utf8");
  fs.writeFileSync(anchor, saved.replace('"sequence":3', '"sequence":2'));
  assert.throws(() => verifyReceipts(log), /checkpoint signature/);
  fs.unlinkSync(anchor);
  assert.throws(() => verifyReceipts(log), /original local checkpoint/);
});

test("a later writer completes a provably interrupted append", (t) => {
  const { log } = fixture(t);
  const writer = createReceiptWriter(log, "session-one", {}, seed);
  writer({ decision: "session_start" });
  const original = fs.writeFileSync;
  const hook = t.mock.method(fs, "writeFileSync", (target, contents, ...args) => {
    if (typeof target === "number" && Buffer.isBuffer(contents)) {
      original(target, contents.subarray(0, 35));
      throw new Error("simulated interrupted write");
    }
    return original(target, contents, ...args);
  });
  assert.throws(() => writer({ decision: "injected" }), /interrupted write/);
  hook.mock.restore();
  assert.throws(() => verifyReceipts(log), /incomplete|checkpoint/);

  const following = createReceiptWriter(log, "session-two", {}, seed);
  following({ decision: "session_end" });
  assert.deepEqual(verifyReceipts(log), { signed: 3, legacy: 0 });
  assert.deepEqual(readReceipts(log).map(({ decision }) => decision), ["session_start", "injected", "session_end"]);
});

test("concurrent processes append one continuous signed receipt chain", async (t) => {
  const { cwd, env, log } = fixture(t);
  const run = promisify(execFile);
  const script = `
import { createReceiptWriter } from ${JSON.stringify(implementation)};
const [log, session] = process.argv.slice(1);
const append = createReceiptWriter(log, session, {}, ${JSON.stringify(seed)});
for (let i = 0; i < 6; i++) append({ decision: "test", index: i });
`;
  await Promise.all(Array.from({ length: 4 }, (_, index) => run(
    process.execPath, ["--input-type=module", "--eval", script, log, `test-${index}`], { cwd, env },
  )));
  assert.deepEqual(verifyReceipts(log), { signed: 24, legacy: 0 });
  assert.equal(new Set(readReceipts(log).map(({ sequence }) => sequence)).size, 24);
});
