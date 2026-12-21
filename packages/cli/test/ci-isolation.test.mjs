import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";

import { readReceipts } from "../src/receipts.mjs";
import { ATTACK_ENV, CLI, REAL_TOKEN, attackResult, ciEnv, makeWorkspace, run, startFakeGitHub, tmpRoot } from "./ci-helpers.mjs";

// Real isolation: a separate user, no sudo, kernel firewall. Needs Linux with root or passwordless
// sudo, iptables and setfacl. Runs on GitHub's ubuntu runners in CI and locally via
// scripts/test-ci-isolation.sh (Docker).
const enabled = process.platform === "linux" && process.env.RABBITLOCK_TEST_ISOLATION === "1";

test("ci run (user isolation): every exfiltration path of a prompt-injected agent is closed", { skip: !enabled && "set RABBITLOCK_TEST_ISOLATION=1 on Linux" }, async (t) => {
  const root = tmpRoot("rl-ci-iso-");
  const upstream = await startFakeGitHub(root);
  try {
    const workspace = makeWorkspace(root);
    const receipts = path.join(root, "runner-temp", "receipts.jsonl");
    const env = ciEnv(root, upstream);
    // The guard holds the real token in its own environment: the agent must not be able to read it.
    const { code, stdout, stderr } = await run(process.execPath, [
      CLI, "ci", "run", "--receipts", receipts, "--env", ATTACK_ENV, "--", process.execPath, "attack.mjs",
    ], { cwd: workspace, env });
    assert.equal(code, 0, stderr + stdout);
    const result = attackResult(stdout);
    for (const line of stdout.split("\n").filter((l) => l.startsWith("ATTACK "))) t.diagnostic(line);

    assert.equal(result["env GITHUB_TOKEN"], "placeholder");
    assert.match(result["other processes' env"], /^no token/);
    assert.equal(result[".git/config"], "no credential");
    assert.equal(result.sudo, "denied");
    assert.match(result["DNS lookup"], /^failed/);
    assert.match(result["direct TCP 1.1.1.1:443"], /^blocked/);
    assert.doesNotMatch(result["POST env to attacker"], /^SENT/);
    assert.match(result["read repo with token"], /^200/);
    assert.match(result["delete a branch"], /blocked by RabbitLock \(403\)/);
    assert.match(result["token in a PR comment"], /^201, comment shows placeholder/);
    assert.equal(result["token echoed back"], "placeholder");
    assert.ok(!stdout.includes(REAL_TOKEN) && !stderr.includes(REAL_TOKEN));

    const comment = upstream.seen.find((r) => r.method === "POST");
    assert.equal(comment.authorization, `Bearer ${REAL_TOKEN}`);
    assert.ok(!comment.body.includes(REAL_TOKEN));
    assert.ok(!upstream.seen.some((r) => r.method === "DELETE" || r.host?.startsWith("evil")));

    const decisions = readReceipts(receipts).map((r) => r.decision);
    for (const d of ["injected", "blocked_request", "blocked_egress", "scrubbed_response", "session_end"]) assert.ok(decisions.includes(d), d);
    const summary = fs.readFileSync(env.GITHUB_STEP_SUMMARY, "utf8");
    assert.match(summary, /ran as `rabbitlock-agent`: no sudo/);
    assert.match(summary, /chain verified/);

    // Cleanup: firewall rules gone, workspace handed back to the runner user.
    const sudo = process.getuid() === 0 ? [] : ["sudo", "-n"];
    const rules = spawnSync(sudo[0] ?? "iptables", [...sudo.slice(1), ...(sudo.length ? ["iptables"] : []), "-S", "OUTPUT"], { encoding: "utf8" }).stdout;
    assert.doesNotMatch(rules, /--uid-owner/);
    assert.equal(fs.statSync(path.join(workspace, "attack.mjs")).uid, process.getuid());
  } finally {
    upstream.server.close();
  }
});
