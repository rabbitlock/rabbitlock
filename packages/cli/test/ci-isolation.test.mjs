import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";

import { readReceipts } from "../src/receipts.mjs";
import { startFakeCloud, startFakeGitHubApi } from "./cloud-helpers.mjs";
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

const AGENT = `
import fs from "node:fs";
const out = {};
let found = [];
for (const pid of fs.readdirSync("/proc").filter((p) => /^\\d+$/.test(p))) {
  try {
    const text = fs.readFileSync(\`/proc/\${pid}/environ\`, "latin1");
    for (const needle of ["job-token", "oidc-request-token", "ghs_MintedToken"]) if (text.includes(needle)) found.push(needle);
  } catch {}
}
out.procEnv = found.length ? found.join(",") : "none";
const headers = { authorization: \`Bearer \${process.env.GITHUB_TOKEN}\` };
try {
  const r = await fetch("https://api.rabbitlock.test/repos/o/r/git/refs/heads/x", { method: "DELETE", headers, signal: AbortSignal.timeout(30000) });
  out.delete = String(r.status);
} catch (e) { out.delete = "failed " + (e.cause?.code ?? e.message); }
console.log("AGENT_RESULT " + JSON.stringify(out));
`;

test("ci run (user isolation) --cloud: minted token, PR-comment approval, nothing the guard holds is readable", { skip: !enabled && "set RABBITLOCK_TEST_ISOLATION=1 on Linux" }, async () => {
  const root = tmpRoot("rl-ci-iso-approve-");
  const upstream = await startFakeGitHub(root);
  const api = await startFakeGitHubApi();
  const cloud = await startFakeCloud();
  try {
    cloud.state.orgPolicy = "version: 2\napprovals: { out_of_policy: ask }\nsecrets:\n  GITHUB_TOKEN:\n    hosts: [api.rabbitlock.test]\n    requests: [{ methods: [GET] }]\n";
    api.state.permissions = { maint: "write" };
    api.state.onComment = (comment, state) => {
      const id = /\/rabbitlock approve (rl-[0-9a-f]{8})/.exec(comment.body)[1];
      setTimeout(() => state.addComment("maint", `/rabbitlock approve ${id}`), 30);
    };
    const workspace = makeWorkspace(root);
    fs.rmSync(path.join(workspace, ".github", "rabbitlock.yml"));
    fs.writeFileSync(path.join(workspace, "agent.mjs"), AGENT);
    const event = path.join(root, "event.json");
    fs.writeFileSync(event, JSON.stringify({ pull_request: { number: 1, user: { login: "c" }, head: { repo: { full_name: "o/r" } }, base: { repo: { full_name: "o/r" } } } }));
    const { GITHUB_TOKEN: _unused, ...env } = ciEnv(root, upstream, {
      ...cloud.env, GITHUB_EVENT_PATH: event, GITHUB_API_URL: api.url, RABBITLOCK_GITHUB_TOKEN: "job-token", RABBITLOCK_APPROVAL_POLL_MS: "20",
    });
    const receipts = path.join(root, "runner-temp", "receipts.jsonl");
    const { code, stdout, stderr } = await run(process.execPath, [
      CLI, "ci", "run", "--receipts", receipts, "--policy", ".github/rabbitlock.yml", "--cloud", "--github-token-permissions", "contents:read",
      "--", process.execPath, "agent.mjs",
    ], { cwd: workspace, env });
    assert.equal(code, 0, stderr + stdout);
    const line = stdout.split("\n").find((l) => l.startsWith("AGENT_RESULT "));
    const result = JSON.parse(line.slice("AGENT_RESULT ".length));
    assert.equal(result.procEnv, "none");
    assert.equal(result.delete, "200");
    assert.equal(upstream.seen.find((r) => r.method === "DELETE").authorization, `Bearer ${cloud.state.mint.token}`);
    assert.equal(readReceipts(receipts).find((r) => r.decision === "approval_granted").approval.approver.login, "maint");
    assert.equal(cloud.state.runs.length, 1);
  } finally {
    upstream.server.close();
    api.close();
    cloud.close();
  }
});
