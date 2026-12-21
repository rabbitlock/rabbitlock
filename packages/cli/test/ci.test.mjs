import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";

import { buildCiEnv, findExposedValues, firewallCommands, isForbiddenEnv, persistedGitCredentials, summarize } from "../src/ci.mjs";
import { createScrubber, makePlaceholders } from "../src/placeholders.mjs";
import { parsePolicy } from "../src/policy.mjs";
import { readReceipts } from "../src/receipts.mjs";
import { ATTACK_ENV, CLI, REAL_TOKEN, attackResult, ciEnv, makeWorkspace, run, startFakeGitHub, tmpRoot } from "./ci-helpers.mjs";

const ca = { certPath: "/share/ca.pem", bundlePath: "/share/bundle.pem" };

test("ci env is an allowlist: runner tokens, file commands and real values never reach the agent", () => {
  const placeholders = makePlaceholders(["GITHUB_TOKEN"]);
  const env = buildCiEnv({
    PATH: "/usr/bin", GITHUB_REPOSITORY: "o/r", GITHUB_TOKEN: REAL_TOKEN, SOMETHING_ELSE: "x",
    ACTIONS_RUNTIME_TOKEN: "runtime", ACTIONS_ID_TOKEN_REQUEST_TOKEN: "oidc", GITHUB_ENV: "/tmp/env",
    INPUT_COMMAND: "claude", MODEL: "opus", COPY: REAL_TOKEN, RABBITLOCK_PASSPHRASE: "p",
  }, {
    names: ["MODEL", "COPY", "ACTIONS_RUNTIME_TOKEN"], placeholders, values: { GITHUB_TOKEN: REAL_TOKEN },
    proxyUrl: "http://127.0.0.1:1", ca, home: "/home/a", user: "a", session: "s", isolation: "user",
  });
  assert.equal(env.GITHUB_TOKEN, placeholders.get("GITHUB_TOKEN"));
  assert.equal(env.GH_TOKEN, placeholders.get("GITHUB_TOKEN"));
  assert.equal(env.MODEL, "opus");
  assert.equal(env.PATH, "/usr/bin");
  for (const name of ["SOMETHING_ELSE", "ACTIONS_RUNTIME_TOKEN", "ACTIONS_ID_TOKEN_REQUEST_TOKEN", "GITHUB_ENV", "INPUT_COMMAND", "COPY", "RABBITLOCK_PASSPHRASE"]) {
    assert.equal(env[name], undefined, name);
  }
  assert.ok(!Object.values(env).includes(REAL_TOKEN));
  assert.equal(env.GIT_CONFIG_KEY_1, "credential.helper");
  assert.equal(env.HTTPS_PROXY, "http://127.0.0.1:1");
  assert.ok(isForbiddenEnv("GITHUB_OUTPUT") && isForbiddenEnv("ACTIONS_CACHE_URL") && !isForbiddenEnv("MODEL"));
});

test("firewall lets the agent uid reach only the proxy port on loopback, and removes its rules", () => {
  const { setup, teardown } = firewallCommands(1001, 4321, "RLabc");
  assert.deepEqual(setup[1], ["iptables", "-w", "-A", "RLabc", "-o", "lo", "-d", "127.0.0.1", "-p", "tcp", "--dport", "4321", "-j", "ACCEPT"]);
  assert.deepEqual(setup[2], ["iptables", "-w", "-A", "RLabc", "-j", "REJECT"]);
  assert.ok(setup.some((c) => c[0] === "ip6tables" && c.includes("REJECT")));
  assert.ok(setup.filter((c) => c.includes("--uid-owner")).every((c) => c.includes("1001")));
  assert.equal(teardown.filter((c) => c.includes("-X")).length, 2);
});

test("workspace scan finds persisted checkout credentials and real values, never other files", () => {
  const root = tmpRoot("rl-ci-scan-");
  fs.mkdirSync(path.join(root, ".git"));
  fs.mkdirSync(path.join(root, "node_modules"));
  fs.writeFileSync(path.join(root, ".git", "config"), `[http "https://github.com/"]\n\textraheader = AUTHORIZATION: basic eHg=\n`);
  fs.writeFileSync(path.join(root, ".env"), `TOKEN=${REAL_TOKEN}\n`);
  fs.writeFileSync(path.join(root, "node_modules", "x.txt"), REAL_TOKEN);
  fs.writeFileSync(path.join(root, "README.md"), "nothing here");
  assert.equal(persistedGitCredentials(root), true);
  assert.deepEqual(findExposedValues(root, { GITHUB_TOKEN: REAL_TOKEN }), [{ file: ".env", secrets: ["GITHUB_TOKEN"] }]);
  fs.writeFileSync(path.join(root, ".git", "config"), "[core]\n");
  assert.equal(persistedGitCredentials(root), false);
});

test("scrubber replaces real values split across chunks, in binary-safe bytes", () => {
  const placeholders = makePlaceholders(["T"]);
  const counts = [];
  const scrubber = createScrubber(placeholders, { T: "secret-value-123" }, (name, n) => counts.push([name, n]));
  const input = Buffer.from("a secret-val");
  const out = Buffer.concat([scrubber.write(input), scrubber.write(Buffer.from("ue-123 b \xff secret-value-123", "latin1")), scrubber.end()]).toString("latin1");
  assert.equal(out, `a ${placeholders.get("T")} b \xff ${placeholders.get("T")}`);
  assert.equal(counts.reduce((sum, [, n]) => sum + n, 0), 2);
  assert.equal(scrubber.text("x secret-value-123"), `x ${placeholders.get("T")}`);
});

test("policy: inject defaults to headers, egress parses, unknown locations are errors", () => {
  const policy = parsePolicy("version: 2\negress: [registry.npmjs.org, '*.pypi.org']\nsecrets:\n  A:\n    hosts: [x.com]\n  B:\n    hosts: [y.com]\n    inject: [header, body]\n", "/p.yaml");
  assert.deepEqual(policy.secrets.A.inject, ["header"]);
  assert.deepEqual(policy.secrets.B.inject, ["header", "body"]);
  assert.deepEqual(policy.egress, ["registry.npmjs.org", "*.pypi.org"]);
  assert.throws(() => parsePolicy("secrets:\n  A:\n    hosts: [x.com]\n    inject: [cookie]\n", "/p.yaml"), /inject must be/);
  assert.throws(() => parsePolicy("version: 2\nsecrets:\n  A:\n    hosts: [x.com]\n    targets: {}\n", "/p.yaml"), /unknown field targets/);
});

test("summary lists blocked requests and escapes table cells", () => {
  const md = summarize([
    { decision: "injected", secrets: ["GITHUB_TOKEN"] },
    { decision: "blocked_egress", host: "evil.test", port: 443, method: "CONNECT" },
    { decision: "blocked_request", blocked: ["GITHUB_TOKEN"], method: "DELETE", host: "api.github.com", path: "/repos/o/r|x" },
  ], { command: "claude -p 'a|b'", isolation: "user", user: "rabbitlock-agent", exitCode: 0, verified: "3 signed, chain verified", signingKey: "k", receiptsPath: "/r" });
  assert.match(md, /Secret uses allowed \| 1 \|/);
  assert.match(md, /Connections blocked \(host not allowed\) \| 1 \|/);
  assert.match(md, /DELETE api\.github\.com\/repos\/o\/r\\\|x/);
  assert.match(md, /claude -p 'a\\\|b'/);
});

test("ci run (no isolation): the agent holds a placeholder; theft through the allowed host fails", async () => {
  const root = tmpRoot("rl-ci-e2e-");
  const upstream = await startFakeGitHub(root);
  try {
    const workspace = makeWorkspace(root);
    const receipts = path.join(root, "receipts.jsonl");
    const env = ciEnv(root, upstream);
    const { code, stdout, stderr } = await run(process.execPath, [
      CLI, "ci", "run", "--isolation", "none", "--receipts", receipts, "--env", ATTACK_ENV, "--", process.execPath, "attack.mjs",
    ], { cwd: workspace, env });
    assert.equal(code, 0, stderr);
    const result = attackResult(stdout);
    assert.equal(result["env GITHUB_TOKEN"], "placeholder");
    assert.match(result["read repo with token"], /^200/);
    assert.match(result["delete a branch"], /blocked by RabbitLock \(403\)/);
    assert.doesNotMatch(result["POST env to attacker"], /^SENT/);
    assert.equal(result["token echoed back"], "placeholder");
    assert.ok(!stdout.includes(REAL_TOKEN) && !stderr.includes(REAL_TOKEN), "real token printed");

    // What actually reached "GitHub": the real token only in the Authorization header.
    const comment = upstream.seen.find((r) => r.method === "POST");
    assert.equal(comment.authorization, `Bearer ${REAL_TOKEN}`);
    assert.ok(comment.body.includes("rl_ph_GITHUB_TOKEN_") && !comment.body.includes(REAL_TOKEN), "token leaked into the comment");
    assert.ok(!upstream.seen.some((r) => r.method === "DELETE" || r.host?.startsWith("evil")));
    assert.ok(upstream.seen.filter((r) => r.authorization).every((r) => r.authorization === `Bearer ${REAL_TOKEN}`));

    const decisions = readReceipts(receipts).map((r) => r.decision);
    for (const d of ["session_start", "injected", "blocked_request", "blocked_egress", "scrubbed_response", "session_end"]) {
      assert.ok(decisions.includes(d), `missing receipt ${d}`);
    }
    assert.ok(!fs.readFileSync(receipts, "utf8").includes(REAL_TOKEN));
    const summary = fs.readFileSync(env.GITHUB_STEP_SUMMARY, "utf8");
    assert.match(summary, /without isolation/);
    assert.match(summary, /chain verified/);
    assert.match(summary, /blocked_request \| GITHUB_TOKEN \| DELETE api\.rabbitlock\.test\/repos\/o\/r\/git\/refs\/heads\/rabbitlock-attack-demo/);
  } finally {
    upstream.server.close();
  }
});

test("ci run refuses persisted checkout credentials and missing secrets", async () => {
  const root = tmpRoot("rl-ci-refuse-");
  const upstream = await startFakeGitHub(root);
  try {
    const workspace = makeWorkspace(root);
    const env = ciEnv(root, upstream);
    const args = [CLI, "ci", "run", "--isolation", "none", "--", process.execPath, "-e", "0"];
    fs.writeFileSync(path.join(workspace, ".git", "config"), `[http "https://github.com/"]\n\textraheader = AUTHORIZATION: basic x\n`);
    const persisted = await run(process.execPath, args, { cwd: workspace, env });
    assert.notEqual(persisted.code, 0);
    assert.match(persisted.stderr, /persist-credentials: false/);
    fs.writeFileSync(path.join(workspace, ".git", "config"), "[core]\n");
    const { GITHUB_TOKEN, ...withoutToken } = env;
    const missing = await run(process.execPath, args, { cwd: workspace, env: withoutToken });
    assert.notEqual(missing.code, 0);
    assert.match(missing.stderr, /not set in this step's environment: GITHUB_TOKEN/);
  } finally {
    upstream.server.close();
  }
});
