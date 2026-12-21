import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { parsePolicy, secretAllowedForRequest, secretsForTarget } from "../src/policy.mjs";
import { readReceipts } from "../src/receipts.mjs";

const cli = fileURLToPath(new URL("../bin/rabbitlock.mjs", import.meta.url));
const policyName = "rabbitlock.agent.yaml";
const canLaunch = ["darwin", "linux"].includes(process.platform);
const dummy = "rabbitlock-native-test-dummy-value";

function fixture(t, text) {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "rl-policy-test-"));
  t.after(() => fs.rmSync(cwd, { recursive: true, force: true }));
  const file = path.join(cwd, policyName);
  fs.writeFileSync(file, text);
  const env = {
    ...process.env,
    RABBITLOCK_HOME: path.join(cwd, "home"),
    RABBITLOCK_SEED_HEX: "7".repeat(64),
  };
  return {
    cwd, file, env,
    run: (args, input) => spawnSync(process.execPath, [cli, ...args], {
      cwd, env, input, encoding: "utf8", timeout: 90000,
    }),
    receipts: () => readReceipts(path.join(cwd, ".rabbitlock", "receipts.jsonl")),
  };
}

function output(result) {
  assert.equal(result.status, 0, result.error?.message ?? result.stderr);
  return result.stdout.trim();
}

function apply(run, target) {
  return output(run(["apply", "--target", target])).replace(/^Wrote: /, "");
}

test("policy v2 validates requests and resolves explicit target overrides", () => {
  const policy = parsePolicy(`version: 2
secrets:
  API_KEY:
    hosts: [api.example.com]
    approval: every
    requests:
      - { methods: [GET], path_prefix: /v1/orders }
      - { methods: [POST], path: /v1/token }
    targets:
      claude-code:
        hosts: [sandbox.example.com]
        approval: never
        requests: []
      codex: { enabled: false }
`, policyName);

  const rule = policy.secrets.API_KEY;
  assert.equal(secretAllowedForRequest(rule, "GET", "/v1/orders/123"), true);
  assert.equal(secretAllowedForRequest(rule, "GET", "/v1/orders"), true);
  assert.equal(secretAllowedForRequest(rule, "GET", "/v1/orders-archive"), false);
  assert.equal(secretAllowedForRequest(rule, "GET", "/v1/orders/../admin"), false);
  assert.equal(secretAllowedForRequest(rule, "GET", "/v1/orders/%2e%2e/admin"), false);
  assert.equal(secretAllowedForRequest(rule, "POST", "/v1/orders"), false);
  assert.equal(secretAllowedForRequest(rule, "POST", "/v1/token"), true);
  assert.deepEqual(secretsForTarget(policy, "claude-code"), {
    API_KEY: { hosts: ["sandbox.example.com"], approval: "never", requests: [] },
  });
  assert.deepEqual(secretsForTarget(policy, "codex"), {});

  for (const badField of [
    "request: []",
    "requests: []",
    "requests: [{ methods: [get] }]",
    "requests: [{ path: /v1/../admin }]",
    "requests: [{ path: /v1/%2fadmin }]",
    "requests: [{ path: /v1, path_prefix: /v1 }]",
    "targets: { claud-code: {} }",
    "targets: { claude-code: { enabled: 'true' } }",
  ]) {
    assert.throws(
      () => parsePolicy(`version: 2\nsecrets:\n  API_KEY:\n    hosts: [api.example.com]\n    ${badField}\n`, policyName),
      /Invalid policy/,
      badField,
    );
  }
});

test("policy migrate preserves a legacy policy and comments; validation runs before the write", (t) => {
  const source = `# Keep this note
project: scope42
secrets_file: conf/secrets.sops.json
receipts: logs/receipts.jsonl
recipients:
  - { name: teammate, key: abcd1234 }
secrets:
  API_KEY:
    hosts: [API.EXAMPLE.COM] # keep the existing allowlist
    approval: once
`;
  const { file, run } = fixture(t, source);
  assert.match(output(run(["policy", "migrate"])), /Migrated policy to version 2/);
  const migrated = fs.readFileSync(file, "utf8");
  assert.ok(migrated.includes("# Keep this note"));
  assert.ok(migrated.includes("# keep the existing allowlist"));
  assert.deepEqual(parsePolicy(migrated, file), { ...parsePolicy(source, file), version: 2 });
  assert.match(output(run(["policy", "migrate"])), /already uses version 2/);
  assert.equal(fs.readFileSync(file, "utf8"), migrated);
  const invalid = source.replace("approval: once", "approva: once");
  fs.writeFileSync(file, invalid);
  assert.match(run(["policy", "migrate"]).stderr, /unknown field approva/);
  assert.equal(fs.readFileSync(file, "utf8"), invalid);
  assert.match(run(["policy", "migrate", "--policy"]).stderr, /--policy requires a single file path/);
});

test("native plan is read-only; apply and check track target config drift", (t) => {
  const { file, env, run, receipts } = fixture(t, `version: 2
secrets:
  API_KEY:
    hosts: [api.example.com]
    requests: [{ methods: [GET], path_prefix: /v1 }]
    approval: every
    targets:
      claude-code: { approval: never, requests: [], hosts: [sandbox.example.com] }
      codex: { approval: never, requests: [{ methods: [GET] }] }
`);
  const planned = output(run(["plan", "--target", "claude-code"]));
  assert.match(planned, /^--- \/dev\/null/m);
  assert.match(planned, /sandbox\.example\.com/);
  assert.doesNotMatch(planned, /api\.example\.com/);
  assert.ok(!fs.existsSync(env.RABBITLOCK_HOME));

  const missing = run(["check", "--target", "claude-code"]);
  assert.equal(missing.status, 1);
  assert.match(missing.stdout, /claude-code missing/);

  const settingsFile = apply(run, "claude-code");
  const settings = JSON.parse(fs.readFileSync(settingsFile, "utf8"));
  assert.equal(settings.disableAllHooks, true);
  assert.equal(settings.sandbox.failIfUnavailable, true);
  assert.equal(settings.sandbox.allowUnsandboxedCommands, false);
  assert.deepEqual(settings.sandbox.network, {
    strictAllowlist: true, allowedDomains: ["sandbox.example.com"], tlsTerminate: {},
  });
  assert.deepEqual(settings.sandbox.credentials.envVars, [
    { name: "RL_NATIVE_API_KEY", mode: "mask", injectHosts: ["sandbox.example.com"] },
  ]);
  if (process.platform !== "win32") assert.equal(fs.statSync(settingsFile).mode & 0o777, 0o600);
  assert.match(output(run(["apply", "--target", "claude-code"])), /Already current/);
  assert.match(output(run(["check"])), /claude-code current/);
  const codexFile = apply(run, "codex");
  const toml = fs.readFileSync(codexFile, "utf8");
  assert.match(toml, /methods = \["GET"\]/);
  assert.match(toml, /"_RL_NATIVE_VALUE_API_KEY" = "exclude"/);
  assert.match(toml, /secret_env_var = "_RL_NATIVE_VALUE_API_KEY"/);

  fs.unlinkSync(codexFile);
  const removed = run(["check"]);
  assert.equal(removed.status, 1);
  assert.match(removed.stdout, /claude-code current/);
  assert.match(removed.stdout, /codex missing/);

  fs.appendFileSync(settingsFile, "\n" + dummy);
  assert.equal(run(["check", "--target", "claude-code"]).status, 1);
  const diff = output(run(["plan", "--target", "claude-code"]));
  assert.match(diff, /\[previous line omitted\]/);
  assert.ok(!diff.includes(dummy));
  assert.equal(apply(run, "claude-code"), settingsFile);

  fs.appendFileSync(file, "  NEEDS_APPROVAL: { hosts: [api.example.com], approval: every }\n");
  assert.match(run(["apply", "--target", "claude-code"]).stderr, /cannot enforce approval/);
  const entries = receipts();
  assert.ok(entries.some(({ decision, status }) => decision === "config_check" && status === "missing"));
  const modified = entries.find(({ decision, status }) => decision === "config_check" && status === "modified");
  assert.match(modified.observedConfigSha256, /^[a-f0-9]{64}$/);
  assert.notEqual(modified.observedConfigSha256, modified.configSha256);
  assert.deepEqual(modified.credentialScopes.API_KEY.hosts, ["sandbox.example.com"]);
  assert.ok(entries.some(({ decision, changed }) => decision === "config_apply" && changed === false));
  assert.ok(!JSON.stringify(entries).includes(dummy));
});

test("native Claude Code launcher passes a private settings snapshot and records process exit", { skip: !canLaunch }, (t) => {
  const { cwd, env, run, receipts } = fixture(t, "version: 2\nsecrets:\n  API_KEY: { hosts: [api.example.com] }\n");
  const bin = path.join(cwd, "claude");
  fs.writeFileSync(bin, `#!${process.execPath}
const fs = require("node:fs");
const args = process.argv.slice(2);
if (args[0] === "--version") { console.log("2.1.331 (Claude Code)"); process.exit(0); }
if (process.env.RABBITLOCK_SEED_HEX || process.env.LEAKY_COPY || process.env.RL_NATIVE_API_KEY !== ${JSON.stringify(dummy)}) process.exit(2);
const file = args[args.indexOf("--settings") + 1];
const settings = JSON.parse(fs.readFileSync(file, "utf8"));
if (settings.sandbox.credentials.envVars[0].name !== "RL_NATIVE_API_KEY") process.exit(3);
if (args[args.indexOf("--") + 1] !== "--prompt-is-positional") process.exit(4);
console.log(file);
process.exit(42);
`, { mode: 0o700 });
  env.PATH = `${cwd}${path.delimiter}${env.PATH}`;
  env.LEAKY_COPY = dummy;
  apply(run, "claude-code");
  output(run(["set", "API_KEY"], dummy));
  const result = run(["run", "--target", "claude-code", "--", "--prompt-is-positional"]);
  assert.equal(result.status, 42, result.stderr);
  assert.ok(!fs.existsSync(result.stdout.trim()));
  const entries = receipts();
  assert.deepEqual(entries.slice(-2).map(({ decision, target }) => [decision, target]), [
    ["session_start", "claude-code"],
    ["session_end", "claude-code"],
  ]);
  assert.equal(entries.at(-1).exitCode, 42);
  assert.ok(!JSON.stringify(entries).includes(dummy));
});

for (const target of ["claude-code", "codex"]) {
  test(`live ${target} allows the configured host, blocks an unlisted host and records the launch`, {
    skip: !canLaunch || process.env.RABBITLOCK_LIVE_NATIVE_TEST !== "1",
  }, (t) => {
    const { cwd, run, receipts } = fixture(t, `version: 2
secrets:
  API_KEY:
    hosts: [httpbin.org]
    targets:
      codex: { requests: [{ methods: [GET] }] }
`);
    const guard = target === "claude-code"
      ? 'case "$RL_NATIVE_API_KEY" in fake_value_*) echo MASK_OK;; *) exit 10;; esac'
      : 'test -z "${_RL_NATIVE_VALUE_API_KEY:-}" && test "$RL_NATIVE_API_KEY" = rl_native_placeholder_API_KEY && echo MASK_OK';
    fs.writeFileSync(path.join(cwd, "probe.sh"), `set -eu
${guard}
curl --max-time 15 -fsS -H "Authorization: Bearer $RL_NATIVE_API_KEY" https://httpbin.org/bearer | grep -Fq '${dummy}'
echo ALLOW_OK
if curl --max-time 15 -fsS https://example.com >/dev/null; then exit 11; fi
echo DENY_OK
`);
    output(run(["set", "API_KEY"], dummy));
    apply(run, target);
    const args = target === "claude-code"
      ? ["Use the Bash tool to run exactly /bin/sh ./probe.sh and return the output only."]
      : ["/bin/sh", "./probe.sh"];
    const result = output(run(["run", "--target", target, "--", ...args]));
    assert.match(result, /MASK_OK[\s\S]*ALLOW_OK[\s\S]*DENY_OK/);
    assert.ok(!result.includes(dummy));
    assert.deepEqual(receipts().map(({ decision }) => decision), ["config_apply", "session_start", "session_end"]);
    assert.match(output(run(["receipts", "verify"])), /Verified 3 signed/);
  });
}
