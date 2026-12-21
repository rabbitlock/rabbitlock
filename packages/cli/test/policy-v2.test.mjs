import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { parsePolicy, secretAllowedForRequest } from "../src/policy.mjs";

const cli = fileURLToPath(new URL("../bin/rabbitlock.mjs", import.meta.url));
const policyName = "rabbitlock.agent.yaml";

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
  };
}

function output(result) {
  assert.equal(result.status, 0, result.error?.message ?? result.stderr);
  return result.stdout.trim();
}

test("policy v2 validates method and path rules", () => {
  const policy = parsePolicy(`version: 2
secrets:
  API_KEY:
    hosts: [api.example.com]
    approval: every
    requests:
      - { methods: [GET], path_prefix: /v1/orders }
      - { methods: [POST], path: /v1/token }
`, policyName);

  const rule = policy.secrets.API_KEY;
  assert.equal(secretAllowedForRequest(rule, "GET", "/v1/orders/123"), true);
  assert.equal(secretAllowedForRequest(rule, "GET", "/v1/orders"), true);
  assert.equal(secretAllowedForRequest(rule, "GET", "/v1/orders-archive"), false);
  assert.equal(secretAllowedForRequest(rule, "GET", "/v1/orders/../admin"), false);
  assert.equal(secretAllowedForRequest(rule, "GET", "/v1/orders/%2e%2e/admin"), false);
  assert.equal(secretAllowedForRequest(rule, "POST", "/v1/orders"), false);
  assert.equal(secretAllowedForRequest(rule, "POST", "/v1/token"), true);

  for (const badField of [
    "request: []",
    "requests: []",
    "requests: [{ methods: [get] }]",
    "requests: [{ path: /v1/../admin }]",
    "requests: [{ path: /v1/%2fadmin }]",
    "requests: [{ path: /v1, path_prefix: /v1 }]",
    "targets: { claude-code: {} }",
    "inject: [cookie]",
    "inject: []",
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
