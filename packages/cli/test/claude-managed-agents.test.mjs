import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { syncManagedVault } from "../src/adapters/claude-managed-agents.mjs";
import { parsePolicy } from "../src/policy.mjs";
import { readReceipts } from "../src/receipts.mjs";

const cli = fileURLToPath(new URL("../bin/rabbitlock.mjs", import.meta.url));
const vault = "vlt_Fixture";
const project = "test-project";
const apiKey = "fixture-anthropic-key";
const dummy = "fixture-vault-credential";
const keyName = "API_KEY";
const allowed = "allowed.example.com";
const content = (hosts = [allowed]) => ({
  networking: { type: "limited", allowed_hosts: hosts },
  injection_location: { header: true, body: false },
});

function fixture(t, initial = "    hosts: [allowed.example.com]") {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "rl-managed-test-"));
  const saved = { RABBITLOCK_HOME: process.env.RABBITLOCK_HOME, RABBITLOCK_SEED_HEX: process.env.RABBITLOCK_SEED_HEX };
  process.env.RABBITLOCK_HOME = path.join(cwd, "home");
  process.env.RABBITLOCK_SEED_HEX = "9".repeat(64);
  t.after(() => {
    for (const [key, value] of Object.entries(saved)) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
    fs.rmSync(cwd, { recursive: true, force: true });
  });
  return {
    cwd,
    policy: (secret = initial, name = keyName) => parsePolicy(`version: 2
project: ${project}
receipts: receipts.jsonl
secrets:
  ${name}:
${secret}
`, path.join(cwd, "rabbitlock.agent.yaml")),
    receipts: () => readReceipts(path.join(cwd, "receipts.jsonl")),
  };
}

function credential(name, { owner = project, hosts = [allowed], id = "vcrd_One" } = {}) {
  return {
    type: "vault_credential",
    id,
    vault_id: vault,
    archived_at: null,
    metadata: { rabbitlock_project: owner },
    auth: { type: "environment_variable", secret_name: name, ...content(hosts) },
  };
}

function mockVault(initial = [], { ignoreNetworking = false } = {}) {
  const records = structuredClone(initial);
  const requests = [];
  const writes = () => requests.filter(({ method }) => method === "POST");
  const fetcher = async (input, options) => {
    const url = new URL(input);
    assert.equal(url.origin, "https://api.anthropic.com");
    assert.equal(options.headers["x-api-key"], apiKey);
    assert.equal(options.headers["anthropic-version"], "2026-10-21");
    assert.equal(options.headers["anthropic-beta"], "managed-agents-2026-04-01");
    assert.equal(options.redirect, "error");
    const prefix = `/v1/vaults/${vault}/credentials`;
    assert.ok(url.pathname.startsWith(prefix), url.pathname);
    const resource = url.pathname.slice(prefix.length);
    const body = options.body && JSON.parse(options.body);
    requests.push({ method: options.method, resource, body, query: url.searchParams });

    if (options.method === "GET") {
      const active = records.filter((item) => !item.archived_at);
      // Send one credential per page to exercise opaque cursor handling.
      const index = Number(url.searchParams.get("page")?.replace(/^page:/, "") ?? 0);
      const next_page = index + 1 < active.length ? `page:${index + 1}` : null;
      return Response.json({ data: active.slice(index, index + 1), next_page });
    }

    const [id, action] = resource.split("/").slice(1);
    if (action === "archive") {
      const item = records.find((entry) => entry.id === id);
      item.archived_at = "2026-11-24T12:00:00Z";
      return Response.json(item);
    }
    const { secret_value, ...auth } = body.auth;
    if (!id) {
      assert.equal(secret_value, dummy);
      const item = {
        ...credential(auth.secret_name, { id: `vcrd_New${records.length}` }),
        auth,
        metadata: body.metadata,
      };
      records.push(item);
      return Response.json(item);
    }

    const item = records.find((entry) => entry.id === id);
    if (ignoreNetworking) delete auth.networking;
    item.auth = { ...item.auth, ...auth };
    return Response.json(item);
  };
  return { fetcher, writes, requests };
}

test("managed vault plan and check list paginated credentials without reading local values", async (t) => {
  const { policy, receipts } = fixture(t);
  const external = credential("_SYSTEM", { owner: "different-project", id: "vcrd_Unrelated" });
  const remote = mockVault([external, credential(keyName, { hosts: ["old.example.com"] })]);
  const options = { apiKey, fetcher: remote.fetcher, readValues: () => assert.fail("unexpected identity access") };
  const plan = await syncManagedVault(policy(), "plan", { vault }, options);
  assert.deepEqual(plan, { drift: true, lines: ["Update API_KEY (header substitution for allowed.example.com)"] });
  assert.deepEqual(receipts(), []);
  assert.equal(remote.requests[1].query.get("page"), "page:1");
  const check = await syncManagedVault(policy(), "check", { vault }, options);
  assert.equal(check.drift, true);
  assert.deepEqual(receipts()[0].changes, [{ action: "update", name: keyName, fields: ["networking"] }]);
  assert.deepEqual(receipts()[0].credentialScopes.API_KEY.networking.allowed_hosts, [allowed]);
  assert.deepEqual(remote.writes(), []);
});

test("managed vault apply creates a scoped credential, updates hosts in place and explicitly rotates values", async (t) => {
  const { policy, receipts } = fixture(t);
  const remote = mockVault();
  const reads = [];
  const options = {
    apiKey, fetcher: remote.fetcher,
    readValues: (names) => {
      reads.push(names);
      return { API_KEY: dummy };
    },
  };
  await syncManagedVault(policy(), "apply", { vault }, options);
  assert.deepEqual(remote.writes()[0].body, {
    auth: { type: "environment_variable", secret_name: keyName, secret_value: dummy, ...content() },
    metadata: { rabbitlock_project: project },
  });

  const changed = policy(`    hosts: [${allowed}]
    targets:
      claude-managed-agents: { hosts: [next.example.com] }`);
  await syncManagedVault(changed, "apply", { vault }, options);
  await syncManagedVault(changed, "apply", { vault }, options);
  assert.equal(remote.writes().length, 2);
  assert.deepEqual(remote.writes()[1].body, {
    auth: { type: "environment_variable", networking: { type: "limited", allowed_hosts: ["next.example.com"] } },
  });
  assert.deepEqual(reads, [[keyName]]);

  await syncManagedVault(changed, "apply", { vault, rotate: keyName }, options);
  assert.deepEqual(remote.writes()[2].body, { auth: { type: "environment_variable", secret_value: dummy } });
  assert.deepEqual(reads, [[keyName], [keyName]]);
  assert.equal((await syncManagedVault(changed, "check", { vault }, options)).drift, false);
  assert.ok(!JSON.stringify(receipts()).includes(dummy));
  assert.ok(receipts().some(({ decision, status, changed }) => decision === "config_apply" && status === "current" && changed === false));
});

test("managed vault apply archives only retired project credentials when explicitly selected", async (t) => {
  const { policy, receipts } = fixture(t);
  const remote = mockVault([
    credential(keyName),
    credential("RETIRED", { id: "vcrd_Retired" }),
    credential("KEEP", { id: "vcrd_Keep", owner: "other-project" }),
  ]);
  const options = { apiKey, fetcher: remote.fetcher, readValues: () => assert.fail("unexpected identity access") };
  const check = await syncManagedVault(policy(), "check", { vault }, options);
  assert.deepEqual(check.lines, ["Archive RETIRED (requires --prune on apply)"]);
  await assert.rejects(syncManagedVault(policy(), "apply", { vault }, options), /Use --prune/);
  assert.deepEqual(remote.writes(), []);
  await syncManagedVault(policy(), "apply", { vault, prune: true }, options);
  assert.deepEqual(remote.writes().map(({ resource }) => resource), ["/vcrd_Retired/archive"]);
  assert.ok(receipts().some(({ action, secrets }) => action === "archive" && secrets[0] === "RETIRED"));
});

test("managed vault apply fails closed on conflicts, unsupported policy, or an ignored host update", async (t) => {
  const { policy, receipts } = fixture(t);
  const conflict = mockVault([credential(keyName, { owner: "different-project" })]);
  await assert.rejects(
    syncManagedVault(policy(), "apply", { vault }, { apiKey, fetcher: conflict.fetcher }),
    /Conflict API_KEY/,
  );
  assert.deepEqual(conflict.writes(), []);
  await assert.rejects(
    syncManagedVault(policy("    hosts: [allowed.example.com]\n    approval: every"), "plan", { vault }, { apiKey, fetcher: conflict.fetcher }),
    /cannot enforce/,
  );
  assert.equal(conflict.requests.length, 1);

  const ignored = mockVault([credential(keyName, { hosts: ["old.example.com"] })], { ignoreNetworking: true });
  await assert.rejects(
    syncManagedVault(policy(), "apply", { vault }, { apiKey, fetcher: ignored.fetcher }),
    /did not confirm the requested scope/,
  );
  assert.equal(ignored.writes().length, 1);
  assert.equal(receipts().at(-1).status, "unverified");
});

test("managed vault errors omit provider response bodies", async (t) => {
  const { policy, receipts } = fixture(t);
  let calls = 0;
  const options = {
    apiKey,
    readValues: () => ({ API_KEY: dummy }),
    fetcher: async () => {
      calls += 1;
      return calls === 1 ? Response.json({ data: [] }) : Response.json({ error: dummy }, { status: 400 });
    },
  };
  await assert.rejects(syncManagedVault(policy(), "apply", { vault }, options), { message: "Anthropic vault POST request returned HTTP 400." });
  assert.equal(calls, 2);
  assert.ok(!JSON.stringify(receipts()).includes(dummy));
  assert.equal(receipts().at(-1).status, "unverified");
});

test("managed vault CLI wires plan, apply and check to the vault adapter", (t) => {
  const { cwd } = fixture(t);
  fs.writeFileSync(path.join(cwd, "rabbitlock.agent.yaml"), `version: 2
project: ${project}
secrets:
  API_KEY: { hosts: [${allowed}] }
`);
  const env = {
    ...process.env,
    ANTHROPIC_API_KEY: apiKey,
    RABBITLOCK_HOME: path.join(cwd, "home"),
    RABBITLOCK_SEED_HEX: "9".repeat(64),
  };
  const mock = `
import assert from "node:assert/strict";
let record;
globalThis.fetch = async (url, options) => {
  assert.equal(new URL(url).origin, "https://api.anthropic.com");
  if (options.method === "GET") return Response.json({ data: record ? [record] : [] });
  const { auth: { secret_value, ...auth }, metadata } = JSON.parse(options.body);
  assert.equal(secret_value, ${JSON.stringify(dummy)});
  record = { ...${JSON.stringify(credential(keyName))}, auth, metadata };
  return Response.json(record);
};
`;
  const loader = "data:text/javascript;base64," + Buffer.from(mock).toString("base64");
  const run = (args, input) => spawnSync(process.execPath, ["--import", loader, cli, ...args], {
    cwd, env, input, encoding: "utf8",
  });
  const target = ["--target", "claude-managed-agents", "--vault", vault];
  const plan = run(["plan", ...target]);
  assert.equal(plan.status, 0, plan.stderr);
  assert.match(plan.stdout, /Create API_KEY/);
  const check = run(["check", ...target]);
  assert.equal(check.status, 1, check.stderr);
  assert.match(check.stdout, /Create API_KEY/);
  const set = run(["set", keyName], dummy);
  assert.equal(set.status, 0, set.stderr);
  const apply = run(["apply", ...target]);
  assert.equal(apply.status, 0, apply.stderr);
  assert.match(apply.stdout, /Create API_KEY/);
  assert.ok(!apply.stdout.includes(dummy));
  assert.match(run(["apply", "--target", "claude-managed-agents"]).stderr, /--vault ID/);
});

test("live Anthropic vault updates allowed_hosts in place", {
  skip: !process.env.RABBITLOCK_LIVE_MANAGED_VAULT,
}, async (t) => {
  assert.ok(process.env.ANTHROPIC_API_KEY, "the live test requires Anthropic Console access");
  const id = randomBytes(8).toString("hex");
  const name = `RABBITLOCK_TEST_${id.toUpperCase()}`;
  const { policy, receipts } = fixture(t);
  const make = (rule) => ({ ...policy(rule, name), project: `rabbitlock-live-${id}` });
  const initial = make("    hosts: [example.com]");
  const updated = make("    hosts: [example.org]");
  const retired = make("    hosts: [example.org]\n    targets:\n      claude-managed-agents: { enabled: false }");
  const liveVault = process.env.RABBITLOCK_LIVE_MANAGED_VAULT;
  const options = { readValues: () => ({ [name]: randomBytes(16).toString("hex") }) };
  try {
    await syncManagedVault(initial, "apply", { vault: liveVault }, options);
    assert.equal((await syncManagedVault(updated, "check", { vault: liveVault })).drift, true);
    await syncManagedVault(updated, "apply", { vault: liveVault }, {
      readValues: () => assert.fail("a host-only update must not read the credential value"),
    });
    assert.equal((await syncManagedVault(updated, "check", { vault: liveVault })).drift, false);
    const actions = receipts().filter(({ decision }) => decision === "config_apply_write").map(({ action }) => action);
    assert.deepEqual(actions, ["create", "update"]);
  } finally {
    await syncManagedVault(retired, "apply", { vault: liveVault, prune: true });
  }
});
