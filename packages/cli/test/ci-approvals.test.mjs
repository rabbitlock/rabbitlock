import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";

import { approvalsSummary, chooseChannel, createCiApprovalGate, createCiApprovals, sha256Hex } from "../src/ci-approvals.mjs";
import { approvalComment, createGithubCommentApprover, eventTarget, readCodeowners } from "../src/github-approvals.mjs";
import { parsePolicy } from "../src/policy.mjs";
import { startFakeGitHubApi } from "./cloud-helpers.mjs";
import { tmpRoot } from "./ci-helpers.mjs";

const POLICY = parsePolicy(`version: 2
approvals: { channel: github-comment, timeout: 5s, out_of_policy: ask }
secrets:
  ONCE: { hosts: [api.test], approval: once }
  EVERY: { hosts: [api.test], approval: every }
  NEVER: { hosts: [api.test], requests: [{ methods: [GET] }] }
`, "/p.yaml");

const request = { host: "api.test", port: 443, method: "POST", path: "/x" };
const bodyOf = (text) => async () => Buffer.from(text);

function fakeApprover(answers) {
  const asked = [];
  const approver = async (req, options) => {
    asked.push({ ...req, options });
    const answer = answers.shift() ?? "once";
    return typeof answer === "function" ? answer(req, options) : { channel: "fake", result: answer, reason: "approver", approver: { login: "maint", id: 7 }, id: `rl-${asked.length}` };
  };
  approver.channel = "fake";
  return { approver, asked };
}

test("gate: once reuses a grant only for an identical binding (secret, method, host, port, path, body hash)", async () => {
  const { approver, asked } = fakeApprover([]);
  const records = [];
  const gate = createCiApprovalGate(POLICY, approver, { record: (r) => records.push(r) });
  const first = await gate(["ONCE"], request, { body: bodyOf("a") });
  assert.equal(first.ok, true);
  assert.deepEqual(await gate(["ONCE"], request, { body: bodyOf("a") }), { ok: true, approvalIds: first.approvalIds });
  await gate(["ONCE"], request, { body: bodyOf("b") });
  await gate(["ONCE"], { ...request, path: "/y" }, { body: bodyOf("a") });
  await gate(["ONCE"], { ...request, method: "PUT" }, { body: bodyOf("a") });
  await gate(["ONCE"], { ...request, port: 8443 }, { body: bodyOf("a") });
  assert.equal(asked.length, 5);
  assert.equal(asked[0].bodySha256, sha256Hex("a"));
  assert.equal(asked[0].reason, "approval_required");
  assert.equal(records.length, 5);
  assert.equal(records[0].decision, "approval_granted");
  assert.equal(records[0].approval.approver.login, "maint");
  assert.equal(records[0].bodySha256, sha256Hex("a"));
  const empty = await gate(["ONCE"], { ...request, method: "GET" }, { body: async () => Buffer.alloc(0) });
  assert.ok(empty.ok);
  assert.equal(asked.at(-1).bodySha256, null, "an empty body binds as null");
});

test("gate: every asks each time; never is not gated; denial and its receipt", async () => {
  const { approver, asked } = fakeApprover(["once", "once", "deny"]);
  const records = [];
  const gate = createCiApprovalGate(POLICY, approver, { record: (r) => records.push(r) });
  assert.deepEqual(await gate(["NEVER"], request, {}), { ok: true });
  assert.equal((await gate(["EVERY"], request, { body: bodyOf("a") })).ok, true);
  assert.equal((await gate(["EVERY"], request, { body: bodyOf("a") })).ok, true);
  assert.deepEqual(await gate(["EVERY"], request, { body: bodyOf("a") }), { ok: false, secret: "EVERY" });
  assert.equal(asked.length, 3);
  assert.equal(records.at(-1).decision, "denied_approval");
  assert.deepEqual(records.at(-1).blocked, ["EVERY"]);
});

test("gate: out-of-policy requests are asked with their reason; with approval: never an identical binding is reused", async () => {
  const { approver, asked } = fakeApprover([]);
  const records = [];
  const gate = createCiApprovalGate(POLICY, approver, { record: (r) => records.push(r) });
  const del = { ...request, method: "DELETE" };
  assert.ok((await gate(["NEVER"], del, { outOfPolicy: ["NEVER"], body: bodyOf("") })).ok);
  assert.ok((await gate(["NEVER"], del, { outOfPolicy: ["NEVER"], body: bodyOf("") })).ok);
  assert.equal(asked.length, 1);
  assert.equal(asked[0].reason, "out_of_policy");
  assert.equal(records[0].approvalReason, "out_of_policy");
});

test("gate: no approver denies with no_approver_in_ci; an unhashable body and a timeout deny", async () => {
  const records = [];
  const none = createCiApprovalGate(POLICY, null, { record: (r) => records.push(r) });
  assert.deepEqual(await none(["ONCE"], request, { body: bodyOf("a") }), { ok: false, secret: "ONCE" });
  assert.deepEqual(records[0].approval, { channel: "ci", result: "deny", reason: "no_approver_in_ci" });

  const { approver } = fakeApprover([]);
  const big = createCiApprovalGate(POLICY, approver, { record: (r) => records.push(r) });
  assert.equal((await big(["ONCE"], request, { body: async () => null })).ok, false);
  assert.equal(records.at(-1).approval.reason, "body_too_large");

  const slow = fakeApprover([(req, { signal }) => new Promise((resolve) => signal.addEventListener("abort", () => resolve({ channel: "fake", result: "deny", reason: signal.reason })))]);
  const timed = createCiApprovalGate(POLICY, slow.approver, { timeoutMs: 50, record: (r) => records.push(r) });
  assert.equal((await timed(["ONCE"], request, { body: bodyOf("a") })).ok, false);
  assert.equal(records.at(-1).approval.reason, "timeout");

  const late = fakeApprover([(req, { signal }) => new Promise((resolve) => signal.addEventListener("abort", () => resolve({ channel: "fake", result: "once", reason: "approver" })))]);
  const lateGate = createCiApprovalGate(POLICY, late.approver, { timeoutMs: 50, record: (r) => records.push(r) });
  assert.equal((await lateGate(["ONCE"], request, { body: bodyOf("a") })).ok, false, "an approval after the timeout is a deny");

  const capped = fakeApprover([]);
  const cappedGate = createCiApprovalGate(POLICY, capped.approver, { maxAsks: 2, record: (r) => records.push(r) });
  for (const p of ["/1", "/2", "/3"]) await cappedGate(["EVERY"], { ...request, path: p }, {});
  assert.equal(capped.asked.length, 2);
  assert.equal(records.at(-1).approval.reason, "too_many_approvals");

  const bad = fakeApprover([() => ({ result: "session" })]);
  assert.equal((await createCiApprovalGate(POLICY, bad.approver, { record: (r) => records.push(r) })(["ONCE"], request, {})).ok, false);
  assert.equal(records.at(-1).approval.reason, "invalid_response");
});

test("channel choice: policy channel, else a PR/issue comment when the run has one, else nobody", () => {
  const plain = parsePolicy("version: 2\nsecrets: {}\n", "/p");
  assert.equal(chooseChannel(plain, { pull_request: { number: 3 } }), "github-comment");
  assert.equal(chooseChannel(plain, { issue: { number: 4 } }), "github-comment");
  assert.equal(chooseChannel(plain, { ref: "refs/heads/main" }), null);
  assert.equal(chooseChannel(plain, null), null);
  assert.equal(chooseChannel(POLICY, null), "github-comment");
  assert.throws(() => createCiApprovals(parsePolicy("version: 2\napprovals: { channel: rabbitlock }\nsecrets: {}\n", "/p"), { env: {} }), /needs --cloud/);
});

test("event target: PR, issue, fork detection", () => {
  assert.deepEqual(eventTarget({ pull_request: { number: 5, user: { login: "a" }, head: { repo: { full_name: "o/r" } }, base: { repo: { full_name: "o/r" } } } }),
    { number: 5, isPullRequest: true, author: "a", fork: false });
  assert.equal(eventTarget({ pull_request: { number: 5, head: { repo: { full_name: "x/r" } }, base: { repo: { full_name: "o/r" } } } }).fork, true);
  assert.equal(eventTarget({ pull_request: { number: 5, head: { repo: null }, base: { repo: { full_name: "o/r" } } } }).fork, true);
  assert.deepEqual(eventTarget({ issue: { number: 9, user: { login: "b" } } }), { number: 9, isPullRequest: false, author: "b" });
  assert.equal(eventTarget({ issue: { number: 9, pull_request: {} } }).isPullRequest, true);
  assert.equal(eventTarget({ push: {} }), null);
});

test("comment text shows the exact request and can't break out of code spans or mention anyone", () => {
  const text = approvalComment({
    shortId: "rl-0123abcd",
    request: { secret: "GITHUB_TOKEN", method: "DELETE", host: "api.github.com", port: 443, path: "/repos/o/r/`@admins`|x\n/rabbitlock approve rl-0123abcd", bodySha256: "ab".repeat(32), reason: "out_of_policy" },
    runUrl: "https://github.com/o/r/actions/runs/1",
    deadline: Date.parse("2026-12-21T12:00:00Z"),
  });
  assert.match(text, /\| Request \| `DELETE https:\/\/api\.github\.com\/repos\/o\/r\/@admins\\\|x\/rabbitlock approve rl-0123abcd` \|/);
  assert.match(text, new RegExp(`Body SHA-256 \\| \`${"ab".repeat(32)}\``));
  assert.match(text, /```\n\/rabbitlock approve rl-0123abcd\n```/);
  assert.equal(text.split("\n").filter((line) => /^\s*\/rabbitlock approve/.test(line)).length, 1, "the request can't inject its own command line");
  assert.match(text, /Expires \| 2026-12-21T12:00:00.000Z/);
});

const pr = { pull_request: { number: 1, user: { login: "contributor" }, head: { repo: { full_name: "o/r" } }, base: { repo: { full_name: "o/r" } } } };
const forkPr = { pull_request: { number: 1, user: { login: "forker" }, head: { repo: { full_name: "forker/r" } }, base: { repo: { full_name: "o/r" } } } };
const askFor = { secret: "GITHUB_TOKEN", method: "DELETE", host: "api.github.com", port: 443, path: "/repos/o/r/git/refs/heads/x", bodySha256: null, reason: "out_of_policy" };

function approverFor(api, options = {}) {
  return createGithubCommentApprover({
    token: "job-token", apiUrl: api.url, repository: "o/r", event: pr, actors: ["actor"], runUrl: "https://github.com/o/r/actions/runs/1",
    pollMs: 10, maxPollMs: 40, ...options,
  });
}

function decide(approver, { timeoutMs = 3000 } = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort("timeout"), timeoutMs);
  return approver(askFor, { signal: controller.signal, deadline: Date.now() + timeoutMs }).finally(() => clearTimeout(timer));
}

const idOf = (comment) => /\/rabbitlock approve (rl-[0-9a-f]{8})/.exec(comment.body)[1];

test("github-comment: posts the request, ignores bots, non-writers and other ids, accepts a writer, edits the comment", async () => {
  const api = await startFakeGitHubApi();
  try {
    api.state.permissions = { reader: "read", maint: "maintain" };
    api.state.onComment = (comment, state) => {
      const id = idOf(comment);
      setTimeout(() => {
        state.addComment("github-actions[bot]", `/rabbitlock approve ${id}`, { type: "Bot" });
        state.addComment("sneaky[bot]", `/rabbitlock approve ${id}`, { type: "User" });
        state.addComment("reader", `/rabbitlock approve ${id}`);
        state.addComment("stranger", `/rabbitlock approve ${id}`);
        state.addComment("maint", "/rabbitlock approve rl-00000000");
        state.addComment("maint", `looks fine\n/rabbitlock approve ${id}`, { id: 42 });
      }, 20);
    };
    const verdict = await decide(approverFor(api));
    assert.equal(verdict.result, "once");
    assert.deepEqual(verdict.approver, { login: "maint", id: 42 });
    assert.equal(verdict.channel, "github-comment");
    assert.match(verdict.id, /^rl-[0-9a-f]{8}$/);
    const posted = api.state.requests.find((r) => r.method === "POST");
    assert.equal(posted.path, "/repos/o/r/issues/1/comments");
    assert.equal(posted.auth, "Bearer job-token");
    assert.match(posted.body.body, /DELETE https:\/\/api\.github\.com\/repos\/o\/r\/git\/refs\/heads\/x/);
    assert.match(posted.body.body, /Body SHA-256 \| no body/);
    assert.match(api.state.comments[0].body, /✅ Approved by `maint`/);
    assert.doesNotMatch(api.state.comments[0].body, /Someone with write access/);
    const checked = api.state.requests.filter((r) => r.path.includes("/collaborators/")).map((r) => r.path);
    assert.ok(checked.includes("/repos/o/r/collaborators/reader/permission") && checked.includes("/repos/o/r/collaborators/stranger/permission"));
    assert.ok(!checked.some((p) => p.includes("bot")), "bots are never approvers");
  } finally {
    api.close();
  }
});

test("github-comment: a deny command denies; on a fork PR the author and actor can't approve", async () => {
  const api = await startFakeGitHubApi();
  try {
    api.state.permissions = { forker: "write", actor: "admin", maint: "write" };
    api.state.onComment = (comment, state) => {
      const id = idOf(comment);
      setTimeout(() => {
        state.addComment("forker", `/rabbitlock approve ${id}`);
        state.addComment("actor", `/rabbitlock approve ${id}`);
        state.addComment("maint", `/rabbitlock deny ${id}`);
      }, 20);
    };
    const verdict = await decide(approverFor(api, { event: forkPr }));
    assert.equal(verdict.result, "deny");
    assert.equal(verdict.reason, "approver");
    assert.equal(verdict.approver.login, "maint");
    assert.match(api.state.comments[0].body, /❌ Denied by `maint`/);
  } finally {
    api.close();
  }
});

test("github-comment: issue_comment on a fork PR looks the PR up; the agent's own GitHub identity can't approve", async () => {
  const api = await startFakeGitHubApi();
  try {
    api.state.permissions = { forker: "write", agentuser: "admin", maint: "write" };
    api.state.pulls["1"] = { user: { login: "forker" }, head: { repo: { full_name: "forker/r" } }, base: { repo: { full_name: "o/r" } } };
    api.state.tokenOwners = { "agent-pat": "agentuser" };
    api.state.onComment = (comment, state) => {
      const id = idOf(comment);
      setTimeout(() => {
        state.addComment("forker", `/rabbitlock approve ${id}`);
        state.addComment("agentuser", `/rabbitlock approve ${id}`);
      }, 20);
      setTimeout(() => state.addComment("maint", `/rabbitlock approve ${id}`), 120);
    };
    const verdict = await decide(approverFor(api, { event: { issue: { number: 1, pull_request: {}, user: { login: "forker" } } }, agentTokens: ["agent-pat", "job-token"] }));
    assert.equal(verdict.result, "once");
    assert.equal(verdict.approver.login, "maint");
    assert.ok(api.state.requests.some((r) => r.path === "/repos/o/r/pulls/1"));
    assert.ok(!api.state.requests.some((r) => r.path.endsWith("/forker/permission") || r.path.endsWith("/agentuser/permission")));
  } finally {
    api.close();
  }
});

test("github-comment: posting fails → deny with a clear reason; no PR/issue → deny; timeout edits the comment", async () => {
  const api = await startFakeGitHubApi();
  const logs = [];
  try {
    api.state.failPost = 403;
    const failed = await decide(approverFor(api, { log: (m) => logs.push(m) }));
    assert.equal(failed.result, "deny");
    assert.equal(failed.reason, "comment_failed");
    assert.match(failed.detail, /HTTP 403: Resource not accessible by integration/);
    assert.match(logs.join("\n"), /pull-requests: write/);

    assert.equal((await decide(approverFor(api, { event: { ref: "x" } }))).reason, "no_pull_request_or_issue");

    api.state.failPost = null;
    const timedOut = await decide(approverFor(api), { timeoutMs: 150 });
    assert.equal(timedOut.result, "deny");
    assert.equal(timedOut.reason, "timeout");
    assert.match(api.state.comments.at(-1).body, /No answer in time: denied/);
  } finally {
    api.close();
  }
});

test("github-comment: waits out a rate limit, then reads the answer", async () => {
  const api = await startFakeGitHubApi();
  const logs = [];
  try {
    api.state.permissions = { maint: "admin" };
    api.state.rateLimitListOnce = true;
    api.state.onComment = (comment, state) => state.addComment("maint", `/rabbitlock approve ${idOf(comment)}`);
    const started = Date.now();
    const verdict = await decide(approverFor(api, { log: (m) => logs.push(m) }), { timeoutMs: 5000 });
    assert.equal(verdict.result, "once");
    assert.match(logs.join("\n"), /rate limit/);
    assert.ok(Date.now() - started >= 500, "backed off until the reset");
  } finally {
    api.close();
  }
});

test("github-comment: org approvers narrow who may approve (users, teams, CODEOWNERS snapshot)", async () => {
  const api = await startFakeGitHubApi();
  const root = tmpRoot("rl-codeowners-");
  try {
    fs.mkdirSync(path.join(root, ".github"));
    fs.writeFileSync(path.join(root, ".github", "CODEOWNERS"), "# owners\n*       @owner1 @o/sec-team\n/docs/  @Docs-Person  # trailing\n");
    const codeowners = readCodeowners(root);
    assert.deepEqual([...codeowners.users], ["owner1", "docs-person"]);
    assert.deepEqual([...codeowners.teams], ["o/sec-team"]);

    api.state.permissions = { writer: "write", owner1: "write", member: "write", listed: "write", outsider: "read" };
    api.state.teams = { "o/platform": ["member"] };
    const run = async (login, approvers) => {
      api.state.onComment = (comment, state) => setTimeout(() => state.addComment(login, `/rabbitlock approve ${idOf(comment)}`), 10);
      return (await decide(approverFor(api, { approvers, codeowners }), { timeoutMs: 300 })).result;
    };
    const approvers = { codeowners: true, teams: ["platform"], users: ["listed"] };
    assert.equal(await run("writer", approvers), "deny", "write access alone is not enough when approvers are set");
    assert.equal(await run("owner1", approvers), "once");
    assert.equal(await run("member", approvers), "once");
    assert.equal(await run("listed", approvers), "once");
    assert.equal(await run("outsider", { codeowners: false, teams: [], users: ["outsider"] }), "deny", "listed users still need write access");
    assert.equal(await run("writer", null), "once");
  } finally {
    api.close();
  }
});

test("approvals summary lists decisions with approver and link", () => {
  const lines = approvalsSummary([
    { decision: "approval_granted", secrets: ["GITHUB_TOKEN"], method: "DELETE", host: "api.github.com", path: "/x", approvalReason: "out_of_policy", approval: { channel: "github-comment", result: "once", approver: { login: "maint" }, decisionUrl: "https://github.com/c/1" } },
    { decision: "denied_approval", secrets: ["T"], method: "GET", host: "h", path: "/", approvalReason: "approval_required", approval: { channel: "rabbitlock", result: "deny", reason: "timeout", url: "https://rabbitlock.com/approve/apr_1" } },
  ], { channel: "github-comment", outOfPolicy: "ask", timeoutMs: 600000 }).join("\n");
  assert.match(lines, /Approvals: `github-comment`, 600s to answer, out-of-policy requests can be approved/);
  assert.match(lines, /\| approved \| GITHUB_TOKEN \| DELETE api\.github\.com\/x \| out_of_policy \| maint \| \[github-comment\]\(https:\/\/github\.com\/c\/1\) \|/);
  assert.match(lines, /\| denied \| T \| GET h\/ \| approval_required \(timeout\) \|  \| \[rabbitlock\]\(https:\/\/rabbitlock\.com\/approve\/apr_1\) \|/);
});
