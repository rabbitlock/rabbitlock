import { test } from "node:test";
import assert from "node:assert/strict";

import { hostPatternCovers, parseDuration, parsePolicy, policyWithin } from "../src/policy.mjs";
import { parseTokenPermissionsFlag, rawPublicKey, resolveCloudPolicy } from "../src/ci-cloud.mjs";

const ORG = `version: 2
egress: [registry.npmjs.org, "*.pypi.org"]
secrets:
  GITHUB_TOKEN:
    hosts: [api.github.com, github.com]
    approval: once
    requests:
      - methods: [GET]
      - methods: [POST, PATCH]
        path_prefix: /repos/o/r/issues
      - methods: [POST]
        path: /repos/o/r/pulls
  ANTHROPIC_API_KEY:
    hosts: ["*.anthropic.com"]
    inject: [header, body]
  NPM_TOKEN:
    hosts: [registry.npmjs.org]
github_token:
  permissions: { contents: read, pull_requests: write, issues: write }
approvers:
  codeowners: true
  teams: [platform-security]
  users: [octocat]
required: true
`;

const org = () => parsePolicy(ORG, "org.yml", { org: true });
const repo = (text) => parsePolicy(`version: 2\n${text}`, "repo.yml");

test("org policy: org-only keys parse, and are refused in a repository policy", () => {
  const policy = org();
  assert.deepEqual(policy.org.githubToken.permissions, { contents: "read", pull_requests: "write", issues: "write" });
  assert.deepEqual(policy.org.approvers, { codeowners: true, teams: ["platform-security"], users: ["octocat"] });
  assert.equal(policy.org.required, true);
  assert.throws(() => parsePolicy(ORG, "repo.yml"), /github_token is only allowed in the org policy[\s\S]*approvers is only allowed[\s\S]*required is only allowed/);
  assert.throws(() => parsePolicy("version: 2\ngithub_token:\n  permissions: { contents: admin }\n", "o", { org: true }), /github_token.permissions.contents must be read or write/);
  assert.throws(() => parsePolicy("version: 2\napprovers:\n  users: ['bad name']\n", "o", { org: true }), /approvers.users must be a list of names/);
  assert.throws(() => parsePolicy("version: 2\napprovers:\n  admins: []\n", "o", { org: true }), /approvers has unknown field admins/);
});

test("approvals block: channel, timeout and out_of_policy with defaults", () => {
  assert.equal(repo("secrets: {}\n").approvals, null);
  assert.deepEqual(repo("approvals: {}\n").approvals, { channel: null, timeoutSeconds: 600, outOfPolicy: "deny" });
  assert.deepEqual(repo("approvals: { channel: github-comment, timeout: 90s, out_of_policy: ask }\n").approvals,
    { channel: "github-comment", timeoutSeconds: 90, outOfPolicy: "ask" });
  assert.equal(repo("approvals: { channel: rabbitlock, timeout: 1h }\n").approvals.timeoutSeconds, 3600);
  assert.equal(repo("approvals: { timeout: 45 }\n").approvals.timeoutSeconds, 45);
  assert.throws(() => repo("approvals: { channel: slack }\n"), /approvals.channel must be github-comment or rabbitlock/);
  assert.throws(() => repo("approvals: { timeout: 7h }\n"), /approvals.timeout/);
  assert.throws(() => repo("approvals: { timeout: 0 }\n"), /approvals.timeout/);
  assert.throws(() => repo("approvals: { out_of_policy: allow }\n"), /out_of_policy must be ask or deny/);
  assert.throws(() => repo("approvals: { approvers: [x] }\n"), /approvals has unknown field approvers/);
  assert.equal(parseDuration("10m"), 600);
  assert.ok(Number.isNaN(parseDuration("10 minutes")));
});

test("host patterns: exact names, wildcards and no suffix tricks", () => {
  assert.ok(hostPatternCovers("api.github.com", "api.github.com"));
  assert.ok(!hostPatternCovers("api.github.com", "github.com"));
  assert.ok(hostPatternCovers("*.anthropic.com", "api.anthropic.com"));
  assert.ok(hostPatternCovers("*.anthropic.com", "*.eu.anthropic.com"));
  assert.ok(hostPatternCovers("*.anthropic.com", "*.anthropic.com"));
  assert.ok(!hostPatternCovers("*.anthropic.com", "anthropic.com"));
  assert.ok(!hostPatternCovers("*.anthropic.com", "evilanthropic.com"));
  assert.ok(!hostPatternCovers("api.anthropic.com", "*.anthropic.com"));
  assert.ok(!hostPatternCovers("*.eu.anthropic.com", "*.anthropic.com"));
});

test("policyWithin: a tighter repository policy has no violations", () => {
  const tight = repo(`egress: [registry.npmjs.org, files.pypi.org]
secrets:
  GITHUB_TOKEN:
    hosts: [api.github.com]
    approval: every
    requests:
      - methods: [GET]
        path_prefix: /repos/o/r
      - methods: [POST]
        path: /repos/o/r/issues/1/comments
      - methods: [PATCH]
        path_prefix: /repos/o/r/issues/2
      - methods: [POST]
        path: /repos/o/r/pulls
  ANTHROPIC_API_KEY:
    hosts: [api.anthropic.com]
`);
  assert.deepEqual(policyWithin(org(), tight), []);
  assert.deepEqual(policyWithin(org(), repo("secrets: {}\n")), [], "an empty policy is within anything");
});

test("policyWithin: every kind of widening is listed", () => {
  const wide = repo(`egress: [registry.npmjs.org, example.com]
approvals: { out_of_policy: ask }
secrets:
  GITHUB_TOKEN:
    hosts: [api.github.com, uploads.github.com]
    approval: never
    requests:
      - methods: [GET, DELETE]
      - methods: [POST]
        path_prefix: /repos/o/r
      - path: /repos/o/r/pulls
      - methods: [PATCH]
        path: /repos/o/r/issuesX
  ANTHROPIC_API_KEY:
    hosts: [anthropic.com]
    inject: [header, url]
  STRIPE_KEY:
    hosts: [api.stripe.com]
`);
  const violations = policyWithin(org(), wide);
  const expected = [
    /^secrets\.GITHUB_TOKEN\.hosts: uploads\.github\.com is not allowed/,
    /^secrets\.GITHUB_TOKEN\.requests: DELETE any path is not covered/,
    /^secrets\.GITHUB_TOKEN\.requests: POST path_prefix \/repos\/o\/r is not covered/,
    /^secrets\.GITHUB_TOKEN\.requests: any method path \/repos\/o\/r\/pulls is not covered/,
    /^secrets\.GITHUB_TOKEN\.requests: PATCH path \/repos\/o\/r\/issuesX is not covered/,
    /^secrets\.GITHUB_TOKEN\.approval: never is weaker than the org policy's once/,
    /^secrets\.ANTHROPIC_API_KEY\.hosts: anthropic\.com is not allowed/,
    /^secrets\.ANTHROPIC_API_KEY\.inject: url is not allowed/,
    /^secrets\.STRIPE_KEY is not in the org policy/,
    /^egress: example\.com is not in the org policy's egress/,
    /^approvals\.out_of_policy: ask is not allowed unless the org policy sets it/,
  ];
  assert.equal(violations.length, expected.length, violations.join("\n"));
  for (const pattern of expected) assert.ok(violations.some((v) => pattern.test(v)), `missing ${pattern}\n${violations.join("\n")}`);
  assert.ok(!violations.some((v) => /GET/.test(v)), "GET is covered by the org's unrestricted GET");
});

test("policyWithin: request coverage by method and path, including joint coverage across org requests", () => {
  const orgPolicy = parsePolicy(`version: 2
secrets:
  T:
    hosts: [h.com]
    requests:
      - methods: [GET]
        path_prefix: /a
      - methods: [POST]
        path_prefix: /a/
      - path: /exact
`, "o", { org: true });
  const check = (requests) => policyWithin(orgPolicy, repo(`secrets:\n  T:\n    hosts: [h.com]\n    requests:\n${requests}`));
  assert.deepEqual(check("      - methods: [GET]\n        path: /a\n"), []);
  assert.deepEqual(check("      - methods: [GET]\n        path_prefix: /a/b\n"), []);
  assert.deepEqual(check("      - methods: [GET, POST]\n        path_prefix: /a/b\n"), [], "GET and POST covered by different org requests");
  assert.equal(check("      - methods: [POST]\n        path: /a\n").length, 1, "/a is outside the /a/ prefix");
  assert.equal(check("      - methods: [GET]\n        path_prefix: /ab\n").length, 1, "/ab is not under /a");
  assert.deepEqual(check("      - methods: [DELETE]\n        path: /exact\n"), [], "an org request without methods covers any method");
  assert.equal(check("      - methods: [DELETE]\n        path_prefix: /exact\n").length, 1, "an exact org path does not cover a prefix");
  assert.equal(check("      - methods: [GET]\n").length, 1, "any path is wider than a prefix");
  // Org without request limits: any repo requests are within it.
  const open = parsePolicy("version: 2\nsecrets:\n  T:\n    hosts: [h.com]\n", "o", { org: true });
  assert.deepEqual(policyWithin(open, repo("secrets:\n  T:\n    hosts: [h.com]\n    requests:\n      - methods: [DELETE]\n")), []);
  // Org limits requests, repo doesn't: a violation.
  assert.match(policyWithin(orgPolicy, repo("secrets:\n  T:\n    hosts: [h.com]\n")).join(), /must list requests within them/);
});

test("policyWithin: approval order, org egress unset, and org approvals that allow asking", () => {
  const orgPolicy = parsePolicy("version: 2\napprovals: { out_of_policy: ask }\nsecrets:\n  T:\n    hosts: [h.com]\n    approval: every\n", "o", { org: true });
  assert.match(policyWithin(orgPolicy, repo("secrets:\n  T:\n    hosts: [h.com]\n    approval: once\n")).join(), /once is weaker than the org policy's every/);
  assert.deepEqual(policyWithin(orgPolicy, repo("egress: [anything.com]\napprovals: { out_of_policy: ask }\nsecrets:\n  T:\n    hosts: [h.com]\n    approval: every\n")), []);
});

test("resolveCloudPolicy: org policy when the repo has none, violations fail, the repo inherits org approvals", () => {
  const cloudOrg = { policy: ORG, source: "o/.github/rabbitlock/policy.yml" };
  const fromOrg = resolveCloudPolicy(cloudOrg, null);
  assert.deepEqual(Object.keys(fromOrg.policy.secrets), ["GITHUB_TOKEN", "ANTHROPIC_API_KEY", "NPM_TOKEN"]);
  assert.match(fromOrg.note, /org policy `o\/\.github\/rabbitlock\/policy\.yml`/);
  assert.throws(() => resolveCloudPolicy(cloudOrg, repo("secrets:\n  X:\n    hosts: [x.com]\n")), /wider than the org policy[\s\S]*secrets\.X is not in the org policy/);
  const within = resolveCloudPolicy(cloudOrg, repo("secrets:\n  NPM_TOKEN:\n    hosts: [registry.npmjs.org]\n"));
  assert.deepEqual(Object.keys(within.policy.secrets), ["NPM_TOKEN"]);
  assert.deepEqual(within.policy.org.approvers.users, ["octocat"]);
  assert.equal(resolveCloudPolicy({ policy: null }, repo("secrets: {}\n")).note, "repository policy (the org has no RabbitLock policy)");
  assert.throws(() => resolveCloudPolicy({ policy: null }, null), /no repository policy and no org policy/);
  const withRepoVar = resolveCloudPolicy({ policy: "version: 2\nsecrets:\n  T:\n    hosts: [h.com]\n    requests:\n      - path_prefix: /repos/${GITHUB_REPOSITORY}\n" }, null, { repository: "a/b" });
  assert.equal(withRepoVar.policy.secrets.T.requests[0].path_prefix, "/repos/a/b");
});

test("--github-token-permissions parsing and raw public keys", () => {
  assert.deepEqual(parseTokenPermissionsFlag("contents:read,pull_requests:write"), { contents: "read", pull_requests: "write" });
  assert.deepEqual(parseTokenPermissionsFlag("contents:read issues:write"), { contents: "read", issues: "write" });
  assert.throws(() => parseTokenPermissionsFlag("contents"), /name:read\|write pairs/);
  assert.throws(() => parseTokenPermissionsFlag("contents:admin"), /name:read\|write pairs/);
  assert.throws(() => parseTokenPermissionsFlag(""), /name:read\|write pairs/);
  assert.equal(Buffer.from(rawPublicKey("MCowBQYDK2VwAyEA" + Buffer.alloc(32, 7).toString("base64url")), "base64").length, 32);
});
