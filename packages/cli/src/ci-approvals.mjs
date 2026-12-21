import { createHash, randomUUID } from "node:crypto";

import { createCloudApprover } from "./cloud.mjs";
import { agentGithubTokens, createGithubCommentApprover, eventTarget, githubApiUrl, readCodeowners, readEvent } from "./github-approvals.mjs";

/**
 * Approvals in `ci run`. A request that needs a person (a secret with `approval: once|every`, or,
 * with `approvals.out_of_policy: ask`, a request the secret's method/path rules block on one of
 * its allowed hosts) is held by the proxy while an approver answers on the PR/issue or on the
 * passkey page. Requests to hosts outside a secret's hosts, and blocked egress, never reach here.
 *
 * An approval is bound to secret + method + host + port + path + sha256(body). A grant for a
 * secret with `approval: once` (or an out-of-policy grant for a secret with `approval: never`) is
 * reused only for an identical binding within the run; `every` asks each time. No answer before
 * the timeout is a deny.
 */

export const DEFAULT_CI_APPROVAL_TIMEOUT = 600;
/** After this many questions in one run, further requests are denied without asking (no comment flood). */
export const MAX_CI_APPROVAL_ASKS = 20;

export function sha256Hex(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

/** Runs one approver call, bounded by the timeout and the request's cancellation. */
async function askBounded(approver, request, { timeoutMs, signal, approvalId }) {
  const controller = new AbortController();
  const cancelled = () => controller.abort("cancelled");
  if (signal?.aborted) cancelled();
  else signal?.addEventListener("abort", cancelled, { once: true });
  const deadline = Date.now() + timeoutMs;
  const timer = setTimeout(() => controller.abort("timeout"), timeoutMs);
  const channel = approver.channel;
  try {
    if (controller.signal.aborted) return { channel, result: "deny", reason: controller.signal.reason };
    const interrupted = new Promise((resolve) => {
      controller.signal.addEventListener("abort", () => resolve({ channel, result: "deny", reason: controller.signal.reason }), { once: true });
    });
    // Give the channel a moment after the deadline to record the outcome (e.g. edit its comment).
    const answered = approver(request, { signal: controller.signal, deadline, approvalId });
    const verdict = await Promise.race([answered, interrupted.then((v) => Promise.race([answered, new Promise((r) => setTimeout(() => r(v), 5000).unref())]))]);
    if (verdict?.result !== "once" && verdict?.result !== "deny") return { channel, result: "deny", reason: "invalid_response" };
    if (verdict.result === "once" && controller.signal.aborted) return { ...verdict, result: "deny", reason: controller.signal.reason };
    return verdict;
  } catch {
    return { channel, result: "deny", reason: "error" };
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener("abort", cancelled);
  }
}

/**
 * The proxy's approval gate for CI. `approver` is null when nobody can answer (deny with
 * `no_approver_in_ci`). The proxy passes `outOfPolicy` (secret names its method/path rules
 * blocked) only when started with `approveOutOfPolicy`, and `body()` to read the request body.
 */
export function createCiApprovalGate(policy, approver, {
  timeoutMs = DEFAULT_CI_APPROVAL_TIMEOUT * 1000, record = () => {}, maxAsks = MAX_CI_APPROVAL_ASKS,
} = {}) {
  const grants = new Map();
  let asks = 0;
  let queue = Promise.resolve();

  return async function check(names, request, { signal, outOfPolicy = [], body } = {}) {
    const gated = [...new Set([...names, ...outOfPolicy])]
      .filter((name) => outOfPolicy.includes(name) || policy.secrets[name].approval !== "never");
    if (!gated.length) return { ok: true };
    const pending = queue.then(async () => {
      const approvalIds = [];
      let bodySha256 = null;
      let bodyUnbound = false;
      if (approver) {
        const bytes = body ? await body() : Buffer.alloc(0);
        if (bytes === null) bodyUnbound = true;
        else if (bytes.length) bodySha256 = sha256Hex(bytes);
      }
      for (const name of gated) {
        const reason = outOfPolicy.includes(name) ? "out_of_policy" : "approval_required";
        const binding = { secret: name, method: request.method, host: request.host, port: request.port, path: request.path, bodySha256 };
        const key = JSON.stringify(binding);
        const reusable = policy.secrets[name].approval !== "every";
        if (reusable && grants.has(key) && !signal?.aborted) {
          approvalIds.push(grants.get(key));
          continue;
        }
        const approvalId = randomUUID();
        const verdict = !approver ? { channel: "ci", result: "deny", reason: "no_approver_in_ci" }
          : bodyUnbound ? { channel: approver.channel, result: "deny", reason: "body_too_large" }
            : asks >= maxAsks ? { channel: approver.channel, result: "deny", reason: "too_many_approvals" }
              : (asks += 1, await askBounded(approver, { ...binding, reason }, { timeoutMs, signal, approvalId }));
        const approved = verdict.result === "once";
        record({
          ...request, approvalId, secrets: [name], bodySha256, approvalReason: reason,
          decision: approved ? "approval_granted" : "denied_approval",
          ...(!approved && { blocked: [name] }),
          approval: verdict,
        });
        if (!approved) return { ok: false, secret: name };
        approvalIds.push(approvalId);
        if (reusable) grants.set(key, approvalId);
      }
      return { ok: true, approvalIds };
    });
    queue = pending.catch(() => {});
    return pending;
  };
}

/** Which channel answers: the policy's, else a PR/issue comment when the run has one, else nobody. */
export function chooseChannel(policy, event) {
  if (policy.approvals?.channel) return policy.approvals.channel;
  return eventTarget(event) ? "github-comment" : null;
}

/**
 * Builds the gate for `ci run` from the policy, the event and (with --cloud) the cloud client.
 * Returns { gate, channel, outOfPolicy, timeoutMs }.
 */
export function createCiApprovals(policy, {
  env = process.env, cloud = null, values = {}, workspace, record = () => {}, log = () => {}, notice = () => {},
} = {}) {
  const event = readEvent(env.GITHUB_EVENT_PATH);
  const channel = chooseChannel(policy, event);
  const timeoutMs = (policy.approvals?.timeoutSeconds ?? DEFAULT_CI_APPROVAL_TIMEOUT) * 1000;
  const outOfPolicy = policy.approvals?.outOfPolicy ?? "deny";
  const pollMs = Number(env.RABBITLOCK_APPROVAL_POLL_MS) > 0 ? Number(env.RABBITLOCK_APPROVAL_POLL_MS) : undefined;
  let approver = null;
  if (channel === "rabbitlock") {
    if (!cloud) throw new Error("approvals.channel: rabbitlock needs --cloud (Action input `cloud: true`).");
    approver = createCloudApprover(cloud, { log, notice, ...(pollMs && { pollMs }) });
  } else if (channel === "github-comment") {
    const apiUrl = githubApiUrl(env);
    const server = env.GITHUB_SERVER_URL || "https://github.com";
    approver = createGithubCommentApprover({
      token: env.RABBITLOCK_GITHUB_TOKEN || env.GITHUB_TOKEN || values.GITHUB_TOKEN,
      apiUrl,
      repository: env.GITHUB_REPOSITORY,
      event,
      actors: [env.GITHUB_ACTOR, env.GITHUB_TRIGGERING_ACTOR].filter(Boolean),
      runUrl: env.GITHUB_REPOSITORY && env.GITHUB_RUN_ID ? `${server}/${env.GITHUB_REPOSITORY}/actions/runs/${env.GITHUB_RUN_ID}` : null,
      approvers: policy.org?.approvers ?? null,
      codeowners: policy.org?.approvers?.codeowners && workspace ? readCodeowners(workspace) : null,
      agentTokens: agentGithubTokens(policy, values, apiUrl),
      log,
      ...(pollMs && { pollMs, maxPollMs: pollMs * 4 }),
    });
  }
  if (approver) approver.channel = channel;
  const gate = createCiApprovalGate(policy, approver, { timeoutMs, record });
  return { gate, channel, outOfPolicy, timeoutMs };
}

function cell(value) {
  return String(value ?? "").replace(/\|/g, "\\|").replace(/[\r\n]+/g, " ");
}

/** Summary lines for approval decisions (empty when there were none). */
export function approvalsSummary(entries, { channel, outOfPolicy, timeoutMs } = {}) {
  const decided = entries.filter((entry) => entry.decision === "approval_granted" || entry.decision === "denied_approval");
  const lines = [];
  if (channel || decided.length) {
    lines.push(`Approvals: ${channel ? `\`${channel}\`` : "no approver (denied)"}, ${Math.round((timeoutMs ?? 0) / 1000)}s to answer, out-of-policy requests ${outOfPolicy === "ask" ? "can be approved" : "are denied"}.`, "");
  }
  if (!decided.length) return lines;
  lines.push(
    "| Decision | Secret | Request | Reason | Approver | Link |",
    "|---|---|---|---|---|---|",
    ...decided.slice(0, 50).map((entry) => {
      const a = entry.approval ?? {};
      const link = a.decisionUrl ?? a.url;
      return `| ${entry.decision === "approval_granted" ? "approved" : "denied"} | ${cell(entry.secrets?.join(", "))} | ${cell(`${entry.method} ${entry.host}${entry.path ?? ""}`)} | ${cell(entry.approvalReason)}${a.result === "deny" && a.reason !== "approver" ? ` (${cell(a.reason)})` : ""} | ${cell(a.approver?.login ?? "")} | ${link ? `[${cell(a.channel)}](${link})` : cell(a.channel)} |`;
    }),
    "",
  );
  return lines;
}
