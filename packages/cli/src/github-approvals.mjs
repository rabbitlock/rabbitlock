import { randomBytes } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { setTimeout as sleep } from "node:timers/promises";

import { hostMatches } from "./policy.mjs";

/**
 * Approval channel `github-comment`: the guard posts a comment on the PR or issue that started the
 * run, with the job's own token (the agent never sees it), and waits for `/rabbitlock approve <id>`
 * or `/rabbitlock deny <id>` from someone with write access to the repository.
 */

const WRITE_ROLES = new Set(["admin", "maintain", "write"]);
const COMMAND = /^\s*\/rabbitlock\s+(approve|deny)\s+(rl-[0-9a-f]{8})\s*$/gim;
const REQUEST_TIMEOUT_MS = 30000;

function isLoopback(url) {
  return ["127.0.0.1", "[::1]", "localhost"].includes(url.hostname);
}

export function githubApiUrl(env = process.env) {
  const url = new URL(env.GITHUB_API_URL || "https://api.github.com");
  if (url.protocol !== "https:" && !(url.protocol === "http:" && isLoopback(url))) throw new Error("GITHUB_API_URL must be HTTPS.");
  return url.href.replace(/\/+$/, "");
}

export function readEvent(eventPath) {
  if (!eventPath) return null;
  try {
    return JSON.parse(fs.readFileSync(eventPath, "utf8"));
  } catch {
    return null;
  }
}

/** The PR or issue the run belongs to, and who must not approve when it comes from a fork. */
export function eventTarget(event) {
  const pr = event?.pull_request;
  const number = pr?.number ?? event?.issue?.number ?? null;
  if (!Number.isSafeInteger(number) || number < 1) return null;
  const target = { number, isPullRequest: Boolean(pr || event?.issue?.pull_request), author: pr?.user?.login ?? event?.issue?.user?.login ?? null };
  if (pr) target.fork = !pr.head?.repo || pr.head.repo.full_name !== pr.base?.repo?.full_name;
  return target;
}

/** CODEOWNERS owners (users, and teams as org/slug) from the workspace as it was before the agent ran. */
export function readCodeowners(workspace) {
  const owners = { users: new Set(), teams: new Set() };
  for (const rel of [".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS"]) {
    let text;
    try {
      text = fs.readFileSync(path.join(workspace, rel), "utf8");
    } catch {
      continue;
    }
    for (const line of text.split("\n")) {
      for (const token of line.replace(/#.*/, "").trim().split(/\s+/).slice(1)) {
        const team = /^@([A-Za-z0-9-]+)\/([A-Za-z0-9_.-]+)$/.exec(token);
        const user = /^@([A-Za-z0-9-]+)$/.exec(token);
        if (team) owners.teams.add(`${team[1].toLowerCase()}/${team[2].toLowerCase()}`);
        else if (user) owners.users.add(user[1].toLowerCase());
      }
    }
    break;
  }
  return owners;
}

/** Inline code that can't break out of its span, the table, or mention anyone. */
export function code(value, max = 300) {
  const text = String(value ?? "").replace(/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069`]/g, "").replace(/\|/g, "\\|");
  return `\`${text.length > max ? `${text.slice(0, max)}…` : text}\``;
}

const REASONS = {
  out_of_policy: "The policy doesn't allow this method or path for this secret. Approving allows this one request.",
  approval_required: "The policy requires approval to use this secret.",
};

export function approvalComment({ shortId, request, runUrl, deadline }) {
  const { secret, method, host, port, path: requestPath, bodySha256, reason } = request;
  const destination = `${method} https://${host}${port && port !== 443 ? `:${port}` : ""}${requestPath}`;
  return [
    "### 🔒 RabbitLock: an agent is waiting for approval",
    "",
    `${REASONS[reason] ?? "This request needs approval."}${runUrl ? ` [Workflow run](${runUrl})` : ""}`,
    "",
    "| | |",
    "|---|---|",
    `| Secret | ${code(secret, 100)} |`,
    `| Request | ${code(destination, 500)} |`,
    `| Body SHA-256 | ${bodySha256 ? code(bodySha256) : "no body"} |`,
    `| Reason | ${code(reason)} |`,
    `| Expires | ${new Date(deadline).toISOString()} |`,
    "",
    "Someone with write access to this repository can answer with a comment:",
    "",
    "```",
    `/rabbitlock approve ${shortId}`,
    "```",
    "",
    `or \`/rabbitlock deny ${shortId}\`. No answer before it expires is a deny.`,
  ].join("\n");
}

function outcomeLine(verdict) {
  const who = verdict.approver ? ` by ${code(verdict.approver.login, 60)}` : "";
  if (verdict.result !== "deny") return `**✅ Approved${who}.** The request was sent.`;
  if (verdict.reason === "approver") return `**❌ Denied${who}.** The request was blocked.`;
  if (verdict.reason === "timeout") return "**⌛ No answer in time: denied.** The request was blocked.";
  return `**Denied (${code(verdict.reason, 60)}).** The request was blocked.`;
}

async function abortableSleep(ms, signal) {
  try {
    await sleep(Math.max(0, ms), undefined, { signal });
    return true;
  } catch {
    return false;
  }
}

/**
 * Options: token (the job's token), apiUrl, repository (owner/repo), event (parsed payload),
 * actors (logins to exclude when the event comes from a fork), runUrl, approvers (org policy
 * `approvers` or null), codeowners (readCodeowners snapshot), agentTokens (real values the agent
 * can use against the GitHub API: their owners can't approve), pollMs, log.
 */
export function createGithubCommentApprover({
  token, apiUrl, repository, event, actors = [], runUrl, approvers = null, codeowners = null, agentTokens = [],
  pollMs = 5000, maxPollMs = 30000, log = () => {}, fetch: fetchImpl = globalThis.fetch,
} = {}) {
  const target = eventTarget(event);
  const permissions = new Map();
  const teamMembers = new Map();
  let excluded = null;

  async function api(method, route, body) {
    const response = await fetchImpl(`${apiUrl}${route}`, {
      method,
      headers: {
        authorization: `Bearer ${token}`,
        accept: "application/vnd.github+json",
        "x-github-api-version": "2022-11-28",
        "user-agent": "rabbitlock-agent-guard",
        ...(body !== undefined && { "content-type": "application/json" }),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
      redirect: "error",
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    });
    const data = await response.json().catch(() => null);
    return { status: response.status, data, headers: response.headers };
  }

  /** Seconds to wait when GitHub says we are rate limited, else null. */
  function rateLimitWait({ status, headers }) {
    if (status !== 403 && status !== 429) return null;
    const retryAfter = Number(headers.get("retry-after"));
    if (Number.isFinite(retryAfter) && retryAfter > 0) return retryAfter * 1000;
    if (headers.get("x-ratelimit-remaining") === "0") {
      const reset = Number(headers.get("x-ratelimit-reset"));
      return Number.isFinite(reset) ? Math.max(1000, reset * 1000 - Date.now()) : 60000;
    }
    return status === 429 ? 60000 : null;
  }

  /** Bots, the agent's own GitHub identities, and for fork PRs the author and the actor. */
  async function exclusions() {
    if (excluded) return excluded;
    const logins = new Set();
    let fork = target.fork;
    let author = target.author;
    if (target.isPullRequest && fork === undefined) {
      const pr = await api("GET", `/repos/${repository}/pulls/${target.number}`).catch(() => null);
      fork = pr?.status === 200 ? !pr.data?.head?.repo || pr.data.head.repo.full_name !== pr.data.base?.repo?.full_name : true;
      author = pr?.data?.user?.login ?? author;
    }
    if (fork) for (const login of [author, ...actors]) if (login) logins.add(login.toLowerCase());
    for (const value of agentTokens) {
      const response = await fetchImpl(`${apiUrl}/user`, {
        headers: { authorization: `Bearer ${value}`, accept: "application/vnd.github+json", "user-agent": "rabbitlock-agent-guard" },
        redirect: "error",
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      });
      const data = await response.json().catch(() => null);
      if (response.status === 200 && typeof data?.login === "string") logins.add(data.login.toLowerCase());
      else if (response.status !== 401 && response.status !== 403) throw new Error(`could not identify the owner of a token the agent can use (HTTP ${response.status})`);
    }
    excluded = logins;
    return logins;
  }

  async function hasWriteAccess(login) {
    if (!permissions.has(login)) {
      const { status, data } = await api("GET", `/repos/${repository}/collaborators/${encodeURIComponent(login)}/permission`);
      permissions.set(login, status === 200 && (WRITE_ROLES.has(data?.permission) || WRITE_ROLES.has(data?.role_name)));
    }
    return permissions.get(login);
  }

  async function inTeam(org, slug, login) {
    const key = `${org}/${slug}/${login}`;
    if (!teamMembers.has(key)) {
      const { status, data } = await api("GET", `/orgs/${encodeURIComponent(org)}/teams/${encodeURIComponent(slug)}/memberships/${encodeURIComponent(login)}`)
        .catch(() => ({ status: 0 }));
      teamMembers.set(key, status === 200 && data?.state === "active");
    }
    return teamMembers.get(key);
  }

  /** Org `approvers` (when set) narrow who may approve; write access is always required. */
  async function isApprover(login) {
    if (!(await hasWriteAccess(login))) return false;
    if (!approvers) return true;
    const lower = login.toLowerCase();
    if (approvers.users.some((user) => user.toLowerCase() === lower)) return true;
    const owner = repository.split("/")[0];
    const teams = approvers.teams.map((slug) => [owner, slug]);
    if (approvers.codeowners && codeowners) {
      if (codeowners.users.has(lower)) return true;
      teams.push(...[...codeowners.teams].map((team) => team.split("/")));
    }
    for (const [org, slug] of teams) if (await inTeam(org, slug, login)) return true;
    return false;
  }

  return async (request, { signal, deadline }) => {
    const denied = (reason, extra = {}) => ({ channel: "github-comment", result: "deny", reason, ...extra });
    if (!target) return denied("no_pull_request_or_issue");
    if (!token) return denied("no_github_token");
    if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repository ?? "")) return denied("no_repository");
    const shortId = `rl-${randomBytes(4).toString("hex")}`;
    let skip;
    try {
      skip = await exclusions();
    } catch (err) {
      log(`approval: ${err.message}; denying.`);
      return denied("approver_check_failed");
    }

    let posted;
    try {
      posted = await api("POST", `/repos/${repository}/issues/${target.number}/comments`, {
        body: approvalComment({ shortId, request, runUrl, deadline }),
      });
    } catch (err) {
      posted = { status: 0, data: { message: err.cause?.code ?? err.message } };
    }
    if (posted.status !== 201 || !Number.isSafeInteger(posted.data?.id)) {
      const detail = `HTTP ${posted.status}${posted.data?.message ? `: ${String(posted.data.message).slice(0, 200)}` : ""}`;
      log(`could not post the approval comment (${detail}). Give the job \`permissions: pull-requests: write\` (PRs) or \`issues: write\` (issues). Denying.`);
      return denied("comment_failed", { detail });
    }
    const commentId = posted.data.id;
    const ref = { id: shortId, url: posted.data.html_url ?? null };
    log(`waiting for approval of ${request.method} ${request.host}${request.path} (${request.secret}): comment \`/rabbitlock approve ${shortId}\` on #${target.number}${ref.url ? ` (${ref.url})` : ""}`);

    const since = new Date(Date.now() - 60000).toISOString();
    const seen = new Map();
    let verdict = null;
    let wait = pollMs;
    while (!verdict && !signal.aborted && Date.now() < deadline) {
      if (!(await abortableSleep(Math.min(wait, deadline - Date.now()), signal))) break;
      wait = Math.min(wait * 1.5, maxPollMs);
      if (Date.now() >= deadline) break;
      try {
        for (let page = 1; page <= 10 && !verdict; page += 1) {
          const listed = await api("GET", `/repos/${repository}/issues/${target.number}/comments?since=${encodeURIComponent(since)}&per_page=100&page=${page}`);
          const limited = rateLimitWait(listed);
          if (limited !== null) {
            log(`GitHub API rate limit: checking again in ${Math.ceil(limited / 1000)}s.`);
            wait = Math.max(wait, limited);
            break;
          }
          if (listed.status !== 200 || !Array.isArray(listed.data)) break;
          for (const comment of listed.data.sort((a, b) => a.id - b.id)) {
            if (!(comment?.id > commentId) || seen.get(comment.id) === comment.updated_at) continue;
            seen.set(comment.id, comment.updated_at);
            const user = comment.user ?? {};
            const login = typeof user.login === "string" ? user.login : "";
            const commands = [...String(comment.body ?? "").matchAll(COMMAND)].filter((match) => match[2] === shortId);
            if (!commands.length || !login) continue;
            if (user.type === "Bot" || login.endsWith("[bot]") || skip.has(login.toLowerCase())) {
              log(`ignored /rabbitlock ${commands[0][1]} from ${login}: not allowed to approve this run.`);
              continue;
            }
            if (!(await isApprover(login))) {
              log(`ignored /rabbitlock ${commands[0][1]} from ${login}: not an approver for ${repository}.`);
              continue;
            }
            const approve = commands.every((match) => match[1].toLowerCase() === "approve");
            verdict = {
              channel: "github-comment",
              result: approve ? "once" : "deny",
              reason: "approver",
              approver: { login, id: user.id ?? null },
              ...ref,
              decisionUrl: comment.html_url ?? null,
            };
            break;
          }
          if (listed.data.length < 100) break;
        }
      } catch (err) {
        log(`checking approval comments failed (${err.cause?.code ?? err.message}); retrying.`);
      }
    }
    verdict ??= denied(signal.aborted ? signal.reason ?? "cancelled" : "timeout", ref);
    try {
      await api("PATCH", `/repos/${repository}/issues/comments/${commentId}`, {
        body: `${approvalComment({ shortId, request, runUrl, deadline }).split("\n\nSomeone with write access")[0]}\n\n${outcomeLine(verdict)}`,
      });
    } catch {
      // The decision stands even if the comment can't be updated.
    }
    return verdict;
  };
}

/** Secrets the agent can send to the GitHub API: their owners must not count as approvers. */
export function agentGithubTokens(policy, values, apiUrl) {
  const apiHost = new URL(apiUrl).hostname;
  return Object.entries(policy.secrets)
    .filter(([name, rule]) => name === "GITHUB_TOKEN" || rule.hosts.some((pattern) => hostMatches(pattern, apiHost)))
    .map(([name]) => values[name])
    .filter(Boolean);
}
