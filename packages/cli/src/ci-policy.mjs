import { INJECT_LOCATIONS, hostMatches, isPolicyPath, parsePolicy } from "./policy.mjs";

/**
 * `rabbitlock ci policy --from-receipts`: the tightest version-2 policy that allows what a run did.
 *
 * Per secret: the hosts it was used on, one rule per method and path, and only the inject
 * locations used. A path segment that looks like an id (a number, a hex string of 7+ characters
 * with a digit, a UUID) turns the rule into a `path_prefix` at its parent, so the next run's
 * issue or PR numbers still match. Hosts reached without a secret become `egress`.
 */

const REPOSITORY_TOKEN = "${GITHUB_REPOSITORY}";
const SEGMENT = /^[A-Za-z0-9_~.-]+$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function looksLikeId(segment) {
  return /^\d+$/.test(segment) || UUID.test(segment) ||
    (/^[0-9a-f]{7,}$/i.test(segment) && (/\d/.test(segment) || segment.length >= 32));
}

/** Requests that used a secret: allowed ones, and in audit mode those the policy would have blocked. */
function secretUse(entry) {
  if (entry.decision === "injected" || entry.decision === "upstream_error") return true;
  return entry.decision === "audit_would_block" && entry.would !== "blocked_egress";
}

function egressUse(entry) {
  return entry.decision === "allowed_egress" || (entry.decision === "audit_would_block" && entry.would === "blocked_egress");
}

/**
 * The rule for one request path: `{ path }` or `{ path_prefix }` with `${GITHUB_REPOSITORY}` put
 * back, or `{}` (any path) when not even the first segment can be matched.
 */
export function pathRule(pathname, repository) {
  const segments = pathname.split("/").slice(1);
  const repo = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repository ?? "") ? repository.split("/") : null;
  // Mark owner/repo (or owner/repo.git) so the repository's own name is never mistaken for an id.
  const repoAt = new Set();
  if (repo) {
    for (let i = 0; i + 1 < segments.length; i += 1) {
      if (segments[i] === repo[0] && (segments[i + 1] === repo[1] || segments[i + 1] === `${repo[1]}.git`)) {
        repoAt.add(i).add(i + 1);
        i += 1;
      }
    }
  }
  const render = (count) => {
    const out = [];
    for (let i = 0; i < count; i += 1) {
      if (repoAt.has(i) && repoAt.has(i + 1) && segments[i] === repo[0]) {
        out.push(`${REPOSITORY_TOKEN}${segments[i + 1].endsWith(".git") && segments[i + 1] !== repo[1] ? ".git" : ""}`);
        i += 1;
      } else {
        out.push(segments[i]);
      }
    }
    return `/${out.join("/")}`;
  };
  const cut = segments.findIndex((segment, i) => !repoAt.has(i) && (
    (segment === "" && i !== segments.length - 1) || (segment !== "" && (!SEGMENT.test(segment) || segment === "." || segment === ".." || segment.includes("rl_ph_") || looksLikeId(segment)))
  ));
  if (cut === -1) return isPolicyPath(pathname) ? { path: render(segments.length) } : {};
  // A cut inside owner/repo can't happen (those are marked); a cut at the first segment means any path.
  return cut === 0 ? {} : { path_prefix: render(cut) };
}

/** Whether rule `a` allows everything rule `b` allows. */
function covers(a, b) {
  if (a === b || !b.methods.every((method) => a.methods.includes(method))) return false;
  if (a.path === undefined && a.path_prefix === undefined) return true;
  if (a.path_prefix === undefined) return false;
  const target = b.path ?? b.path_prefix;
  if (target === undefined) return false;
  const stem = a.path_prefix.endsWith("/") ? a.path_prefix : `${a.path_prefix}/`;
  return target === a.path_prefix || target.startsWith(stem);
}

/** Merges rules with the same path, then drops rules another rule already covers. */
function tighten(rules) {
  const byPath = new Map();
  for (const rule of rules) {
    const key = rule.path !== undefined ? `p:${rule.path}` : rule.path_prefix !== undefined ? `x:${rule.path_prefix}` : "*";
    const existing = byPath.get(key);
    if (existing) existing.methods = [...new Set([...existing.methods, ...rule.methods])];
    else byPath.set(key, { ...rule, methods: [...rule.methods] });
  }
  const merged = [...byPath.values()].map((rule) => ({ ...rule, methods: rule.methods.sort() }));
  const kept = merged.filter((rule) => !merged.some((other) => covers(other, rule)));
  return kept.sort((a, b) => (a.path ?? a.path_prefix ?? "").localeCompare(b.path ?? b.path_prefix ?? "") || a.methods.join().localeCompare(b.methods.join()));
}

function flow(list) {
  return `[${list.join(", ")}]`;
}

/**
 * Builds the policy text. `entries` are parsed receipts; `current` is the parsed policy the run
 * used (for approval settings and to report unused secrets). Returns { text, warnings }.
 */
export function generatePolicy(entries, { current = null, repository = process.env.GITHUB_REPOSITORY, source = "receipts" } = {}) {
  const warnings = [];
  const uses = new Map();
  const audited = entries.some((entry) => entry.decision === "session_start" && entry.audit === true);
  if (!audited) {
    warnings.push("These receipts are not from an audit run (`ci run --audit`): requests the policy blocked are not in the result, and hosts reached without a secret were not recorded.");
  }
  for (const entry of entries.filter(secretUse)) {
    if (typeof entry.host !== "string" || typeof entry.method !== "string" || typeof entry.path !== "string") continue;
    for (const name of entry.secrets ?? []) {
      if (!uses.has(name)) uses.set(name, { hosts: new Set(), rules: [], inject: new Set() });
      const use = uses.get(name);
      use.hosts.add(entry.host);
      use.rules.push({ methods: [entry.method], ...pathRule(entry.path, repository) });
      const where = entry.inject?.[name];
      for (const location of Array.isArray(where) ? where : current?.secrets[name]?.inject ?? ["header"]) use.inject.add(location);
    }
  }
  const secretHosts = [...uses.values()].flatMap((use) => [...use.hosts]);
  const egress = [...new Set(entries.filter(egressUse).map((entry) => entry.host).filter((host) => typeof host === "string"))]
    .filter((host) => !secretHosts.some((pattern) => hostMatches(pattern, host)))
    .sort();

  for (const name of Object.keys(current?.secrets ?? {})) {
    if (!uses.has(name)) warnings.push(`${name} was not used in the recorded run, so it is left out. Add it back if the agent needs it.`);
  }
  for (const [name, use] of uses) {
    if (use.rules.some((rule) => rule.path === undefined && rule.path_prefix === undefined)) {
      warnings.push(`${name}: a path could not be expressed as a rule, so a rule allows its method on any path. Review it.`);
    }
  }

  const lines = [
    `# Generated by \`rabbitlock ci policy\` from ${source}.`,
    "# It allows exactly what the recorded run did. Review it before committing, and run the agent once more",
    "# under it: requests this run didn't make are blocked.",
    "version: 2",
    "",
    "# Hosts the agent reached without a secret.",
    `egress: ${flow(egress)}`,
    "",
    uses.size ? "secrets:" : "secrets: {}",
  ];
  for (const name of [...uses.keys()].sort()) {
    const use = uses.get(name);
    const rule = current?.secrets[name];
    lines.push(`  ${name}:`, `    hosts: ${flow([...use.hosts].sort())}`);
    if (rule && rule.approval !== "never") lines.push(`    approval: ${rule.approval}`);
    const inject = INJECT_LOCATIONS.filter((where) => use.inject.has(where));
    if (inject.length && (inject.length !== 1 || inject[0] !== "header")) lines.push(`    inject: ${flow(inject)}`);
    lines.push("    requests:");
    for (const request of tighten(use.rules)) {
      lines.push(`      - methods: ${flow(request.methods)}`);
      if (request.path !== undefined) lines.push(`        path: ${request.path}`);
      if (request.path_prefix !== undefined) lines.push(`        path_prefix: ${request.path_prefix}`);
    }
  }
  const text = `${lines.join("\n")}\n`;
  // The result must load the way `ci run` loads it.
  parsePolicy(text.replaceAll(REPOSITORY_TOKEN, repository || "owner/repo"), "generated policy");
  return { text, warnings };
}
