import { randomBytes } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import YAML from "yaml";

import { rabbitlockHome, writePrivateFile } from "./paths.mjs";

export const POLICY_FILENAME = "rabbitlock.agent.yaml";
export const SECRET_NAME_PATTERN = /^[A-Z][A-Z0-9_]*$/;
export const PROJECT_PATTERN = /^[a-z0-9][a-z0-9-]{3,63}$/;
const APPROVAL_MODES = new Set(["never", "once", "every"]);
const HOST_PATTERN = /^(\*\.)?[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/;
/** Where a placeholder may be swapped for the real value. Headers (including Basic auth) by default. */
export const INJECT_LOCATIONS = ["header", "url", "body"];
const METHOD_PATTERN = /^[A-Z][A-Z0-9-]*$/;
const PATH_PATTERN = /^\/(?:[A-Za-z0-9_~.-]+\/)*[A-Za-z0-9_~.-]*$/;

function isMap(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function requireMap(value, fields, label, errors) {
  if (!isMap(value)) {
    errors.push(`${label} must be a map`);
    return false;
  }
  for (const field of Object.keys(value)) {
    if (!fields.includes(field)) errors.push(`${label} has unknown field ${field}`);
  }
  return true;
}

export function isPolicyPath(value) {
  return typeof value === "string" && PATH_PATTERN.test(value) &&
    value.trim() === value && !value.split("/").some((segment) => segment === "." || segment === "..");
}

function parseRequests(requests, label, errors) {
  if (!Array.isArray(requests)) {
    errors.push(`${label} must be a list`);
    return [];
  }
  return requests.filter((entry, i) => {
    const key = `${label}[${i}]`;
    if (!requireMap(entry, ["methods", "path", "path_prefix"], key, errors)) return false;
    const { methods, path: exact, path_prefix: prefix } = entry;
    if (methods === undefined && exact === undefined && prefix === undefined) {
      errors.push(`${key} must specify methods, path, or path_prefix`);
    }
    if (methods !== undefined && (!Array.isArray(methods) || methods.length === 0 ||
      methods.some((method) => typeof method !== "string" || !METHOD_PATTERN.test(method) || method.trim() !== method))) {
      errors.push(`${key}.methods must be a non-empty list of uppercase HTTP methods`);
    }
    if (exact !== undefined && prefix !== undefined) errors.push(`${key} must use only one of path and path_prefix`);
    for (const [field, value] of [["path", exact], ["path_prefix", prefix]]) {
      if (value !== undefined && !isPolicyPath(value)) errors.push(`${key}.${field} must be an absolute, unencoded path without dot or empty segments`);
    }
    return true;
  });
}

function parseHosts(value, label, errors, { allowEmpty = false } = {}) {
  if (!Array.isArray(value) || (value.length === 0 && !allowEmpty)) {
    errors.push(`${label} must be a ${allowEmpty ? "" : "non-empty "}list`);
    return [];
  }
  const hosts = value.map((host) => typeof host === "string" ? host.trim().toLowerCase() : "");
  if (hosts.some((host) => !HOST_PATTERN.test(host))) {
    errors.push(`${label} has invalid entries (expected bare host names)`);
  }
  return hosts;
}

function parseRule(rule, label, errors, { version }) {
  const fields = ["hosts", "approval", "inject"];
  if (version === 2) fields.push("requests");
  if (!requireMap(rule, fields, label, errors)) return {};
  const parsed = { hosts: parseHosts(rule.hosts, `${label}.hosts`, errors) };
  parsed.approval = rule.approval === undefined ? "never" : rule.approval;
  if (!APPROVAL_MODES.has(parsed.approval)) errors.push(`${label}.approval must be one of never|once|every`);
  parsed.inject = rule.inject === undefined ? ["header"] : rule.inject;
  if (!Array.isArray(parsed.inject) || parsed.inject.length === 0 ||
    parsed.inject.some((where) => !INJECT_LOCATIONS.includes(where)) || new Set(parsed.inject).size !== parsed.inject.length) {
    errors.push(`${label}.inject must be a non-empty list of ${INJECT_LOCATIONS.join("|")}`);
    parsed.inject = ["header"];
  }
  if (version === 2 && rule.requests !== undefined) {
    parsed.requests = parseRequests(rule.requests, `${label}.requests`, errors);
    if (Array.isArray(rule.requests) && rule.requests.length === 0) {
      errors.push(`${label}.requests must be a non-empty list when specified`);
    }
  }
  return parsed;
}

export function findPolicy(explicitPath, cwd = process.cwd()) {
  if (explicitPath) {
    return path.resolve(cwd, explicitPath);
  }
  let dir = cwd;
  for (;;) {
    const candidate = path.join(dir, POLICY_FILENAME);
    if (fs.existsSync(candidate)) {
      return candidate;
    }
    const parent = path.dirname(dir);
    if (parent === dir) {
      throw new Error(`No ${POLICY_FILENAME} found in ${cwd} or any parent. Run \`rabbitlock init\`.`);
    }
    dir = parent;
  }
}

/**
 * Parses and validates the agent policy. Unknown or malformed entries are errors:
 * a typo in a host list must never silently widen or drop protection.
 */
export function parsePolicy(text, policyPath) {
  const doc = YAML.parseDocument(text);
  const diagnostics = [...doc.errors, ...doc.warnings];
  if (diagnostics.length) throw new Error(`Invalid policy ${policyPath}: ${diagnostics[0].message}`);
  const parsed = doc.contents === null ? {} : doc.toJS();
  const baseDir = path.dirname(policyPath);
  const errors = [];
  const raw = requireMap(parsed, ["version", "project", "recipients", "secrets_file", "receipts", "egress", "secrets"], "policy", errors)
    ? parsed
    : {};
  const version = raw.version === undefined ? 1 : raw.version;
  if (version !== 1 && version !== 2) errors.push("version must be 1 or 2");
  for (const field of ["secrets_file", "receipts"]) {
    if (raw[field] !== undefined && (typeof raw[field] !== "string" || !raw[field].trim() || raw[field].includes("\0"))) {
      errors.push(`${field} must be a non-empty file path`);
    }
  }

  const project = raw.project;
  if (project !== undefined && (typeof project !== "string" || project.trim() !== project || !PROJECT_PATTERN.test(project))) {
    errors.push(`project must match ${PROJECT_PATTERN}`);
  }

  // Recipients: a hex public key, or { name, key } for readability.
  const rawRecipients = raw.recipients === undefined ? [] : raw.recipients;
  const recipientEntries = [];
  if (!Array.isArray(rawRecipients)) {
    errors.push("recipients must be a list");
  } else {
    for (const r of rawRecipients) {
      const entry = typeof r === "string"
        ? { name: null, key: r }
        : requireMap(r, ["name", "key"], "recipient", errors) ? { name: r.name ?? null, key: r.key } : null;
      if (!entry || typeof entry.key !== "string" || !/^[0-9a-f]+$/i.test(entry.key) || (entry.name !== null && typeof entry.name !== "string")) {
        errors.push("recipients entries must be a hex public key or { name, key }");
        continue;
      }
      recipientEntries.push({ name: entry.name, key: entry.key.toLowerCase() });
    }
  }

  const secrets = {};
  const rawSecrets = raw.secrets === undefined ? {} : raw.secrets;
  if (!isMap(rawSecrets)) {
    errors.push("secrets must be a map of NAME: { hosts, approval }");
  } else {
    for (const [name, rule] of Object.entries(rawSecrets)) {
      if (name.trim() !== name || !SECRET_NAME_PATTERN.test(name)) {
        errors.push(`secret name ${name} must match ${SECRET_NAME_PATTERN}`);
        continue;
      }
      secrets[name] = parseRule(rule, `secrets.${name}`, errors, { version });
    }
  }

  // Hosts that non-secret traffic may reach. Unset: any host (laptop default; \`ci run\` denies all).
  const egress = raw.egress === undefined ? null : parseHosts(raw.egress, "egress", errors, { allowEmpty: true });

  if (errors.length > 0) {
    throw new Error(`Invalid policy ${policyPath}:\n  - ${errors.join("\n  - ")}`);
  }

  // Where secrets and receipts live:
  //  - secrets_file set: in the repo (team mode: the encrypted file is committed and shared)
  //  - project set, no secrets_file: under RABBITLOCK_HOME/projects/<project> (individual mode)
  //  - neither (policies from before 0.4): in the repo, as before
  const projectDir = project ? path.join(rabbitlockHome(), "projects", project) : null;
  const secretsFile = raw.secrets_file
    ? path.resolve(baseDir, raw.secrets_file)
    : projectDir
      ? path.join(projectDir, "secrets.sops.json")
      : path.resolve(baseDir, "secrets.sops.json");
  const receipts = raw.receipts
    ? path.resolve(baseDir, raw.receipts)
    : projectDir
      ? path.join(projectDir, "receipts.jsonl")
      : path.resolve(baseDir, ".rabbitlock/receipts.jsonl");

  return {
    path: policyPath,
    version,
    project: project ?? null,
    mode: raw.secrets_file || !project ? "team" : "individual",
    secretsFile,
    receipts,
    recipients: recipientEntries.map((r) => r.key),
    recipientEntries,
    egress,
    secrets,
  };
}

export function loadPolicy(explicitPath) {
  const policyPath = findPolicy(explicitPath);
  return parsePolicy(fs.readFileSync(policyPath, "utf8"), policyPath);
}

export function migratePolicy(explicitPath) {
  const policyPath = findPolicy(explicitPath);
  const file = fs.realpathSync(policyPath);
  const text = fs.readFileSync(file, "utf8");
  if (parsePolicy(text, policyPath).version === 2) return false;
  const doc = YAML.parseDocument(text);
  doc.set("version", 2);
  const migrated = doc.toString();
  parsePolicy(migrated, policyPath);
  writePrivateFile(file, migrated);
  return true;
}

export function hostMatches(pattern, host) {
  const h = host.toLowerCase();
  if (pattern.startsWith("*.")) {
    return h.endsWith(pattern.slice(1)) && h.length > pattern.length - 1;
  }
  return h === pattern;
}

export function secretAllowedForHost(rule, host) {
  return rule.hosts.some((pattern) => hostMatches(pattern, host));
}

export function secretAllowedForRequest(rule, method, pathname) {
  if (!rule.requests?.length) return true;
  return rule.requests.some(({ methods, path: exact, path_prefix: prefix }) => {
    if (methods && !methods.includes(method)) return false;
    if (exact === undefined && prefix === undefined) return true;
    if (!isPolicyPath(pathname)) return false;
    if (exact !== undefined) return exact === pathname;
    const stem = prefix.endsWith("/") ? prefix : `${prefix}/`;
    return pathname === prefix || pathname.startsWith(stem);
  });
}

/** Hosts whose TLS the broker terminates so placeholders can be swapped. */
export function interceptHosts(policy) {
  return [...new Set(Object.values(policy.secrets).flatMap((rule) => rule.hosts))];
}

/** Whether non-secret traffic may reach `host`. `egress: null` allows any host. */
export function egressAllowed(policy, host, egress = policy.egress) {
  if (egress === null || egress === undefined) return true;
  return [...egress, ...interceptHosts(policy)].some((pattern) => hostMatches(pattern, host));
}

export function newProjectId() {
  return randomBytes(6).toString("hex");
}

/** Individual mode: nothing secret in the repo, nothing to decide about committing. */
export function examplePolicy(projectId = newProjectId()) {
  return `# RabbitLock policy: which hosts may receive each secret. Safe to commit; it contains no secrets.
# Encrypted values and receipts are kept on your machine, in ~/.rabbitlock/projects/<project>.
# To share secrets with teammates, run: rabbitlock team enable
version: 2
project: ${projectId}

secrets: {}
# Example:
#   GITHUB_TOKEN:
#     hosts: [api.github.com, github.com]
#     approval: never        # never | once (first use per session) | every
#   STRIPE_API_KEY:
#     hosts: [api.stripe.com]
#     approval: once
#     inject: [header]       # where the real value may go: header (default), url, body
`;
}
