import { createHash, randomUUID } from "node:crypto";

import { loadSeed } from "../crypto.mjs";
import { secretsForTarget } from "../policy.mjs";
import { createReceiptWriter } from "../receipts.mjs";
import { readBrokeredValues } from "../run.mjs";

export const MANAGED_TARGET = "claude-managed-agents";
const OWNER = "rabbitlock_project";
const VAULT_ID = /^vlt_[a-zA-Z0-9]+$/;
const CREDENTIAL_ID = /^vcrd_[a-zA-Z0-9]+$/;
const VAULT_NAME = /^[A-Z_][A-Z0-9_]{0,254}$/;
const ENVIRONMENT_VARIABLE = "environment_variable";
const MAX_CREDENTIALS = 20;

function desiredCredentials(policy) {
  if (!policy.project) throw new Error(`${MANAGED_TARGET} needs a stable project ID in the policy.`);
  const rules = Object.entries(secretsForTarget(policy, MANAGED_TARGET));
  if (rules.length > MAX_CREDENTIALS) throw new Error(`An Anthropic vault holds at most ${MAX_CREDENTIALS} credentials.`);
  return new Map(rules.sort(([a], [b]) => a.localeCompare(b, "en")).map(([name, { hosts, approval, requests }]) => {
    if (approval !== "never" || requests?.length) {
      throw new Error(`${MANAGED_TARGET} cannot enforce per-use approvals or method/path rules for ${name}.`);
    }
    if (name.length > 255) throw new Error(`${name} exceeds the vault credential name limit.`);
    const allowed = [...new Set(hosts)].sort();
    if (allowed.length > 16) throw new Error(`${name} exceeds the vault limit of 16 allowed hosts.`);
    return [name, { networking: { type: "limited", allowed_hosts: allowed }, injection_location: { header: true, body: false } }];
  }));
}

function client(vault, apiKey, fetcher) {
  if (!vault || !VAULT_ID.test(vault) || vault.trim() !== vault) {
    throw new Error(`Specify an Anthropic vault ID with --vault when using ${MANAGED_TARGET}.`);
  }
  if (!apiKey) throw new Error(`${MANAGED_TARGET} requires ANTHROPIC_API_KEY for the vault's workspace.`);
  const base = `https://api.anthropic.com/v1/vaults/${vault}/credentials`;
  return async (method, suffix, body) => {
    let response;
    try {
      response = await fetcher(base + suffix, {
        method,
        headers: {
          "x-api-key": apiKey,
          "anthropic-version": "2026-10-21",
          "anthropic-beta": "managed-agents-2026-04-01",
          ...(body && { "content-type": "application/json" }),
        },
        body: body && JSON.stringify(body),
        redirect: "error",
        signal: AbortSignal.timeout(15000),
      });
    } catch {
      throw new Error(`Anthropic vault ${method} request failed. Run check to determine the current scope.`);
    }
    if (!response.ok) {
      await response.body?.cancel().catch(() => {});
      throw new Error(`Anthropic vault ${method} request returned HTTP ${response.status}.`);
    }
    try {
      return await response.json();
    } catch {
      throw new Error("Anthropic vault returned an unreadable response.");
    }
  };
}

async function listCredentials(request, vault) {
  const active = [];
  const pages = new Set();
  let page;
  do {
    const query = new URLSearchParams({ limit: "100" });
    if (page) query.set("page", page);
    const result = await request("GET", `?${query}`);
    if (!Array.isArray(result?.data) || (result.next_page != null && typeof result.next_page !== "string")) {
      throw new Error("Anthropic vault returned an invalid credential list.");
    }
    for (const credential of result.data) {
      if (credential?.type !== "vault_credential" || credential.vault_id !== vault || typeof credential.id !== "string" ||
        !CREDENTIAL_ID.test(credential.id) || credential.id.trim() !== credential.id || typeof credential.auth?.type !== "string") {
        throw new Error("Anthropic vault returned an invalid credential.");
      }
      if (credential.archived_at === null) active.push(credential);
      else if (typeof credential.archived_at !== "string") throw new Error("Anthropic vault omitted credential archive status.");
    }
    page = result.next_page;
    if (page && pages.has(page)) throw new Error("Anthropic vault repeated a credential page.");
    pages.add(page);
  } while (page);
  return active;
}

function scopeChanges(actual, expected) {
  const { networking, injection_location: location } = actual;
  const patch = {};
  if (networking?.type !== "limited" || !Array.isArray(networking.allowed_hosts) ||
    JSON.stringify([...networking.allowed_hosts].sort()) !== JSON.stringify(expected.networking.allowed_hosts)) {
    patch.networking = expected.networking;
  }
  if (location?.header !== true || location.body !== false) patch.injection_location = expected.injection_location;
  return patch;
}

function reconcile(desired, remote, project, rotate) {
  const archive = [];
  const current = new Map();
  for (const credential of remote) {
    if (credential.auth.type !== ENVIRONMENT_VARIABLE) continue;
    const name = credential.auth.secret_name;
    if (typeof name !== "string" || !VAULT_NAME.test(name) || name.trim() !== name || current.has(name)) {
      throw new Error("Anthropic vault returned an invalid or duplicate credential name.");
    }
    current.set(name, credential);
    if (!desired.has(name) && credential.metadata?.[OWNER] === project) {
      archive.push({ action: "archive", name, id: credential.id });
    }
  }

  const changes = archive;
  for (const [name, scope] of desired) {
    const credential = current.get(name);
    if (!credential) {
      changes.push({ action: "create", name, scope, upload: true });
    } else if (credential.metadata?.[OWNER] !== project) {
      changes.push({ action: "conflict", name });
    } else {
      const patch = scopeChanges(credential.auth, scope);
      if (Object.keys(patch).length || rotate === name) {
        changes.push({ action: "update", name, id: credential.id, scope, patch, upload: rotate === name });
      }
    }
  }
  return changes;
}

function printChange({ action, name, scope, upload }) {
  if (action === "conflict") return `Conflict ${name} (credential belongs to another owner)`;
  if (action === "archive") return `Archive ${name} (requires --prune on apply)`;
  const verb = action === "create" ? "Create" : "Update";
  const transfer = upload ? ", upload local credential value to Anthropic" : "";
  return `${verb} ${name} (header substitution for ${scope.networking.allowed_hosts.join(", ")}${transfer})`;
}

async function applyChange(request, change, policy, values, vault) {
  if (change.action === "archive") {
    await request("POST", `/${change.id}/archive`);
    return;
  }

  const create = change.action === "create";
  const auth = { type: ENVIRONMENT_VARIABLE, ...(create ? change.scope : change.patch) };
  if (change.upload) auth.secret_value = values[change.name];
  const body = create
    ? { auth: { ...auth, secret_name: change.name }, metadata: { [OWNER]: policy.project } }
    : { auth };
  const response = await request("POST", create ? "" : `/${change.id}`, body);
  if (response?.vault_id !== vault || response.archived_at !== null || response.metadata?.[OWNER] !== policy.project ||
    response.auth?.type !== ENVIRONMENT_VARIABLE || response.auth.secret_name !== change.name ||
    Object.keys(scopeChanges(response.auth, change.scope)).length) {
    throw new Error(`Anthropic did not confirm the requested scope for ${change.name}. Run check before using this vault.`);
  }
}

export async function syncManagedVault(policy, command, { vault, prune = false, rotate } = {}, {
  apiKey = process.env.ANTHROPIC_API_KEY,
  fetcher = fetch,
  getSeed = loadSeed,
  readValues = (names, seed) => readBrokeredValues(policy, names, seed),
} = {}) {
  const request = client(vault, apiKey, fetcher);
  const desired = desiredCredentials(policy);
  if (rotate !== undefined && !desired.has(rotate)) throw new Error(`--rotate requires an enabled secret name in the target policy.`);
  const current = await listCredentials(request, vault);
  const changes = reconcile(desired, current, policy.project, rotate);
  const lines = changes.map(printChange);
  if (command === "plan") return { lines, drift: changes.length > 0 };

  const seed = await getSeed();
  const receipt = createReceiptWriter(policy.receipts, randomUUID(), {}, seed);
  const configSha256 = createHash("sha256").update(JSON.stringify([...desired])).digest("hex");
  const details = { target: MANAGED_TARGET, vault, configSha256, credentialScopes: Object.fromEntries(desired) };
  if (command === "check") {
    receipt({
      ...details, decision: "config_check", status: changes.length ? "drift" : "current",
      changes: changes.map(({ action, name, patch }) => ({ action, name, ...(patch && { fields: Object.keys(patch) }) })),
    });
    return { lines, drift: changes.length > 0 };
  }

  if (changes.some(({ action }) => action === "conflict")) {
    throw new Error(lines.filter((line) => line.startsWith("Conflict ")).join("\n"));
  }
  const archives = changes.filter(({ action }) => action === "archive");
  if (archives.length && !prune) {
    throw new Error(`Vault contains retired RabbitLock credentials: ${archives.map(({ name }) => name).join(", ")}. Use --prune to archive them.`);
  }
  const creates = changes.filter(({ action }) => action === "create");
  if (current.length - archives.length + creates.length > MAX_CREDENTIALS) {
    throw new Error(`This apply would exceed the vault limit of ${MAX_CREDENTIALS} active credentials.`);
  }

  // Validate all uploaded values before the first remote write.
  const names = changes.filter(({ upload }) => upload).map(({ name }) => name);
  const values = names.length ? await readValues(names, seed) : {};
  for (const name of names) {
    const value = values[name];
    if (typeof value !== "string" || value.length < 1 || [...value].length > 4096 || /[\x00-\x1f\x7f]/.test(value)) {
      throw new Error(`${name} is not a valid vault credential value (expected 1–4096 characters without control characters).`);
    }
  }

  receipt({ ...details, decision: "config_apply_start", changes: changes.length });
  try {
    for (const change of changes) {
      await applyChange(request, change, policy, values, vault);
      receipt({ ...details, decision: "config_apply_write", action: change.action, secrets: [change.name] });
    }
    if (changes.length && reconcile(desired, await listCredentials(request, vault), policy.project).length) {
      throw new Error("Anthropic vault still differs from the policy after apply. Run check before using it.");
    }
  } catch (err) {
    receipt({ ...details, decision: "config_apply", status: "unverified" });
    throw err;
  }
  receipt({ ...details, decision: "config_apply", status: "current", changed: changes.length > 0 });
  return { lines, drift: false };
}
