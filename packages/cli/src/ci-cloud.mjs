import fs from "node:fs";

import { createCloudClient } from "./cloud.mjs";
import { TOKEN_PERMISSION_LEVELS, parsePolicy, parseTokenPermissions, policyWithin } from "./policy.mjs";
import { receiptCheckpointPath } from "./receipts.mjs";

/**
 * `ci run --cloud`: the org policy, short-lived GitHub tokens and receipt upload, through the
 * RabbitLock cloud API (docs/design/cloud-api.md).
 */

/** `contents:read,pull_requests:write` → { contents: "read", pull_requests: "write" }. */
export function parseTokenPermissionsFlag(text) {
  const entries = String(text ?? "").split(/[\s,]+/).filter(Boolean).map((pair) => pair.split(":"));
  const errors = [];
  if (entries.some((pair) => pair.length !== 2)) errors.push("use name:level pairs");
  const permissions = parseTokenPermissions(Object.fromEntries(entries.filter((pair) => pair.length === 2)), "--github-token-permissions", errors);
  if (errors.length) {
    throw new Error(`--github-token-permissions must list name:${TOKEN_PERMISSION_LEVELS.join("|")} pairs, for example contents:read,pull_requests:write (${errors[0]}).`);
  }
  return permissions;
}

/** Connects with the job's OIDC token and fetches the org policy. */
export async function connectCloud({ env = process.env, fetch } = {}) {
  const client = createCloudClient({ env, ...(fetch && { fetch }) });
  const org = await client.fetchOrgPolicy();
  return { client, org };
}

function substituteRepository(text, repository) {
  if (text.includes("${GITHUB_REPOSITORY}") && !/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repository ?? "")) {
    throw new Error("The policy uses ${GITHUB_REPOSITORY}, but GITHUB_REPOSITORY is not set to owner/repo.");
  }
  return text.replaceAll("${GITHUB_REPOSITORY}", repository ?? "");
}

/**
 * The policy `ci run --cloud` enforces: the repository policy when it is within the org policy
 * (else an error listing every violation), the org policy when the repository has none.
 */
export function resolveCloudPolicy(org, repoPolicy, { repository = process.env.GITHUB_REPOSITORY } = {}) {
  if (org.policy === null) {
    if (!repoPolicy) throw new Error("There is no repository policy and no org policy (rabbitlock/policy.yml in the org's .github repository).");
    return { policy: repoPolicy, note: "repository policy (the org has no RabbitLock policy)" };
  }
  const source = org.source ?? "org policy";
  const orgPolicy = parsePolicy(substituteRepository(org.policy, repository), source, { org: true });
  if (!repoPolicy) return { policy: orgPolicy, note: `org policy \`${source}\`` };
  const violations = policyWithin(orgPolicy, repoPolicy);
  if (violations.length) {
    throw new Error(`The repository policy is wider than the org policy (${source}):\n  - ${violations.join("\n  - ")}`);
  }
  return {
    policy: { ...repoPolicy, approvals: repoPolicy.approvals ?? orgPolicy.approvals, org: orgPolicy.org },
    note: `repository policy, within the org policy \`${source}\``,
  };
}

/** Mints the job's GitHub token; the guard uses it as GITHUB_TOKEN's real value. */
export async function mintGithubToken(client, permissions, { names, stdout = process.stdout } = {}) {
  if (!names.includes("GITHUB_TOKEN")) {
    throw new Error("--github-token-permissions needs GITHUB_TOKEN in the policy's secrets: that is where the minted token is used.");
  }
  const minted = await client.mintToken(permissions);
  stdout.write(`::add-mask::${minted.token}\n`);
  return minted;
}

/** base64url SPKI DER (as in summaries) → base64 raw 32-byte Ed25519 key (as the cloud API wants). */
export function rawPublicKey(spkiBase64url) {
  return Buffer.from(spkiBase64url, "base64url").subarray(-32).toString("base64");
}

/** Uploads the receipts, public key and checkpoint. Never throws: returns { url, verified } or { error }. */
export async function uploadRunReceipts(client, { receiptsPath, signingKey, job = process.env.GITHUB_JOB ?? "" }) {
  try {
    const checkpoint = JSON.parse(fs.readFileSync(receiptCheckpointPath(receiptsPath), "utf8"));
    const receipts = fs.readFileSync(receiptsPath, "utf8");
    return await client.uploadRun({ job, publicKey: rawPublicKey(signingKey), checkpoint, receipts });
  } catch (err) {
    return { error: err.message };
  }
}

/** Summary lines for cloud features. */
export function cloudSummary({ note, minted, upload }) {
  const lines = [];
  if (note) lines.push(`Policy: ${note}.`, "");
  if (minted) {
    const permissions = Object.entries(minted.permissions).map(([name, level]) => `${name}: ${level}`).join(", ");
    lines.push(`GITHUB_TOKEN: a short-lived token minted by RabbitLock for this job (${permissions}), expires ${minted.expiresAt}.`, "");
  }
  if (upload?.url) lines.push(`Receipts uploaded: [${upload.url}](${upload.url})${upload.verified ? " (verified by RabbitLock)" : " (not verified by RabbitLock)"}.`, "");
  else if (upload?.error) lines.push(`⚠️ Receipts were not uploaded: ${upload.error}`, "");
  return lines;
}
