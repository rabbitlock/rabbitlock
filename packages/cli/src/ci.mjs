import { spawn } from "node:child_process";
import { randomBytes, randomUUID } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { approvalsSummary, createCiApprovals } from "./ci-approvals.mjs";
import { cloudSummary, mintGithubToken, uploadRunReceipts } from "./ci-cloud.mjs";
import { createContextFactory, loadLocalCA } from "./ca.mjs";
import { auditPolicy, auditReceipts } from "./ci-audit.mjs";
import {
  asAgent, claimAgentUser, cleanupStale, ensureAgentUser, exec, firewallCommands, firewallError, freshHome, grantWorkspace,
  killProcessesOf, preflight, revokeWorkspace,
} from "./ci-host.mjs";
import { makePlaceholders } from "./placeholders.mjs";
import { startProxy } from "./proxy.mjs";
import { writeCheckpointFiles } from "./receipt-offline.mjs";
import { createReceiptWriter, readReceipts, verifyReceipts } from "./receipts.mjs";
import { deriveEd25519, exportSigningPublicKey } from "./signing.mjs";

/**
 * `rabbitlock ci run`: guard an AI agent on a CI runner (GitHub Actions first).
 *
 * The real secrets live only in this process, read from its environment. The agent runs as a
 * separate unprivileged user that has no sudo, cannot read this process or the runner's files,
 * and whose network is limited by the kernel (iptables owner match) to RabbitLock's proxy. It
 * holds placeholders. The proxy swaps in a real value only on HTTPS requests the policy allows,
 * blocks every other host, replaces real values echoed back in responses, and signs a receipt
 * for each decision.
 */

export const AGENT_USER = "rabbitlock-agent";
export const ISOLATION_MODES = ["user", "none"];

/** Non-secret variables the agent gets from the runner. Everything else is dropped. */
export const PASSED_ENV = [
  "PATH", "LANG", "LANGUAGE", "LC_ALL", "LC_CTYPE", "TERM", "TZ", "CI",
  "GITHUB_ACTIONS", "GITHUB_REPOSITORY", "GITHUB_REPOSITORY_OWNER", "GITHUB_REPOSITORY_ID",
  "GITHUB_SHA", "GITHUB_REF", "GITHUB_REF_NAME", "GITHUB_REF_TYPE", "GITHUB_HEAD_REF", "GITHUB_BASE_REF",
  "GITHUB_EVENT_NAME", "GITHUB_RUN_ID", "GITHUB_RUN_NUMBER", "GITHUB_RUN_ATTEMPT", "GITHUB_ACTOR",
  "GITHUB_TRIGGERING_ACTOR", "GITHUB_WORKFLOW", "GITHUB_JOB", "GITHUB_SERVER_URL", "GITHUB_API_URL",
  "GITHUB_GRAPHQL_URL", "GITHUB_WORKSPACE", "RUNNER_OS", "RUNNER_ARCH",
];

/**
 * Never passed, even when named with --env: runner tokens, files that change later steps
 * (GITHUB_ENV, GITHUB_PATH, GITHUB_OUTPUT...), and RabbitLock's own settings.
 */
export function isForbiddenEnv(name) {
  return /^(RABBITLOCK_|ACTIONS_|INPUT_)/.test(name) ||
    ["GITHUB_ENV", "GITHUB_PATH", "GITHUB_OUTPUT", "GITHUB_STATE", "GITHUB_STEP_SUMMARY", "GITHUB_EVENT_PATH"].includes(name);
}

/** Git authenticates with the GITHUB_TOKEN placeholder; RabbitLock swaps it on the wire. */
export const GIT_CREDENTIAL_HELPER =
  '!f() { test "$1" = get || exit 0; echo username=x-access-token; echo "password=$GITHUB_TOKEN"; }; f';

/** Builds the agent's whole environment from an allowlist. No real value can be in it. */
export function buildCiEnv(parentEnv, { names = [], placeholders, values, proxyUrl, ca, home, user, eventPath, session, isolation }) {
  const realValues = new Set(Object.values(values).filter((value) => value.length > 0));
  const env = {};
  for (const name of [...PASSED_ENV, ...names]) {
    if (isForbiddenEnv(name) || placeholders.has(name)) continue;
    const value = parentEnv[name];
    if (typeof value === "string" && !realValues.has(value)) env[name] = value;
  }
  for (const [name, placeholder] of placeholders) env[name] = placeholder;
  if (placeholders.has("GITHUB_TOKEN")) {
    env.GH_TOKEN = placeholders.get("GITHUB_TOKEN");
    Object.assign(env, {
      GIT_CONFIG_COUNT: "2",
      GIT_CONFIG_KEY_0: "credential.helper",
      GIT_CONFIG_VALUE_0: "",
      GIT_CONFIG_KEY_1: "credential.helper",
      GIT_CONFIG_VALUE_1: GIT_CREDENTIAL_HELPER,
    });
  }
  if (eventPath) env.GITHUB_EVENT_PATH = eventPath;
  Object.assign(env, {
    HOME: home,
    USER: user,
    LOGNAME: user,
    HTTPS_PROXY: proxyUrl,
    https_proxy: proxyUrl,
    HTTP_PROXY: proxyUrl,
    http_proxy: proxyUrl,
    NO_PROXY: "",
    no_proxy: "",
    NODE_USE_ENV_PROXY: "1",
    NODE_EXTRA_CA_CERTS: ca.certPath,
    SSL_CERT_FILE: ca.bundlePath,
    REQUESTS_CA_BUNDLE: ca.bundlePath,
    CURL_CA_BUNDLE: ca.bundlePath,
    GIT_SSL_CAINFO: ca.bundlePath,
    RABBITLOCK_ACTIVE: "1",
    RABBITLOCK_SESSION: session,
    RABBITLOCK_SANDBOX: isolation === "user" ? "ci-user" : "none",
  });
  return env;
}

export { firewallCommands };

const SKIP_DIRS = new Set(["node_modules", ".git"]);
const MAX_SCAN_FILES = 20000;
const MAX_SCAN_BYTES = 2 * 1024 * 1024;

/**
 * Files in the workspace the agent could read that contain a real value, including credentials
 * that actions/checkout persists in .git/config. Returns relative paths, never values.
 */
export function findExposedValues(root, values) {
  const real = Object.entries(values).filter(([, value]) => value.length >= 6);
  const found = [];
  const check = (file, rel) => {
    let stat;
    try {
      stat = fs.lstatSync(file);
    } catch {
      return;
    }
    if (!stat.isFile() || stat.size > MAX_SCAN_BYTES) return;
    let text;
    try {
      text = fs.readFileSync(file, "latin1");
    } catch {
      return;
    }
    const names = real.filter(([, value]) => text.includes(Buffer.from(value, "utf8").toString("latin1"))).map(([name]) => name);
    if (names.length) found.push({ file: rel, secrets: names });
  };
  let scanned = 0;
  const walk = (dir, rel) => {
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries.sort((a, b) => a.name.localeCompare(b.name))) {
      if (scanned >= MAX_SCAN_FILES) return;
      const full = path.join(dir, entry.name);
      const relative = rel ? `${rel}/${entry.name}` : entry.name;
      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name)) walk(full, relative);
      } else if (entry.isFile()) {
        scanned += 1;
        check(full, relative);
      }
    }
  };
  walk(root, "");
  check(path.join(root, ".git", "config"), ".git/config");
  return found;
}

/** actions/checkout leaves the token usable through .git/config unless persist-credentials is false. */
export function persistedGitCredentials(root) {
  let text;
  try {
    text = fs.readFileSync(path.join(root, ".git", "config"), "utf8");
  } catch {
    return false;
  }
  return /extraheader/i.test(text) || /^\s*\[includeIf\b/im.test(text);
}

function countBy(entries, decision) {
  return entries.filter((entry) => entry.decision === decision).length;
}

function cell(value) {
  return String(value ?? "").replace(/\|/g, "\\|").replace(/[\r\n]+/g, " ");
}

/** Markdown for the GitHub job summary. */
export function summarize(entries, { command: fullCommand, isolation, user, exitCode, verified, signingKey, receiptsPath, audit = false, checkpoint = null, extra = [] }) {
  const command = fullCommand.length > 100 ? `${fullCommand.slice(0, 99)}…` : fullCommand;
  const blocked = entries.filter((entry) => entry.decision.startsWith("blocked_") || entry.decision === "denied_approval");
  const lines = [
    "## RabbitLock agent guard",
    "",
    isolation === "user"
      ? `\`${cell(command)}\` ran as \`${user}\`: no sudo, and its network only reaches RabbitLock. It held placeholders, not secrets.`
      : `⚠️ \`${cell(command)}\` ran **without isolation** (\`--isolation none\`): it could bypass the proxy. Use this only for testing.`,
    "",
    "| | |",
    "|---|---|",
    `| Agent exit code | ${exitCode} |`,
    `| Secret uses allowed | ${countBy(entries, "injected")} |`,
    `| Secret uses blocked (wrong host, method or path) | ${countBy(entries, "blocked_host") + countBy(entries, "blocked_request") + countBy(entries, "blocked_insecure")} |`,
    `| Connections blocked (host not allowed) | ${countBy(entries, "blocked_egress")} |`,
    `| Approvals denied | ${countBy(entries, "denied_approval")} |`,
    `| Real values removed from responses | ${countBy(entries, "scrubbed_response")} |`,
    `| Receipts | ${verified} |`,
    `| Receipt signing key | \`${signingKey}\` |`,
    ...(checkpoint ? [`| Receipt checkpoint | \`${checkpoint.head}\` (${checkpoint.count} receipts) |`] : []),
    "",
  ];
  if (audit) auditSummary(lines, entries);
  if (blocked.length) {
    lines.push(
      `<details${blocked.length <= 10 ? " open" : ""}><summary>${blocked.length} blocked request(s)</summary>`,
      "",
      "| Decision | Secret | Request |",
      "|---|---|---|",
      ...blocked.slice(0, 50).map((entry) => `| ${cell(entry.decision)} | ${cell((entry.blocked ?? entry.secrets ?? []).join(", "))} | ${cell([entry.method, `${entry.host ?? ""}${entry.path ?? (entry.port ? `:${entry.port}` : "")}`].filter(Boolean).join(" "))} |`),
      ...(blocked.length > 50 ? [`| … | | ${blocked.length - 50} more in the receipts |`] : []),
      "",
      "</details>",
      "",
    );
  }
  lines.push(...extra, `Receipts: \`${receiptsPath}\``, "");
  if (checkpoint) {
    const file = path.basename(receiptsPath);
    lines.push(`Verify the downloaded artifact: \`rabbitlock receipts verify --key ${signingKey} --checkpoint ${checkpoint.head} --count ${checkpoint.count} ${file}\``, "");
  }
  return lines.join("\n");
}

/** Audit mode: say that nothing was blocked, and list what the policy would have blocked. */
function auditSummary(lines, entries) {
  const would = entries.filter((entry) => entry.decision === "audit_would_block");
  lines.splice(2, 0,
    "**Audit mode.** Requests the policy would block were let through and recorded, so each secret was used on its hosts with any method and path, and the agent could reach any host. Real values still went only to each secret's hosts. Generate a policy from this run with `rabbitlock ci policy --from-receipts`.",
    "");
  lines.push(`**${would.length} request(s) the policy would have blocked.**`, "");
  if (!would.length) return;
  lines.push(
    "| Would be | Secret | Request | Reason |",
    "|---|---|---|---|",
    ...would.slice(0, 50).map((entry) => `| ${cell(entry.would)} | ${cell((entry.secrets ?? []).join(", "))} | ${cell([entry.method, `${entry.host ?? ""}${entry.path ?? (entry.port ? `:${entry.port}` : "")}`].filter(Boolean).join(" "))} | ${cell(entry.reason)} |`),
    ...(would.length > 50 ? [`| … | | ${would.length - 50} more in the receipts | |`] : []),
    "",
  );
}

function shareFile(source, dir, name) {
  const target = path.join(dir, name);
  fs.copyFileSync(source, target);
  fs.chmodSync(target, 0o644);
  return target;
}

export async function runCiGuard(policy, command, args, {
  isolation = "user", receiptsPath, summaryPath = process.env.GITHUB_STEP_SUMMARY, envNames = [],
  user = AGENT_USER, cwd = process.cwd(), quiet = false, audit = false, cloud = null,
} = {}) {
  if (!ISOLATION_MODES.includes(isolation)) throw new Error(`--isolation must be ${ISOLATION_MODES.join(" or ")}`);
  const host = isolation === "user" ? preflight(user) : null;
  const badEnv = envNames.filter((name) => isForbiddenEnv(name) || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(name));
  if (badEnv.length) throw new Error(`--env cannot pass ${badEnv.join(", ")}.`);

  const names = Object.keys(policy.secrets);
  // --cloud: { client, note, tokenPermissions }. A minted token replaces the step's GITHUB_TOKEN.
  const minting = Boolean(cloud?.tokenPermissions);
  const missing = names.filter((name) => !process.env[name] && !(minting && name === "GITHUB_TOKEN"));
  if (missing.length) {
    throw new Error(`Policy lists secrets that are not set in this step's environment: ${missing.join(", ")}.`);
  }
  const minted = minting ? await mintGithubToken(cloud.client, cloud.tokenPermissions, { names }) : null;
  const values = Object.fromEntries(names.map((name) => [name, minted && name === "GITHUB_TOKEN" ? minted.token : process.env[name]]));
  const workspace = fs.realpathSync(cwd);

  if (persistedGitCredentials(workspace)) {
    throw new Error("actions/checkout left a credential in .git/config that the agent could read. Check out with `persist-credentials: false`; RabbitLock gives git the token's placeholder instead.");
  }
  const exposed = findExposedValues(workspace, values);
  if (exposed.length) {
    throw new Error(`These workspace files contain a real secret value the agent could read: ${exposed.map((e) => `${e.file} (${e.secrets.join(", ")})`).join("; ")}.`);
  }

  // Private state (CA key, receipt checkpoints) lives in a 0700 directory the agent can't open.
  const runnerTemp = process.env.RUNNER_TEMP && fs.existsSync(process.env.RUNNER_TEMP) ? process.env.RUNNER_TEMP : os.tmpdir();
  const privateDir = fs.mkdtempSync(path.join(runnerTemp, "rabbitlock-"));
  fs.chmodSync(privateDir, 0o700);
  process.env.RABBITLOCK_HOME = path.join(privateDir, "home");
  const receipts = path.resolve(receiptsPath ?? path.join(privateDir, "receipts.jsonl"));

  // Public files the agent needs: the session CA certificate and the event payload.
  const shareDir = fs.mkdtempSync(path.join(os.tmpdir(), "rabbitlock-share-"));
  fs.chmodSync(shareDir, 0o755);

  const seed = randomBytes(32).toString("hex");
  const signingKey = exportSigningPublicKey(deriveEd25519(seed, "rabbitlock receipt signing v1"));
  const loaded = loadLocalCA(seed);
  const ca = { certPath: shareFile(loaded.certPath, shareDir, "ca.pem"), bundlePath: shareFile(loaded.bundlePath, shareDir, "bundle.pem") };
  const eventPath = process.env.GITHUB_EVENT_PATH && fs.existsSync(process.env.GITHUB_EVENT_PATH)
    ? shareFile(process.env.GITHUB_EVENT_PATH, shareDir, "event.json")
    : undefined;

  const session = randomUUID();
  const placeholders = makePlaceholders(names);
  const writeReceipt = createReceiptWriter(receipts, session, values, seed);
  // Audit mode: the proxy enforces hosts and inject only; the receipts say what the policy would have blocked.
  const receipt = audit ? auditReceipts(policy, placeholders, writeReceipt) : writeReceipt;
  const enforced = audit ? auditPolicy(policy) : policy;
  const log = (message) => !quiet && process.stderr.write(`rabbitlock: ${message}\n`);
  const approvals = createCiApprovals(enforced, {
    cloud: cloud?.client, values, workspace, record: receipt, log,
    notice: (message) => process.stdout.write(`::notice title=RabbitLock approval needed::${message.replace(/[\r\n%]/g, " ")}\n`),
  });
  const proxy = await startProxy({
    policy: enforced,
    placeholders,
    values,
    contextFor: createContextFactory(loaded),
    approvalGate: approvals.gate,
    receipt,
    egress: audit ? null : policy.egress ?? [],
    recordEgress: audit,
    approveOutOfPolicy: !audit && approvals.outOfPolicy === "ask" && approvals.channel !== null,
  });
  const port = Number(new URL(proxy.url).port);

  let agent = { uid: process.getuid?.(), home: os.homedir() };
  let agentHome = null;
  let release = () => {};
  let teardown = [];
  const cleanup = () => {
    // In order: the OUTPUT jump first, then the chain can be flushed and deleted.
    for (const argv of teardown) exec(argv, { allowFail: true });
    teardown = [];
  };
  const commandLine = [command, ...args].join(" ");
  let exitCode = 1;
  try {
    if (isolation === "user") {
      release = claimAgentUser(user);
      agent = ensureAgentUser(user);
      const cleaned = cleanupStale(agent.uid, host);
      if (cleaned.length && !quiet) process.stderr.write(`rabbitlock: removed what an earlier run left behind: ${cleaned.join(", ")}\n`);
      grantWorkspace(user, workspace, [privateDir, runnerTemp === os.tmpdir() ? null : runnerTemp, path.dirname(receipts)].filter(Boolean));
      agentHome = freshHome(user, agent, os.tmpdir());
      agent = { ...agent, home: agentHome };
      const rules = firewallCommands(agent.uid, port, `RL${session.replace(/-/g, "").slice(0, 10)}`, host);
      teardown = rules.teardown;
      for (const argv of rules.setup) {
        const result = exec(argv, { allowFail: true });
        if (result.status !== 0) throw new Error(firewallError(result.stderr || result.error?.message || ""));
      }
    } else if (!quiet) {
      process.stderr.write("rabbitlock: WARNING: --isolation none: the agent runs as this user and could bypass the proxy. Use only for testing.\n");
    }

    const env = buildCiEnv(process.env, {
      // Tokens only the guard uses (the job token for approval comments, a replaced step token) are never passed either.
      names: envNames, placeholders, values: { ...values, _GUARD_TOKEN: process.env.RABBITLOCK_GITHUB_TOKEN ?? "", _STEP_TOKEN: process.env.GITHUB_TOKEN ?? "" }, proxyUrl: proxy.url, ca, home: agent.home,
      user: isolation === "user" ? user : os.userInfo().username, eventPath, session, isolation,
    });
    receipt({ decision: "session_start", secrets: names, command, sandbox: isolation === "user" ? "ci-user" : "none", approvalChannel: approvals.channel ?? "ci", ...(audit && { audit: true }) });
    if (!quiet) {
      process.stderr.write(`rabbitlock: guarding \`${commandLine}\` (isolation: ${isolation}${audit ? ", AUDIT MODE: nothing the policy would block is blocked" : ""}) with ${names.length} secret(s) [${names.join(", ")}]\n`);
    }

    const { argv, options } = isolation === "user" ? asAgent(user, agent, env, command, args) : { argv: [command, ...args], options: { env } };
    exitCode = await new Promise((resolve, reject) => {
      const child = spawn(argv[0], argv.slice(1), { cwd: workspace, stdio: "inherit", ...options });
      const forward = (signal) => child.kill(signal);
      process.on("SIGINT", forward);
      process.on("SIGTERM", forward);
      child.once("error", (err) => reject(new Error(`Failed to start ${command}: ${err.message}`)));
      child.once("close", (code, signal) => {
        process.off("SIGINT", forward);
        process.off("SIGTERM", forward);
        resolve(code ?? (signal ? 128 : 1));
      });
    });
    receipt({ decision: "session_end", exitCode });
  } finally {
    // Nothing the agent started may outlive the run: on a persistent runner it could read the next job.
    if (isolation === "user" && agent.uid !== process.getuid?.()) killProcessesOf(agent.uid);
    cleanup();
    await proxy.close();
    if (isolation === "user") {
      exec(["chown", "-R", `${process.getuid()}:${process.getgid()}`, workspace], { allowFail: true });
      revokeWorkspace(user, workspace);
      if (agentHome) exec(["rm", "-rf", agentHome], { allowFail: true });
      release();
    }
    fs.rmSync(shareDir, { recursive: true, force: true });
  }

  let verified;
  let checkpoint = null;
  try {
    const { signed } = verifyReceipts(receipts);
    verified = `${signed} signed, chain verified`;
  } catch (err) {
    verified = `verification FAILED: ${err.message}`;
  }
  try {
    // For offline verification of the artifact: the public key and the chain's head, next to the log.
    if (verified.endsWith("chain verified")) checkpoint = writeCheckpointFiles(receipts, signingKey);
  } catch (err) {
    if (!quiet) process.stderr.write(`rabbitlock: could not write the receipt checkpoint files: ${err.message}\n`);
  }
  const entries = readReceipts(receipts).filter((entry) => entry.session === session);
  const upload = cloud ? await uploadRunReceipts(cloud.client, { receiptsPath: receipts, signingKey }) : null;
  if (upload?.error) process.stdout.write(`::warning title=RabbitLock::Receipts were not uploaded: ${upload.error.replace(/[\r\n%]/g, " ")}\n`);
  const extra = [...approvalsSummary(entries, approvals), ...cloudSummary({ note: cloud?.note, minted, upload })];
  const summary = summarize(entries, { command: commandLine, isolation, user, exitCode, verified, signingKey, receiptsPath: receipts, audit, checkpoint, extra });
  if (summaryPath) fs.appendFileSync(summaryPath, `${summary}\n`);
  if (!quiet) process.stderr.write(`${summary}\n`);
  return { exitCode, receipts, entries, verified, signingKey, checkpoint, upload };
}
