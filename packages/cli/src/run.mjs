import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import path from "node:path";
import { Transform } from "node:stream";
import { StringDecoder } from "node:string_decoder";

import { createApprovalGate, createApprover, DEFAULT_APPROVAL_TIMEOUT, stripTerminalControls } from "./approval.mjs";
import { createWebhookApprover } from "./approval-webhook.mjs";
import { createContextFactory, loadLocalCA } from "./ca.mjs";
import { keypairFromSeed, loadSeed, readSecretsFile } from "./crypto.mjs";
import { rabbitlockHome } from "./paths.mjs";
import { makePlaceholders } from "./placeholders.mjs";
import { startProxy } from "./proxy.mjs";
import { createReceiptWriter } from "./receipts.mjs";
import { findPlaintextCopies } from "./status.mjs";
import { planSandbox, protectedPaths } from "./sandbox.mjs";

/**
 * Claude Code applies its own Seatbelt/bubblewrap sandbox to the commands it runs, and macOS
 * cannot nest sandbox profiles. So for `claude` RabbitLock configures Claude Code's sandbox
 * for the session (--settings) instead of wrapping it.
 */
export function claudeSessionSettings(paths) {
  const denyWrite = [paths.home, ...paths.noWrite];
  return {
    permissions: {
      deny: [
        ...paths.noRead.map((p) => `Read(/${p})`),
        ...denyWrite.map((p) => `Edit(/${p}/**)`),
        ...paths.noWrite.map((p) => `Edit(/${p})`),
      ],
    },
    sandbox: {
      enabled: true,
      failIfUnavailable: true,
      allowUnsandboxedCommands: false,
      filesystem: { denyRead: paths.noRead, denyWrite },
    },
  };
}

/** Decides how the agent is launched: OS sandbox, Claude Code session settings, or unsandboxed. */
export function planLaunch(command, args, paths, { mode, hideProcesses, isolateTerminal = false }) {
  if (isolateTerminal && mode === "off") throw new Error("Terminal approvals require an OS sandbox.");
  if (isolateTerminal && path.basename(command) === "claude") {
    throw new Error("Use dialog approvals with Claude Code's own sandbox.");
  }
  if (mode === "off") {
    return { command, args, sandbox: "off" };
  }
  if (path.basename(command) === "claude") {
    return {
      command,
      args: ["--settings", JSON.stringify(claudeSessionSettings(paths)), ...args],
      sandbox: "claude-settings",
      warning: hideProcesses
        ? "RABBITLOCK_SEED_HEX or RABBITLOCK_PASSPHRASE is set; Claude Code's sandbox may not hide the broker's environment. Prefer the identity file and the terminal prompt."
        : undefined,
    };
  }
  const plan = planSandbox(command, args, paths, { hideProcesses, isolateTerminal });
  if (plan.ok) {
    return { command: plan.command, args: plan.args, sandbox: plan.kind };
  }
  if (isolateTerminal) throw new Error(`Terminal approvals require an OS sandbox: ${plan.reason}`);
  if (mode === "on") {
    throw new Error(`Sandbox required (--sandbox on) but unavailable: ${plan.reason}`);
  }
  return {
    command,
    args,
    sandbox: "unavailable",
    warning: `running WITHOUT a sandbox (${plan.reason}). The agent can read ${paths.home}. Use --sandbox on to make this an error.`,
  };
}

/**
 * Builds the agent's environment: real values never enter it.
 * - every brokered secret name maps to its placeholder
 * - RABBITLOCK_* (identity seed, passphrase, test hooks) are removed
 * - any other variable whose value equals a brokered secret is removed
 * - proxy + CA trust variables point tools at the broker
 */
export function buildChildEnv(parentEnv, { placeholders, values, proxyUrl, ca, session, sandbox = "unknown" }) {
  const env = filterChildEnv(parentEnv, values);
  for (const [name, placeholder] of placeholders) {
    env[name] = placeholder;
  }
  Object.assign(env, {
    HTTPS_PROXY: proxyUrl,
    https_proxy: proxyUrl,
    HTTP_PROXY: proxyUrl,
    http_proxy: proxyUrl,
    NODE_USE_ENV_PROXY: "1",
    NODE_EXTRA_CA_CERTS: ca.certPath,
    SSL_CERT_FILE: ca.bundlePath,
    REQUESTS_CA_BUNDLE: ca.bundlePath,
    CURL_CA_BUNDLE: ca.bundlePath,
    GIT_SSL_CAINFO: ca.bundlePath,
    RABBITLOCK_ACTIVE: "1",
    RABBITLOCK_SESSION: session,
    RABBITLOCK_SANDBOX: sandbox,
  });
  return env;
}

export function filterChildEnv(parentEnv, values) {
  const realValues = new Set(Object.values(values).filter((v) => v.length > 0));
  const env = {};
  for (const [key, value] of Object.entries(parentEnv)) {
    if (key.startsWith("RABBITLOCK_")) continue;
    if (realValues.has(value)) continue;
    env[key] = value;
  }
  return env;
}

export function readBrokeredValues(policy, names, seed) {
  const { privateKey } = keypairFromSeed(seed);
  const stored = readSecretsFile(policy.secretsFile, privateKey);
  const missing = names.filter((name) => !Object.hasOwn(stored, name));
  if (missing.length > 0) {
    throw new Error(`Policy lists secrets not present in ${policy.secretsFile}: ${missing.join(", ")}. Add them with \`rabbitlock set NAME\`.`);
  }
  // Only secrets named in policy are brokered; anything else in the file stays unused.
  return Object.fromEntries(names.map((name) => [name, stored[name]]));
}

function relayOutput(input, output, isPromptActive) {
  const decoder = new StringDecoder("utf8");
  const filter = new Transform({
    transform(chunk, _encoding, done) {
      const text = decoder.write(chunk);
      done(null, isPromptActive() ? "" : stripTerminalControls(text));
    },
    flush(done) {
      const text = decoder.end();
      done(null, isPromptActive() ? "" : stripTerminalControls(text));
    },
  });
  input.pipe(filter).pipe(output, { end: false });
}

export async function runBrokered(policy, command, args, {
  quiet = false, sandbox = "auto", approvalChannel = "dialog", approvalTimeout = DEFAULT_APPROVAL_TIMEOUT,
} = {}) {
  // Key material in the broker's environment is readable by same-user processes on macOS, so the
  // sandbox also hides other processes from the agent in that case.
  const keyFromEnv = Boolean(process.env.RABBITLOCK_SEED_HEX || process.env.RABBITLOCK_PASSPHRASE);
  const seed = await loadSeed();
  const names = Object.keys(policy.secrets);
  const values = readBrokeredValues(policy, names, seed);
  const session = randomUUID();
  const placeholders = makePlaceholders(names);
  let promptActive = false;
  const approver = createApprover(approvalChannel, {
    setPromptActive: (active) => { promptActive = active; },
    ...(approvalChannel === "webhook" && { webhook: createWebhookApprover({ seed, project: policy.project, values, placeholders }) }),
  });
  const ca = loadLocalCA(seed);
  if (ca.migrated) process.stderr.write("rabbitlock: encrypted the local CA key at rest (it was stored in plain text by an older version).\n");
  const receipt = createReceiptWriter(policy.receipts, session, values, seed);
  const isolateTerminal = approvalChannel === "terminal";
  const launch = planLaunch(
    command,
    args,
    protectedPaths({ home: rabbitlockHome(), policyPath: policy.path, secretsFile: policy.secretsFile, receiptsPath: policy.receipts }),
    { mode: sandbox, hideProcesses: keyFromEnv, isolateTerminal },
  );
  const proxy = await startProxy({
    policy,
    placeholders,
    values,
    contextFor: createContextFactory(ca),
    approvalGate: createApprovalGate(policy, approver, {
      channel: approvalChannel, timeoutMs: approvalTimeout * 1000, record: receipt,
    }),
    receipt,
  });

  if (launch.warning) {
    process.stderr.write(`rabbitlock: WARNING: ${launch.warning}\n`);
  }

  receipt({ decision: "session_start", secrets: names, command, sandbox: launch.sandbox, approvalChannel });
  if (!quiet) {
    process.stderr.write(
      `rabbitlock: brokering ${names.length} secret(s) [${names.join(", ")}] for \`${command}\` (sandbox: ${launch.sandbox}) via ${proxy.url}; receipts -> ${policy.receipts}\n`,
    );
  }

  for (const copy of findPlaintextCopies(path.dirname(policy.path), values)) {
    process.stderr.write(
      `rabbitlock: WARNING: ${copy.file} contains the real value of ${copy.secrets.join(", ")}, and the agent can read it. Delete it or remove those lines.\n`,
    );
  }

  const env = buildChildEnv(process.env, { placeholders, values, proxyUrl: proxy.url, ca, session, sandbox: launch.sandbox });

  return await new Promise((resolve, reject) => {
    const child = spawn(launch.command, launch.args, {
      stdio: isolateTerminal ? ["ignore", "pipe", "pipe"] : "inherit",
      detached: isolateTerminal,
      env,
    });
    if (isolateTerminal) {
      relayOutput(child.stdout, process.stdout, () => promptActive);
      relayOutput(child.stderr, process.stderr, () => promptActive);
    }
    const forward = (signal) => {
      if (isolateTerminal && child.pid) {
        try {
          process.kill(-child.pid, signal);
        } catch (err) {
          if (err.code !== "ESRCH") throw err;
        }
      } else child.kill(signal);
    };
    const interrupt = () => forward("SIGINT");
    const terminate = () => forward("SIGTERM");
    process.on("SIGINT", interrupt);
    process.on("SIGTERM", terminate);

    let launchError;
    child.once("error", (err) => {
      launchError = new Error(`Failed to start ${command}: ${err.message}`);
    });
    if (isolateTerminal) child.once("exit", () => forward("SIGTERM"));
    child.once("close", async (code, signal) => {
      process.off("SIGINT", interrupt);
      process.off("SIGTERM", terminate);
      try {
        await proxy.close();
        const exitCode = code ?? (signal ? 128 : 1);
        receipt({ decision: launchError ? "session_error" : "session_end", exitCode });
        if (launchError) reject(launchError);
        else resolve(exitCode);
      } catch (err) {
        reject(err);
      }
    });
  });
}
