import { spawn, spawnSync } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import fs from "node:fs";
import path from "node:path";

import { claudeCode } from "./adapters/claude-code.mjs";
import { codex } from "./adapters/codex.mjs";
import { loadSeed } from "./crypto.mjs";
import { ensurePrivateDir, rabbitlockHome, writePrivateFile } from "./paths.mjs";
import { secretsForTarget } from "./policy.mjs";
import { createReceiptWriter, readReceipts } from "./receipts.mjs";
import { filterChildEnv, readBrokeredValues } from "./run.mjs";
import { protectedPaths } from "./sandbox.mjs";

const adapters = new Map([["claude-code", claudeCode], ["codex", codex]]);
const nativeTargets = [...adapters.keys()];
const digest = (text) => createHash("sha256").update(text).digest("hex");

function adapterFor(target) {
  const adapter = adapters.get(target);
  if (!adapter) throw new Error(`Unknown target ${target}. Available targets: ${nativeTargets.join(", ")}.`);
  return adapter;
}

function pathsFor(policy) {
  return protectedPaths({
    home: rabbitlockHome(),
    policyPath: policy.path,
    secretsFile: policy.secretsFile,
    receiptsPath: policy.receipts,
  });
}

function configLocation(policy, target, adapter = adapterFor(target)) {
  const source = fs.realpathSync(policy.path);
  const file = path.resolve(rabbitlockHome(), "adapters", digest(source), target, adapter.file);
  return { file, cwd: path.dirname(source) };
}

export function appliedNativeTargets(policy) {
  const applied = new Set(readReceipts(policy.receipts)
    .filter((receipt) => receipt.decision === "config_apply").map((receipt) => receipt.config));
  return nativeTargets.filter((target) => {
    const { file } = configLocation(policy, target);
    return applied.has(file) || fs.existsSync(file);
  });
}

function desiredConfig(policy, target) {
  const adapter = adapterFor(target);
  const { file, cwd } = configLocation(policy, target, adapter);
  const rules = Object.fromEntries(Object.entries(secretsForTarget(policy, target)).sort(([a], [b]) => a.localeCompare(b, "en")));
  if (Object.keys(rules).length === 0) throw new Error(`Policy has no enabled secrets for ${target}.`);
  for (const [name, rule] of Object.entries(rules)) {
    if (rule.approval !== "never") {
      throw new Error(`${target} cannot enforce approval: ${rule.approval} for ${name}. Use rabbitlock run or set an explicit target override.`);
    }
    if (rule.hosts.some((host) => host.startsWith("*."))) {
      throw new Error(`${target} requires exact host names for ${name}. Use rabbitlock run or list exact hosts in a target override.`);
    }
  }
  const contents = adapter.compile(rules, pathsFor(policy), cwd);
  return { file, cwd, contents, rules, names: Object.keys(rules), hash: digest(contents) };
}

function readConfig(file) {
  try {
    if (!fs.lstatSync(file).isFile()) throw new Error(`Expected a regular RabbitLock configuration file at ${file}.`);
    return fs.readFileSync(file);
  } catch (err) {
    if (err.code === "ENOENT") return null;
    throw err;
  }
}

function inspectConfig(config) {
  const current = readConfig(config.file);
  if (current === null) return { status: "missing" };
  const observedConfigSha256 = digest(current);
  return { status: observedConfigSha256 === config.hash ? "current" : "modified", observedConfigSha256 };
}

function configReceipt(policy, target, config, decision, fields, seed) {
  createReceiptWriter(policy.receipts, randomUUID(), {}, seed)({
    decision,
    target,
    config: config.file,
    configSha256: config.hash,
    credentialScopes: config.rules,
    ...fields,
  });
}

function resolveClient(binary) {
  for (const dir of (process.env.PATH ?? "").split(path.delimiter)) {
    if (!path.isAbsolute(dir)) continue;
    const candidate = path.join(dir, binary);
    try {
      fs.accessSync(candidate, fs.constants.X_OK);
      if (fs.statSync(candidate).isFile()) return candidate;
    } catch {
      continue;
    }
  }
  throw new Error(`Could not find ${binary} in PATH.`);
}

export function planNative(policy, target) {
  const config = desiredConfig(policy, target);
  const current = readConfig(config.file);
  if (current !== null && digest(current) === config.hash) return `No changes for ${target}: ${config.file}`;
  const before = current?.toString("utf8").match(/[^\n]*\n|[^\n]+$/g) ?? [];
  const after = config.contents.match(/[^\n]*\n/g);
  let start = 0;
  while (start < before.length && before[start] === after[start]) start += 1;
  let oldEnd = before.length;
  let newEnd = after.length;
  while (oldEnd > start && newEnd > start && before[oldEnd - 1] === after[newEnd - 1]) {
    oldEnd -= 1;
    newEnd -= 1;
  }
  const prefix = current === null ? "/dev/null" : config.file;
  const lines = after.slice(start, newEnd).map((line) => `+${line.slice(0, -1)}`);
  return [
    `--- ${prefix}`,
    `+++ ${config.file}`,
    `@@ -${oldEnd === start ? start : start + 1},${oldEnd - start} +${newEnd === start ? start : start + 1},${newEnd - start} @@`,
    ...Array.from({ length: oldEnd - start }, () => "-[previous line omitted]"),
    ...lines,
  ].join("\n");
}

export async function applyNative(policy, target) {
  const config = desiredConfig(policy, target);
  const changed = inspectConfig(config).status !== "current";
  const seed = await loadSeed();
  if (changed) writePrivateFile(config.file, config.contents);
  configReceipt(policy, target, config, "config_apply", { changed }, seed);
  return { file: config.file, changed };
}

export async function checkNative(policy, target, seed) {
  const config = desiredConfig(policy, target);
  const { status, observedConfigSha256 } = inspectConfig(config);
  configReceipt(policy, target, config, "config_check", { status, observedConfigSha256 }, seed);
  return { file: config.file, status };
}

export async function runNative(policy, target, args) {
  const adapter = adapterFor(target);
  if (!args[0]?.trim() || (adapter.validate && !adapter.validate(args))) {
    throw new Error(`Usage: rabbitlock run --target ${target} -- ${adapter.usage}`);
  }
  if (!["darwin", "linux"].includes(process.platform)) throw new Error("Native targets require macOS or Linux.");
  const config = desiredConfig(policy, target);
  if (inspectConfig(config).status !== "current") throw new Error(`Run rabbitlock apply --target ${target} before launching.`);

  const executable = resolveClient(adapter.binary);
  const check = spawnSync(executable, ["--version"], { encoding: "utf8", timeout: 10000 });
  if (check.status !== 0 || check.stdout.trim() !== adapter.versionOutput) {
    throw new Error(`The ${target} adapter requires ${adapter.binary} ${adapter.version}.`);
  }

  const seed = await loadSeed();
  const values = readBrokeredValues(policy, config.names, seed);
  const env = filterChildEnv(process.env, values);
  for (const name of Object.keys(env)) {
    if (name.startsWith("RL_NATIVE_") || name.startsWith("_RL_NATIVE_VALUE_")) delete env[name];
  }

  const session = randomUUID();
  const receipt = createReceiptWriter(policy.receipts, session, values, seed);
  const dir = fs.mkdtempSync(path.join(ensurePrivateDir(path.join(rabbitlockHome(), "sessions")), "native-"));
  try {
    const file = path.join(dir, adapter.file);
    writePrivateFile(file, config.contents);
    const launchArgs = adapter.launch(file, values, env, args);
    receipt({ decision: "session_start", target, secrets: config.names, configSha256: config.hash });
    try {
      const code = await new Promise((resolve, reject) => {
        const child = spawn(executable, launchArgs, { cwd: config.cwd, stdio: "inherit", env });
        const interrupt = () => child.kill("SIGINT");
        const terminate = () => child.kill("SIGTERM");
        process.on("SIGINT", interrupt);
        process.on("SIGTERM", terminate);
        child.once("error", reject);
        child.once("close", (code, signal) => {
          process.off("SIGINT", interrupt);
          process.off("SIGTERM", terminate);
          resolve(code ?? (signal === "SIGINT" ? 130 : signal === "SIGTERM" ? 143 : 1));
        });
      });
      receipt({ decision: "session_end", target, exitCode: code });
      return code;
    } catch (err) {
      receipt({ decision: "session_error", target });
      throw err;
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}
