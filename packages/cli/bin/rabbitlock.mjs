#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import { spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";

import { loadLocalCA, localCACertificate } from "../src/ca.mjs";
import { MANAGED_TARGET, syncManagedVault } from "../src/adapters/claude-managed-agents.mjs";
import { APPROVAL_CHANNELS, DEFAULT_APPROVAL_TIMEOUT } from "../src/approval.mjs";
import { approvalWebhookPublicKey } from "../src/approval-webhook.mjs";
import { createSlackApprovalRelay, slackRelayPublicKey } from "../src/slack-approvals.mjs";
import {
  MIN_PASSPHRASE_LENGTH,
  createIdentity,
  identityPath,
  keypairFromSeed,
  loadPublicKey,
  loadSeed,
  loadSeedIfUnlocked,
  protectSeed,
  readIdentity,
  readSecretNames,
  readSecretsFile,
  writeIdentity,
  writeSecretsFile,
} from "../src/crypto.mjs";
import { readHidden } from "../src/prompt.mjs";
import { rabbitlockHome } from "../src/paths.mjs";
import { POLICY_FILENAME, SECRET_NAME_PATTERN, examplePolicy, loadPolicy, migratePolicy } from "../src/policy.mjs";
import { AGENTS_BLOCK, ensureClaudeImport, upsertAgentsBlock } from "../src/agentsmd.mjs";
import { parseDotenv } from "../src/dotenv.mjs";
import { cliVersion, collectStatus, formatStatus } from "../src/status.mjs";
import { addMember, enableTeam, fingerprint, listMembers, removeMember } from "../src/team.mjs";
import { DEFAULT_LENGTH, entropyBits, generateSecret, handOff, parseHandoff } from "../src/generate.mjs";
import { createReceiptWriter, readReceipts, verifyReceipts } from "../src/receipts.mjs";
import { EXPORT_FORMATS, exportReceipts } from "../src/receipt-export.mjs";
import { INGEST_SOURCES, parsePlatformReceipts } from "../src/receipt-ingest.mjs";
import { runBrokered } from "../src/run.mjs";
import { appliedNativeTargets, applyNative, checkNative, planNative, runNative } from "../src/native.mjs";
import { SANDBOX_MODES } from "../src/sandbox.mjs";

const HELP = `rabbitlock - one credential policy for every coding agent

One policy says which HTTPS requests each key may authorize. The RabbitLock
proxy gives agents placeholders and provides per-use approvals and receipts.

Usage:
  rabbitlock init [--agents-md]       Create your identity and ${POLICY_FILENAME}
                                      (--agents-md: add agent instructions to AGENTS.md)
  rabbitlock status [--json]          Setup state and next steps (agents: am I brokered?)
  rabbitlock import FILE [--only A,B] [--force] [--delete]
                                      Encrypt the secrets in a .env file
  rabbitlock set NAME                 Encrypt a secret (value from stdin or prompt)
  rabbitlock set NAME --generate (--reveal | --to-command CMD | --no-handoff)
                [--length N] [--charset alnum|hex|base64url|symbols] [--force]
                                      Create a random secret the agent can use but never see
  rabbitlock rm NAME                  Remove a secret
  rabbitlock ls                       List secret names and their policy
  rabbitlock key                      Print your public key (teammates add it to share secrets)
  rabbitlock key approval             Print your approval webhook request verification key
  rabbitlock approvals slack serve [--port N]
                                      Run a Slack approval relay on loopback (default port 8731)
  rabbitlock approvals slack public-key
                                      Print the relay's approval response verification key
  rabbitlock key protect              Encrypt your identity with a passphrase (or change it)
  rabbitlock key unprotect            Remove the passphrase
  rabbitlock team enable              Share this project's secrets: move them into the repo, encrypted
  rabbitlock team add KEY [--name N]  Give a teammate access (re-encrypts the shared file)
  rabbitlock team remove NAME|KEY     Revoke a teammate's access to future versions
  rabbitlock team ls                  List who can decrypt
  rabbitlock policy migrate            Upgrade the policy to version 2
  rabbitlock plan --target TARGET      Preview a native target configuration
  rabbitlock apply --target TARGET     Write the native target configuration
  rabbitlock check [--target TARGET]   Check native target configuration for drift
  rabbitlock plan|apply|check --target claude-managed-agents --vault ID
                                      Reconcile an Anthropic Managed Agents vault
                   (apply: --rotate NAME to upload a replacement, --prune to archive retired credentials)
  rabbitlock run [--sandbox auto|on|off] [--quiet] -- CMD...
                                      Run an agent with brokered credentials
  rabbitlock run --target claude-code -- PROMPT
  rabbitlock run --target codex -- CMD [ARGS...]
                                      Run with the target's native credential injector
  rabbitlock receipts [--tail N]      Show recent receipts
  rabbitlock receipts verify          Verify receipt signatures and the log checkpoint
  rabbitlock receipts export --format jsonl|otlp|ocsf
                                      Export a verified receipt snapshot to stdout
  rabbitlock receipts ingest --source codex|docker-sbx|cursor|daytona FILE
                                      Import native audit events from FILE or stdin (-)
  rabbitlock ca                       Print the local CA certificate path
  rabbitlock ca trust | untrust       Trust the CA in the macOS login keychain (for Go tools such as gh)

  rabbitlock --version                Print the version

Options:
  --policy PATH                       Use a specific policy file
  --sandbox auto|on|off               Isolate the agent from your keys, policy and receipts
                                      (default auto: macOS sandbox-exec, Linux bwrap,
                                      Claude Code via its own sandbox settings)
  --approval-channel dialog|terminal|webhook
                                      Select the brokered run approval channel (default dialog)
  --approval-timeout SECONDS           Time to answer each approval (default 120)

Example:
  rabbitlock run -- claude
`;

function takeFlag(args, flag) {
  const idx = args.indexOf(flag);
  if (idx === -1) return undefined;
  const value = args[idx + 1];
  args.splice(idx, 2);
  return value;
}

function takeBool(args, flag) {
  const idx = args.indexOf(flag);
  if (idx === -1) return false;
  args.splice(idx, 1);
  return true;
}

async function readStdin() {
  const chunks = [];
  for await (const chunk of process.stdin) chunks.push(chunk);
  return Buffer.concat(chunks).toString("utf8").replace(/\r?\n$/, "");
}

async function readValue(name) {
  if (!process.stdin.isTTY) return await readStdin();
  return await readHidden(`Value for ${name} (hidden): `);
}

/** New passphrase: typed twice on a terminal, or one line on stdin for automation. */
async function readNewPassphrase() {
  if (!process.stdin.isTTY) return await readStdin();
  const first = await readHidden(`New passphrase (at least ${MIN_PASSPHRASE_LENGTH} characters): `);
  const second = await readHidden("Repeat it: ");
  if (first !== second) throw new Error("The passphrases don't match. Nothing changed.");
  return first;
}

async function confirm(question) {
  const readline = await import("node:readline/promises");
  const rl = readline.createInterface({ input: process.stdin, output: process.stderr });
  try {
    return (await rl.question(question)).trim().toLowerCase();
  } finally {
    rl.close();
  }
}

function gitUserName() {
  const result = spawnSync("git", ["config", "user.name"], { encoding: "utf8" });
  const name = result.status === 0 ? result.stdout.trim() : "";
  return name || null;
}

function recipientsFor(policy, publicKey) {
  const recipients = [...policy.recipients];
  if (!recipients.includes(publicKey.toLowerCase())) {
    recipients.unshift(publicKey.toLowerCase());
  }
  return recipients;
}

async function main(argv) {
  const args = [...argv];
  const separator = args.indexOf("--");
  const passthrough = separator === -1 ? [] : args.splice(separator).slice(1);
  const hasPolicyPath = args.includes("--policy");
  const policyPath = takeFlag(args, "--policy");
  if (hasPolicyPath && (!policyPath || policyPath.startsWith("--") || args.includes("--policy"))) {
    throw new Error("--policy requires a single file path");
  }
  const command = args.shift();

  switch (command) {
    case "init": {
      const agentsMd = takeBool(args, "--agents-md");
      const { created } = createIdentity();
      // Create (or migrate) the CA now if the key is available without a prompt; otherwise on first `run`.
      const unlocked = loadSeedIfUnlocked();
      const ca = unlocked ? loadLocalCA(unlocked) : localCACertificate();
      console.log(created ? `Created identity at ${identityPath()}` : `Using existing identity at ${identityPath()}`);
      const target = path.resolve(policyPath ?? POLICY_FILENAME);
      if (!fs.existsSync(target)) {
        fs.writeFileSync(target, examplePolicy());
        console.log(`Wrote ${target} (safe to commit; your encrypted secrets stay in ${path.join(rabbitlockHome(), "projects")})`);
      }
      console.log(ca ? `Local CA: ${ca.certPath}` : "Local CA: created on your first `rabbitlock run`.");
      if (agentsMd) {
        const dir = path.dirname(target);
        const result = upsertAgentsBlock(path.join(dir, "AGENTS.md"), AGENTS_BLOCK);
        console.log(`AGENTS.md: ${result} (RabbitLock instructions for coding agents)`);
        if (ensureClaudeImport(dir) === "updated") console.log("CLAUDE.md: added `@AGENTS.md` so Claude Code reads them too");
      }
      const mode = loadPolicy(target).mode;
      if (mode === "team") console.log("Add `.rabbitlock/` to .gitignore (receipts live there).");
      console.log("Next: add your secrets' allowed hosts to the policy, then `rabbitlock import .env` or `rabbitlock set NAME`. `rabbitlock status` shows what's left.");
      if (created) console.log("Optional: `rabbitlock key protect` encrypts your identity with a passphrase, so a copy of the file alone can't decrypt your secrets.");
      return 0;
    }

    case "status": {
      const json = takeBool(args, "--json");
      const status = collectStatus({ policyPath });
      console.log(json ? JSON.stringify(status, null, 2) : formatStatus(status));
      return 0;
    }

    case "import": {
      const only = takeFlag(args, "--only");
      const force = takeBool(args, "--force");
      const remove = takeBool(args, "--delete");
      const file = args.shift();
      if (!file) throw new Error("Usage: rabbitlock import FILE [--only A,B] [--force] [--delete]");
      if (args.length > 0) throw new Error(`Unexpected arguments: ${args.join(" ")}`);
      const { entries, errors } = parseDotenv(fs.readFileSync(file, "utf8"));
      const wanted = only ? new Set(only.split(",").map((n) => n.trim()).filter(Boolean)) : null;

      const policy = loadPolicy(policyPath);
      const { privateKey, publicKey } = keypairFromSeed(await loadSeed());
      const secrets = readSecretsFile(policy.secretsFile, privateKey);

      const imported = [];
      const unchanged = [];
      const skipped = [];
      for (const [name, value] of entries) {
        if (wanted && !wanted.has(name)) continue;
        if (!SECRET_NAME_PATTERN.test(name)) skipped.push(`${name} (name must match ${SECRET_NAME_PATTERN})`);
        else if (value === "") skipped.push(`${name} (empty)`);
        else if (secrets[name] === value) unchanged.push(name);
        else if (name in secrets && !force) skipped.push(`${name} (already stored with a different value; --force to replace)`);
        else {
          secrets[name] = value;
          imported.push(name);
        }
      }
      for (const name of wanted ?? []) {
        if (!entries.some(([k]) => k === name)) skipped.push(`${name} (not in ${file})`);
      }
      for (const e of errors) skipped.push(`line ${e.line} (${e.reason})`);

      if (imported.length > 0) writeSecretsFile(policy.secretsFile, secrets, recipientsFor(policy, publicKey));
      console.log(`Imported ${imported.length}: ${imported.join(", ") || "none"}`);
      if (unchanged.length > 0) console.log(`Already stored: ${unchanged.join(", ")}`);
      for (const s of skipped) console.log(`Skipped: ${s}`);

      const noPolicy = [...imported, ...unchanged].filter((n) => !policy.secrets[n]);
      if (noPolicy.length > 0) {
        console.log(`\nAgents won't receive these until you add their allowed hosts to ${path.basename(policy.path)}:`);
        for (const n of noPolicy) console.log(`  ${n}:\n    hosts: [<host>]`);
      }
      const failed = skipped.some((s) => s.includes("--force") || s.startsWith("line "));
      if (remove) {
        if (failed) {
          console.log(`\nNot deleting ${file}: some entries were skipped.`);
        } else {
          fs.unlinkSync(file);
          console.log(`\nDeleted ${file}.`);
        }
      } else if (imported.length + unchanged.length > 0) {
        console.log(`\n${file} still holds the plaintext values, and the agent can read it. Delete it once you've checked the import (or re-run with --delete).`);
      }
      return 0;
    }

    case "set": {
      const generate = takeBool(args, "--generate");
      const reveal = takeBool(args, "--reveal");
      const noHandoff = takeBool(args, "--no-handoff");
      const force = takeBool(args, "--force");
      const toCommand = takeFlag(args, "--to-command");
      const lengthArg = takeFlag(args, "--length");
      const charset = takeFlag(args, "--charset") ?? "alnum";
      const name = args.shift();
      if (!name || !SECRET_NAME_PATTERN.test(name)) {
        throw new Error(`Usage: rabbitlock set NAME [--generate ...]  (NAME must match ${SECRET_NAME_PATTERN})`);
      }
      if (args.length > 0) throw new Error(`Unexpected arguments: ${args.join(" ")}`);
      if (!generate && (reveal || noHandoff || toCommand !== undefined || lengthArg !== undefined || force)) {
        throw new Error("--reveal, --to-command, --no-handoff, --length and --force only apply with --generate.");
      }
      const handoff = generate ? parseHandoff({ reveal, toCommand, noHandoff }) : null;
      const length = lengthArg === undefined ? DEFAULT_LENGTH : Number(lengthArg);

      const policy = loadPolicy(policyPath);
      const seed = await loadSeed();
      const { privateKey, publicKey } = keypairFromSeed(seed);
      const secrets = readSecretsFile(policy.secretsFile, privateKey);

      let value;
      if (generate) {
        if (name in secrets && !force) {
          throw new Error(
            `${name} is already stored. Replacing it breaks anything still using the old value; re-run with --force if that's intended.`,
          );
        }
        value = generateSecret({ length, charset });
        handOff(value, handoff);
      } else {
        value = await readValue(name);
        if (!value) throw new Error("Refusing to store an empty value.");
      }

      secrets[name] = value;
      writeSecretsFile(policy.secretsFile, secrets, recipientsFor(policy, publicKey));
      const where = path.relative(process.cwd(), policy.secretsFile);
      if (generate) {
        createReceiptWriter(policy.receipts, "cli", { [name]: value }, seed)({
          decision: "generated",
          secrets: [name],
          command: `set --generate (${charset}, ${length} chars, handoff: ${handoff.mode})`,
        });
        console.log(`Generated ${name} (${length} chars, ${charset}, ~${entropyBits(length, charset)} bits) and stored it in ${where}`);
        if (handoff.mode === "command") console.log("Handed off to --to-command.");
        if (handoff.mode === "none") console.log("Not shown to anyone. Agents can use it through RabbitLock; it cannot be read back.");
        console.log("Agents receive a placeholder for it. Restart any running `rabbitlock run` session to pick it up.");
      } else {
        console.log(`Stored ${name} in ${where}`);
      }
      if (!policy.secrets[name]) {
        console.log(`Note: ${name} is not in ${path.basename(policy.path)} yet, so agents will not receive it. Add hosts for it.`);
      }
      return 0;
    }

    case "rm": {
      const name = args.shift();
      const policy = loadPolicy(policyPath);
      const { privateKey, publicKey } = keypairFromSeed(await loadSeed());
      const secrets = readSecretsFile(policy.secretsFile, privateKey);
      if (!(name in secrets)) throw new Error(`${name} is not stored.`);
      delete secrets[name];
      writeSecretsFile(policy.secretsFile, secrets, recipientsFor(policy, publicKey));
      console.log(`Removed ${name}`);
      return 0;
    }

    case "ls": {
      const policy = loadPolicy(policyPath);
      const stored = readSecretNames(policy.secretsFile); // names only: no key or passphrase needed
      const names = [...new Set([...stored, ...Object.keys(policy.secrets)])].sort();
      for (const name of names) {
        const rule = policy.secrets[name];
        const status = !stored.includes(name) ? "MISSING VALUE" : rule ? `${rule.hosts.join(",")} approval=${rule.approval}` : "not brokered (no policy)";
        console.log(`${name.padEnd(28)} ${status}`);
      }
      return 0;
    }

    case "key": {
      const sub = args.shift();
      if (sub === "approval") {
        if (args.length || separator !== -1) throw new Error("Usage: rabbitlock key approval");
        console.log(approvalWebhookPublicKey(await loadSeed()));
        return 0;
      }
      if (sub === "protect" || sub === "unprotect") {
        if (process.env.RABBITLOCK_SEED_HEX) throw new Error("RABBITLOCK_SEED_HEX is set, so the identity comes from the environment and there is no file to change.");
        const before = readIdentity();
        if (sub === "unprotect" && !before.protected) {
          console.log(`${identityPath()} has no passphrase.`);
          return 0;
        }
        const seed = await loadSeed(); // asks for the current passphrase if there is one
        if (sub === "unprotect") {
          writeIdentity(seed);
          console.log(`Removed the passphrase from ${identityPath()}. The file is owner-only (0600) but unencrypted again.`);
          return 0;
        }
        writeIdentity(protectSeed(seed, await readNewPassphrase()));
        if (before.protected) {
          console.log("Passphrase changed.");
        } else {
          console.log(`Protected ${identityPath()} with a passphrase.`);
          console.log("RabbitLock asks for it on your terminal when it needs your key (run, set, import, rm, team). `status`, `ls` and `key` don't.");
          console.log("There is no recovery: forget it and the secrets encrypted only to you are lost. Keep it in your password manager.");
        }
        return 0;
      }
      if (sub !== undefined) throw new Error("Usage: rabbitlock key [approval | protect | unprotect]");
      const publicKey = loadPublicKey();
      console.log(publicKey);
      if (process.stdout.isTTY) {
        console.error("\nYour public key: safe to share. A teammate adds it with `rabbitlock team add <key> --name <you>`.");
      }
      return 0;
    }

    case "team": {
      const sub = args.shift();
      const usage = "Usage: rabbitlock team enable | add KEY [--name NAME] | remove NAME|KEY | ls";
      if (sub === "ls" || sub === undefined) {
        const members = listMembers(policyPath, loadPublicKey());
        if (members.length === 0) {
          console.log("Individual mode: only you can decrypt this project's secrets. Run `rabbitlock team enable` to share them.");
          return 0;
        }
        for (const m of members) console.log(`${(m.name ?? "(unnamed)").padEnd(24)} ${fingerprint(m.key)}${m.you ? "  (you)" : ""}`);
        return 0;
      }
      if (!["enable", "add", "remove"].includes(sub)) throw new Error(usage);
      const { privateKey, publicKey } = keypairFromSeed(await loadSeed());
      if (sub === "enable") {
        const policy = loadPolicy(policyPath);
        const name = takeFlag(args, "--name") ?? gitUserName() ?? os.userInfo().username;
        const { target, count } = enableTeam(policy, { privateKey, publicKey, name });
        console.log(`Team mode on. Moved ${count} secret(s) into ${path.relative(process.cwd(), target)}, encrypted for: ${name} (you).`);
        console.log("Commit rabbitlock.agent.yaml and secrets.sops.json. To add a teammate:");
        console.log("  1. they run `rabbitlock init` in this repo, then `rabbitlock key`, and send you the key");
        console.log("  2. you run `rabbitlock team add <key> --name <them>` and commit");
        return 0;
      }
      if (sub === "add") {
        const name = takeFlag(args, "--name");
        const key = args.shift();
        if (!key) throw new Error(usage);
        const { count } = addMember(loadPolicy(policyPath), { privateKey, publicKey, key, name });
        console.log(`Added ${name ?? fingerprint(key.trim().toLowerCase())}. Re-encrypted ${count} secret(s) for them. Commit rabbitlock.agent.yaml and secrets.sops.json.`);
        return 0;
      }
      if (sub === "remove") {
        const who = args.shift();
        if (!who) throw new Error(usage);
        const { removed, secrets } = removeMember(loadPolicy(policyPath), { privateKey, publicKey, who });
        console.log(`Removed ${removed.name ?? fingerprint(removed.key)}. New versions of secrets.sops.json are no longer encrypted for them.`);
        if (secrets.length > 0) {
          console.log(`They can still decrypt older versions from git history: rotate ${secrets.join(", ")} at each provider, then \`rabbitlock set\` the new values.`);
        }
        return 0;
      }
      throw new Error(usage);
    }

    case "approvals": {
      const [platform, action] = args.splice(0, 2);
      const usage = "Usage: rabbitlock approvals slack public-key | serve [--port N]";
      if (platform !== "slack" || separator !== -1) throw new Error(usage);
      if (action === "public-key" && args.length === 0) {
        console.log(slackRelayPublicKey());
        return 0;
      }
      if (action !== "serve") throw new Error(usage);
      const port = args.length === 0 ? 8731 :
        args.length === 2 && args[0] === "--port" && /^[0-9]+$/.test(args[1]) ? Number(args[1]) : NaN;
      if (!Number.isInteger(port) || port < 0 || port > 65535) throw new Error(usage);
      const relay = createSlackApprovalRelay({ warn: (message) => console.error(`rabbitlock: ${message}`) });
      await new Promise((resolve, reject) => {
        relay.server.once("error", reject);
        relay.server.listen(port, "127.0.0.1", resolve);
      });
      console.log(`Slack approval relay listening on 127.0.0.1:${relay.server.address().port}.`);
      await new Promise((resolve) => {
        const shutdown = () => {
          process.off("SIGINT", shutdown);
          process.off("SIGTERM", shutdown);
          resolve();
        };
        process.on("SIGINT", shutdown);
        process.on("SIGTERM", shutdown);
      });
      await relay.close();
      return 0;
    }

    case "policy": {
      if (args.length !== 1 || args[0] !== "migrate" || separator !== -1) {
        throw new Error("Usage: rabbitlock policy migrate [--policy PATH]");
      }
      console.log(migratePolicy(policyPath) ? "Migrated policy to version 2." : "Policy already uses version 2.");
      return 0;
    }

    case "plan":
    case "apply":
    case "check": {
      const hasTarget = args.includes("--target");
      const target = takeFlag(args, "--target");
      if (target === MANAGED_TARGET) {
        const usage = `Usage: rabbitlock ${command} --target ${MANAGED_TARGET} --vault ID`;
        const vault = takeFlag(args, "--vault");
        const prune = command === "apply" && takeBool(args, "--prune");
        const hasRotate = command === "apply" && args.includes("--rotate");
        const rotate = hasRotate ? takeFlag(args, "--rotate") : undefined;
        if (!vault || (hasRotate && !rotate) || args.length || separator !== -1) throw new Error(usage);
        const result = await syncManagedVault(loadPolicy(policyPath), command, { vault, prune, rotate });
        console.log(result.lines.length ? result.lines.join("\n") : `Vault ${vault} is current.`);
        return command === "check" && result.drift ? 1 : 0;
      }
      if (args.length || separator !== -1 || (!target && (hasTarget || command !== "check"))) {
        const option = command === "check" ? "[--target TARGET]" : "--target TARGET";
        throw new Error(`Usage: rabbitlock ${command} ${option}`);
      }
      const policy = loadPolicy(policyPath);
      if (command === "plan") {
        console.log(planNative(policy, target));
        return 0;
      }
      if (command === "apply") {
        const { file, changed } = await applyNative(policy, target);
        console.log(`${changed ? "Wrote" : "Already current"}: ${file}`);
        return 0;
      }
      let drift = false;
      const targets = target ? [target] : appliedNativeTargets(policy);
      if (targets.length === 0) {
        console.log("No native target configuration has been applied for this policy.");
        return 1;
      }
      const seed = await loadSeed();
      for (const name of targets) {
        const { file, status } = await checkNative(policy, name, seed);
        console.log(`${name} ${status}: ${file}`);
        drift ||= status !== "current";
      }
      return drift ? 1 : 0;
    }

    case "run": {
      if (args[0] === "--target" || (separator !== -1 && args.includes("--target"))) {
        const target = takeFlag(args, "--target");
        if (!target || args.length || separator === -1) throw new Error("Usage: rabbitlock run --target TARGET -- PROMPT_OR_COMMAND");
        return await runNative(loadPolicy(policyPath), target, passthrough);
      }
      const quiet = takeBool(args, "--quiet");
      const sandbox = takeFlag(args, "--sandbox") ?? "auto";
      if (!SANDBOX_MODES.has(sandbox)) throw new Error("--sandbox must be auto, on or off");
      const hasChannel = args.includes("--approval-channel");
      const approvalChannel = takeFlag(args, "--approval-channel") ?? (hasChannel ? "" : "dialog");
      if (!APPROVAL_CHANNELS.has(approvalChannel) || args.includes("--approval-channel")) {
        throw new Error(`--approval-channel must be ${[...APPROVAL_CHANNELS].join("|")}`);
      }
      const hasTimeout = args.includes("--approval-timeout");
      const approvalTimeout = Number(takeFlag(args, "--approval-timeout") ?? (hasTimeout ? NaN : DEFAULT_APPROVAL_TIMEOUT));
      if (!Number.isInteger(approvalTimeout) || approvalTimeout < 1 || approvalTimeout > 3600 || args.includes("--approval-timeout")) {
        throw new Error("--approval-timeout must be an integer from 1 to 3600 seconds");
      }
      if (approvalChannel === "terminal" && sandbox === "off") throw new Error("Terminal approvals require an OS sandbox.");
      const [cmd, ...cmdArgs] = passthrough.length > 0 ? passthrough : args;
      if (!cmd) throw new Error("Usage: rabbitlock run -- CMD [ARGS...]");
      if (passthrough.length && args.length) throw new Error(`Unexpected run arguments: ${args.join(" ")}`);
      return await runBrokered(loadPolicy(policyPath), cmd, cmdArgs, { quiet, sandbox, approvalChannel, approvalTimeout });
    }

    case "receipts": {
      const policy = loadPolicy(policyPath);
      if (args[0] === "export") {
        args.shift();
        const format = takeFlag(args, "--format");
        if (!EXPORT_FORMATS.includes(format) || args.length || separator !== -1) {
          throw new Error(`Usage: rabbitlock receipts export --format ${EXPORT_FORMATS.join("|")}`);
        }
        const data = exportReceipts(policy.receipts, format);
        await new Promise((resolve, reject) => {
          process.stdout.write(data, (err) => err ? reject(err) : resolve());
        });
        return 0;
      }
      if (args[0] === "ingest") {
        args.shift();
        const source = takeFlag(args, "--source");
        if (!INGEST_SOURCES.includes(source) || args.length !== 1 || separator !== -1) {
          throw new Error(`Usage: rabbitlock receipts ingest --source ${INGEST_SOURCES.join("|")} FILE`);
        }
        const [file] = args;
        const events = parsePlatformReceipts(source, file === "-" ? await readStdin() : fs.readFileSync(file, "utf8"));
        if (!events.length) {
          console.log("No matching platform events.");
          return 0;
        }
        const append = createReceiptWriter(policy.receipts, randomUUID(), {}, await loadSeed());
        let added = 0;
        for (const event of events) if (append(event, { deduplicate: true })) added += 1;
        console.log(`Imported ${added} ${source} event(s). ${events.length - added} already recorded.`);
        return 0;
      }
      if (args[0] === "verify") {
        if (args.length !== 1 || separator !== -1) throw new Error("Usage: rabbitlock receipts verify");
        const { signed, legacy } = verifyReceipts(policy.receipts);
        if (signed === 0) {
          console.log(legacy ? `Found ${legacy} unsigned legacy receipt(s).` : "No receipts to verify.");
          return 1;
        }
        console.log(`Verified ${signed} signed receipt(s).`);
        if (legacy) console.log(`The chain includes ${legacy} unsigned legacy receipt(s) as an anchored prefix.`);
        return 0;
      }
      const hasTail = args.includes("--tail");
      const tail = Number(takeFlag(args, "--tail") ?? (hasTail ? NaN : 20));
      if (!Number.isSafeInteger(tail) || tail < 0 || args.length || separator !== -1) {
        throw new Error("Usage: rabbitlock receipts [--tail N] | verify | export | ingest");
      }
      for (const r of readReceipts(policy.receipts, tail)) {
        const secrets = r.secrets?.join(",") ?? "";
        const where = r.host ? [r.method, r.host + (r.path ?? "")].filter(Boolean).join(" ") : r.command ?? r.target ?? "";
        const approval = r.approval ? ` [${[r.approval.channel, r.approval.actor, r.approval.result, r.approval.reason].filter(Boolean).join(", ")}]` : "";
        console.log(`${r.ts}  ${r.decision.padEnd(16)} ${secrets.padEnd(24)} ${where}${r.status ? ` -> ${r.status}` : ""}${approval}`);
      }
      return 0;
    }

    case "ca": {
      const ca = localCACertificate() ?? loadLocalCA(await loadSeed());
      const sub = args.shift();
      if (!sub) {
        console.log(ca.certPath);
        return 0;
      }
      const usage = "Usage: rabbitlock ca [trust|untrust] [--yes]";
      if (["--help", "-h", "help"].includes(sub) || args.includes("--help") || args.includes("-h")) {
        console.log(`${usage}\n\nTrust (or stop trusting) the RabbitLock local CA in the macOS login keychain.\nNeeded only for tools that ignore SSL_CERT_FILE, such as Go binaries like gh.`);
        return 0;
      }
      if (sub !== "trust" && sub !== "untrust") throw new Error(usage);
      const yes = takeBool(args, "--yes");
      if (args.length > 0) throw new Error(`Unexpected arguments: ${args.join(" ")}\n${usage}`);
      if (process.platform !== "darwin") {
        console.log(
          `Only needed on macOS. On Linux, tools honour SSL_CERT_FILE, which \`rabbitlock run\` sets.\n` +
            `To trust system-wide anyway: sudo cp ${ca.certPath} /usr/local/share/ca-certificates/rabbitlock.crt && sudo update-ca-certificates`,
        );
        return 0;
      }
      const keychain = path.join(process.env.HOME ?? "", "Library/Keychains/login.keychain-db");
      const cmd = sub === "trust"
        ? ["add-trusted-cert", "-r", "trustRoot", "-k", keychain, ca.certPath]
        : ["remove-trusted-cert", ca.certPath];
      console.log(`This will run: security ${cmd.join(" ")}\nmacOS will ask for your password to change certificate trust.`);
      if (!yes) {
        if (!process.stdin.isTTY) throw new Error("Refusing to change keychain trust without confirmation. Re-run with --yes.");
        const answer = await confirm("Proceed? [y/N] ");
        if (answer !== "y") {
          console.log("Cancelled.");
          return 1;
        }
      }
      const result = spawnSync("security", cmd, { stdio: "inherit" });
      return result.status ?? 1;
    }

    case "version":
    case "--version":
    case "-v":
      console.log(cliVersion());
      return 0;

    case undefined:
    case "help":
    case "--help":
    case "-h":
      console.log(HELP);
      return 0;

    default:
      throw new Error(`Unknown command: ${command}\n\n${HELP}`);
  }
}

main(process.argv.slice(2)).then(
  (code) => process.exit(code),
  (err) => {
    console.error(`rabbitlock: ${err.message}`);
    process.exit(1);
  },
);
