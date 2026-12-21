import fs from "node:fs";
import path from "node:path";

import { CI_AGENTS, initCi } from "./ci-init.mjs";
import { generatePolicy } from "./ci-policy.mjs";
import { parsePolicy } from "./policy.mjs";
import { readReceipts } from "./receipts.mjs";
import { verifyReceiptsOffline } from "./receipt-offline.mjs";

function take(args, flag) {
  const idx = args.indexOf(flag);
  if (idx === -1) return undefined;
  const value = args[idx + 1];
  if (value === undefined || value.startsWith("--")) throw new Error(`${flag} needs a value`);
  args.splice(idx, 2);
  return value;
}

function takeBool(args, flag) {
  const idx = args.indexOf(flag);
  if (idx === -1) return false;
  args.splice(idx, 1);
  return true;
}

/** Loads a CI policy the way `ci run` does: ${GITHUB_REPOSITORY} replaced from the environment. */
export function loadCiPolicyText(file, repository = process.env.GITHUB_REPOSITORY) {
  const text = fs.readFileSync(file, "utf8");
  if (text.includes("${GITHUB_REPOSITORY}") && !/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repository ?? "")) {
    throw new Error("The policy uses ${GITHUB_REPOSITORY}, but GITHUB_REPOSITORY is not set to owner/repo.");
  }
  return parsePolicy(text.replaceAll("${GITHUB_REPOSITORY}", repository ?? ""), file);
}

/** `ci policy` and `ci init`. `args` starts with the subcommand. Returns the exit code. */
export function ciSubcommand(args, { policyPath, out = process.stdout, err = process.stderr, cwd = process.cwd() } = {}) {
  const sub = args.shift();
  if (sub === "init") {
    const usage = `Usage: rabbitlock ci init --agent ${CI_AGENTS.join("|")} [--force]`;
    const agent = take(args, "--agent");
    const force = takeBool(args, "--force");
    if (!agent || args.length) throw new Error(usage);
    const written = initCi(agent, { cwd, force });
    out.write(`Wrote ${written.join(" and ")}.\n`);
    out.write("Next: add the secrets the policy names as repository secrets, review both files, and commit them.\n");
    out.write("To fit the policy to your workflow: run it once with `audit: \"true\"`, then `rabbitlock ci policy --from-receipts`.\n");
    return 0;
  }
  if (sub === "policy") {
    const usage = "Usage: rabbitlock ci policy --from-receipts FILE [--policy CURRENT] [--out FILE]";
    const from = take(args, "--from-receipts");
    const outFile = take(args, "--out");
    if (!from || args.length) throw new Error(usage);
    const entries = readReceipts(from);
    if (!entries.length) throw new Error(`${from} has no receipts.`);
    const repository = process.env.GITHUB_REPOSITORY;
    const current = policyPath ? loadCiPolicyText(path.resolve(cwd, policyPath), repository) : null;
    const { text, warnings } = generatePolicy(entries, { current, repository, source: path.basename(from) });
    for (const warning of warnings) err.write(`rabbitlock: ${warning}\n`);
    if (!repository) err.write("rabbitlock: GITHUB_REPOSITORY is not set, so repository paths were written literally. Set it to owner/repo to get ${GITHUB_REPOSITORY}.\n");
    if (outFile) {
      fs.mkdirSync(path.dirname(path.resolve(cwd, outFile)), { recursive: true });
      fs.writeFileSync(path.resolve(cwd, outFile), text);
      err.write(`rabbitlock: wrote ${outFile}\n`);
    } else {
      out.write(text);
    }
    return 0;
  }
  throw new Error("Usage: rabbitlock ci run|policy|init ...");
}

/** `receipts verify --key K --checkpoint H [--count N] FILE`: no policy or local checkpoint needed. */
export function verifyOffline(args, { out = process.stdout } = {}) {
  const usage = "Usage: rabbitlock receipts verify --key KEY|FILE --checkpoint HASH|FILE [--count N] FILE";
  const key = take(args, "--key");
  const checkpoint = take(args, "--checkpoint");
  const countArg = take(args, "--count");
  const count = countArg === undefined ? undefined : Number(countArg);
  if (!key || !checkpoint || args.length !== 1 || (count !== undefined && (!Number.isSafeInteger(count) || count < 1))) throw new Error(usage);
  const result = verifyReceiptsOffline(args[0], { key, checkpoint, count });
  out.write(`Verified ${result.count} signed receipt(s): every signature checks out with the given key, and the chain ends at the checkpoint.\n`);
  return 0;
}
