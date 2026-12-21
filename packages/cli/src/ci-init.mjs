import fs from "node:fs";
import path from "node:path";

/** `rabbitlock ci init --agent NAME`: a starting policy and workflow for a coding agent in GitHub Actions. */

export const CI_AGENTS = ["claude-code", "codex", "gemini-cli", "opencode", "aider"];
const TEMPLATES = new URL("../templates/", import.meta.url);

export function ciTemplate(kind, agent) {
  if (!CI_AGENTS.includes(agent)) throw new Error(`--agent must be one of ${CI_AGENTS.join(", ")}`);
  return fs.readFileSync(new URL(`${kind}/${agent}.yml`, TEMPLATES), "utf8");
}

/** Writes .github/rabbitlock.yml and .github/workflows/rabbitlock-<agent>.yml. Writes nothing if either exists, unless `force`. */
export function initCi(agent, { cwd = process.cwd(), force = false } = {}) {
  const files = [
    [path.join(cwd, ".github", "rabbitlock.yml"), ciTemplate("policies", agent)],
    [path.join(cwd, ".github", "workflows", `rabbitlock-${agent}.yml`), ciTemplate("workflows", agent)],
  ];
  const existing = files.filter(([file]) => fs.existsSync(file)).map(([file]) => path.relative(cwd, file));
  if (existing.length && !force) {
    throw new Error(`${existing.join(" and ")} already exist${existing.length === 1 ? "s" : ""}. Nothing was written; re-run with --force to replace.`);
  }
  for (const [file, text] of files) {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, text);
  }
  return files.map(([file]) => path.relative(cwd, file));
}
