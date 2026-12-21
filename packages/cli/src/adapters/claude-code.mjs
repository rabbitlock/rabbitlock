import { claudeSessionSettings } from "../run.mjs";

const VERSION = "2.1.331";
const envName = (name) => `RL_NATIVE_${name}`;

export const claudeCode = {
  binary: "claude",
  file: "settings.json",
  version: VERSION,
  versionOutput: `${VERSION} (Claude Code)`,
  usage: "PROMPT",

  validate(args) {
    return args.length === 1 && args[0].trim();
  },

  compile(rules, paths) {
    for (const [name, rule] of Object.entries(rules)) {
      if (rule.requests?.length) {
        throw new Error(`claude-code cannot enforce method or path rules for ${name}. Use rabbitlock run or set an explicit target override.`);
      }
    }
    const settings = claudeSessionSettings(paths);
    settings.disableAllHooks = true;
    settings.sandbox.autoAllowBashIfSandboxed = true;
    settings.sandbox.excludedCommands = [];
    settings.sandbox.filesystem.denyRead.push("/proc");
    settings.sandbox.network = {
      strictAllowlist: true,
      allowedDomains: [...new Set(Object.values(rules).flatMap((rule) => rule.hosts))].sort(),
      tlsTerminate: {},
    };
    settings.sandbox.credentials = {
      allowPlaintextInject: false,
      envVars: Object.entries(rules).map(([name, rule]) => ({
        name: envName(name),
        mode: "mask",
        injectHosts: [...new Set(rule.hosts)].sort(),
      })),
    };
    return JSON.stringify(settings, null, 2) + "\n";
  },

  launch(file, values, env, args) {
    for (const [name, value] of Object.entries(values)) env[envName(name)] = value;
    return [
      "--print", "--no-session-persistence", "--safe-mode", "--setting-sources", "",
      "--strict-mcp-config", "--mcp-config", '{"mcpServers":{}}', "--tools", "Bash",
      "--settings", file, "--", ...args,
    ];
  },
};
