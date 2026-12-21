import path from "node:path";

const VERSION = "0.171.0";
const PROFILE = "permissions.rabbitlock";
const DEFAULT_METHODS = ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"];
const envName = (name) => `RL_NATIVE_${name}`;
const valueName = (name) => `_RL_NATIVE_VALUE_${name}`;
const placeholder = (name) => `rl_native_placeholder_${name}`;
const quote = (value) => JSON.stringify(value).replace(/\x7f/g, "\\u007f");

export const codex = {
  binary: "codex",
  file: "config.toml",
  version: VERSION,
  versionOutput: `codex-cli ${VERSION}`,
  usage: "CMD [ARGS...]",

  compile(rules, paths, cwd) {
    const hosts = new Map();
    for (const [name, rule] of Object.entries(rules)) {
      if (rule.requests?.some((request) => request.path !== undefined || request.path_prefix !== undefined)) {
        throw new Error(`codex cannot enforce RabbitLock path matching for ${name}. Use rabbitlock run or set an explicit target override.`);
      }
      for (const host of new Set(rule.hosts)) {
        if (hosts.has(host)) throw new Error(`codex supports one credential per host. ${host} is shared by ${hosts.get(host)} and ${name}.`);
        hosts.set(host, name);
      }
    }
    const denied = new Set([paths.home, ...paths.noWrite]);
    if (process.platform === "linux") denied.add("/proc");

    const lines = [
      'default_permissions = "rabbitlock"',
      'approval_policy = "never"',
      'project_root_markers = []',
      'allow_login_shell = false',
      '',
      `[projects.${quote(cwd)}]`,
      'trust_level = "untrusted"',
      '',
      '[features]',
      'network_proxy = true',
      'shell_snapshot = false',
      '',
      '[shell_environment_policy]',
      'inherit = "all"',
      `filters = { ${Object.keys(rules).map((name) => `${quote(valueName(name))} = "exclude"`).join(", ")} }`,
      '',
      `[${PROFILE}]`,
      'extends = ":workspace"',
      '',
      `[${PROFILE}.filesystem]`,
      ...[...denied].map((file) => `${quote(file)} = "deny"`),
      '',
      `[${PROFILE}.network]`,
      'enabled = true',
      'allow_upstream_proxy = false',
      'enable_socks5 = false',
      '',
      `[${PROFILE}.network.domains]`,
      ...[...hosts.keys()].sort().map((host) => `${quote(host)} = "allow"`),
      '',
      `[${PROFILE}.network.mitm]`,
      'version = 2',
    ];

    for (const [i, [host, name]] of [...hosts.entries()].sort().entries()) {
      const requests = rules[name].requests;
      const methods = requests?.length ? requests.flatMap((request) => request.methods) : DEFAULT_METHODS;
      lines.push(
        '',
        `[${PROFILE}.network.mitm.hooks.host_${i}]`,
        `host = ${quote(host)}`,
        'schemes = ["https"]',
        'ports = [443]',
        `methods = ${JSON.stringify([...new Set(methods)].sort())}`,
        'path_prefixes = ["/"]',
        `action = [${quote(name)}]`,
      );
    }

    for (const name of Object.keys(rules)) {
      lines.push(
        '',
        `[${PROFILE}.network.mitm.actions.${name}]`,
        'inject_request_headers = [',
        `  { name = "authorization", placeholder = ${quote(`Bearer ${placeholder(name)}`)}, secret_env_var = ${quote(valueName(name))}, prefix = "Bearer " },`,
        ']',
      );
    }
    return lines.join("\n") + "\n";
  },

  launch(file, values, env, args) {
    env.CODEX_HOME = path.dirname(file);
    for (const [name, value] of Object.entries(values)) {
      env[envName(name)] = placeholder(name);
      env[valueName(name)] = value;
    }
    return ["sandbox", "--", ...args];
  },
};
