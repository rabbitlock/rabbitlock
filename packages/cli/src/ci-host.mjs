import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

/**
 * Preparing a Linux runner for `ci run` user isolation: the agent user, its firewall rules and
 * its access to the workspace. Works on GitHub-hosted runners and on self-hosted ones: Debian,
 * Ubuntu, RHEL-likes and Alpine/BusyBox; root without sudo or a user with passwordless sudo;
 * containers (which need NET_ADMIN); hosts with IPv6 disabled; and persistent runners, where a
 * crashed run may have left rules, processes or files behind.
 */

const PRIVILEGED_GROUPS = ["sudo", "admin", "wheel", "docker", "root", "adm", "lxd", "disk", "shadow"];
const STALE_CHAIN = /^RL[0-9a-f]{10}$/;

export function isRoot() {
  return process.getuid?.() === 0;
}

export function privileged() {
  return isRoot() ? [] : ["sudo", "-n"];
}

export function exec(argv, { allowFail = false } = {}) {
  const [cmd, ...args] = [...privileged(), ...argv];
  const result = spawnSync(cmd, args, { encoding: "utf8" });
  if (result.status !== 0 && !allowFail) {
    throw new Error(`\`${argv.join(" ")}\` failed: ${(result.stderr || result.error?.message || "").trim()}`);
  }
  return result;
}

export function have(tool) {
  return spawnSync("sh", ["-c", `command -v ${tool}`], { stdio: "ignore" }).status === 0;
}

/** IPv6 is off when the kernel has no IPv6 addresses table or it is disabled for all interfaces. */
export function ipv6Disabled(proc = "/proc") {
  if (!fs.existsSync(path.join(proc, "net", "if_inet6"))) return true;
  try {
    return fs.readFileSync(path.join(proc, "sys", "net", "ipv6", "conf", "all", "disable_ipv6"), "utf8").trim() === "1";
  } catch {
    return false;
  }
}

/** One entry of /etc/passwd, or null. getent isn't on every image (BusyBox), the file is. */
export function passwdEntry(user, file = "/etc/passwd") {
  let text = "";
  try {
    text = fs.readFileSync(file, "utf8");
  } catch {
    return null;
  }
  for (const line of text.split("\n")) {
    const [name, , uid, gid, , home, shell] = line.split(":");
    if (name === user) return { uid: Number(uid), gid: Number(gid), home, shell };
  }
  return null;
}

const INSTALL = "apt-get install acl iptables, apk add acl iptables ip6tables, or dnf install acl iptables";

/**
 * Checks what isolation needs and says how to fix what's missing. Returns { ipv6 } where ipv6
 * says whether to add IPv6 rules (false only when ip6tables is missing and IPv6 is disabled).
 */
export function preflight(user, { proc = "/proc" } = {}) {
  if (process.platform !== "linux") throw new Error("ci run isolation needs a Linux runner. Use --isolation none only for testing.");
  if (!isRoot()) {
    if (!have("sudo")) throw new Error("ci run needs to run as root, or as a user with passwordless sudo, to create the agent user and its firewall rules. sudo isn't installed: run the job as root (for example in a container), or install sudo.");
    if (spawnSync("sudo", ["-n", "true"], { stdio: "ignore" }).status !== 0) {
      throw new Error("ci run needs root or passwordless sudo to create the agent user and its firewall rules.");
    }
  }
  const missing = [];
  if (!have("iptables")) missing.push("iptables");
  if (!have("setfacl")) missing.push("setfacl (package acl)");
  if (!passwdEntry(user) && !have("useradd") && !have("adduser")) missing.push("useradd or adduser");
  const ipv6 = have("ip6tables") || !ipv6Disabled(proc);
  if (ipv6 && !have("ip6tables")) missing.push("ip6tables (IPv6 is enabled on this runner, so its traffic must be filtered too)");
  if (missing.length) throw new Error(`ci run needs ${missing.join(", ")}. Install them (${INSTALL}).`);

  const probe = exec(["iptables", "-w", "-S", "OUTPUT"], { allowFail: true });
  if (probe.status !== 0) throw new Error(firewallError(probe.stderr || probe.error?.message || ""));
  return { ipv6 };
}

/** Turns an iptables failure into what to do about it. */
export function firewallError(stderr) {
  const detail = stderr.trim().split("\n")[0];
  if (/permission denied|operation not permitted|you must be root/i.test(stderr)) {
    return "iptables can't change the firewall here " +
      `(${detail}). The runner is probably a container without the NET_ADMIN capability. ` +
      "Docker: run it with `--cap-add NET_ADMIN`. Kubernetes or Actions Runner Controller: add " +
      "`securityContext: { capabilities: { add: [NET_ADMIN] } }` to the runner container. " +
      "See https://rabbitlock.com/docs/guides/self-hosted-runners";
  }
  if (/owner|match/i.test(stderr)) {
    return `iptables can't match packets by user (${detail}). The kernel needs the xt_owner module (netfilter owner match); ` +
      "load it with `modprobe xt_owner` on the host. See https://rabbitlock.com/docs/guides/self-hosted-runners";
  }
  return `iptables failed: ${detail}`;
}

/** iptables commands: the agent's uid may only open TCP connections to the proxy on loopback. */
export function firewallCommands(uid, port, chain, { ipv6 = true } = {}) {
  const v4 = [
    ["iptables", "-w", "-N", chain],
    ["iptables", "-w", "-A", chain, "-o", "lo", "-d", "127.0.0.1", "-p", "tcp", "--dport", String(port), "-j", "ACCEPT"],
    ["iptables", "-w", "-A", chain, "-j", "REJECT"],
    ["iptables", "-w", "-I", "OUTPUT", "1", "-m", "owner", "--uid-owner", String(uid), "-j", chain],
  ];
  const v6 = [
    ["ip6tables", "-w", "-N", chain],
    ["ip6tables", "-w", "-A", chain, "-j", "REJECT"],
    ["ip6tables", "-w", "-I", "OUTPUT", "1", "-m", "owner", "--uid-owner", String(uid), "-j", chain],
  ];
  const teardown = (tool) => [
    [tool, "-w", "-D", "OUTPUT", "-m", "owner", "--uid-owner", String(uid), "-j", chain],
    [tool, "-w", "-F", chain],
    [tool, "-w", "-X", chain],
  ];
  return {
    setup: [...v4, ...(ipv6 ? v6 : [])],
    teardown: [...teardown("iptables"), ...(ipv6 ? teardown("ip6tables") : [])],
  };
}

/**
 * Commands that remove RabbitLock chains left by a run that crashed before its teardown: OUTPUT
 * jumps to an `RL…` chain, and the chains. `rules` is the output of `iptables -S`.
 */
export function staleFirewallCommands(tool, rules) {
  const commands = [];
  const chains = new Set();
  for (const line of rules.split("\n")) {
    const jump = /^-A OUTPUT (.*-j (RL[0-9a-f]{10}))\s*$/.exec(line.trim());
    if (jump) {
      commands.push([tool, "-w", "-D", "OUTPUT", ...jump[1].split(/\s+/)]);
      chains.add(jump[2]);
    }
    const chain = /^-N (\S+)$/.exec(line.trim());
    if (chain && STALE_CHAIN.test(chain[1])) chains.add(chain[1]);
  }
  for (const chain of chains) commands.push([tool, "-w", "-F", chain], [tool, "-w", "-X", chain]);
  return commands;
}

/** Pids of live processes (not zombies) whose real or effective uid is `uid`. */
export function processesOf(uid, proc = "/proc") {
  const pids = [];
  for (const pid of fs.readdirSync(proc).filter((p) => /^\d+$/.test(p))) {
    try {
      const status = fs.readFileSync(path.join(proc, pid, "status"), "utf8").split("\n");
      if (/^State:\s+Z/.test(status.find((l) => l.startsWith("State:")) ?? "")) continue;
      const line = status.find((l) => l.startsWith("Uid:"));
      const [real, effective] = line.split(/\s+/).slice(1).map(Number);
      if (real === uid || effective === uid) pids.push(Number(pid));
    } catch {
      // exited
    }
  }
  return pids;
}

/** Kills every process of the agent user, so nothing it started outlives its run. */
export function killProcessesOf(uid) {
  const pids = processesOf(uid);
  if (pids.length) exec(["kill", "-KILL", ...pids.map(String)], { allowFail: true });
  return pids.length;
}

function runningRabbitLock(pid) {
  try {
    return fs.readFileSync(`/proc/${pid}/cmdline`, "utf8").includes("rabbitlock");
  } catch {
    return false;
  }
}

/**
 * Claims the agent user for this run on this host. Two runner services on one host share its
 * users and firewall, so a second run with the same agent user would clean up the first one's
 * processes and rules as leftovers: refuse it instead. Returns a function that releases the claim.
 */
export function claimAgentUser(user, dir = os.tmpdir()) {
  const file = path.join(dir, `rabbitlock-${user}.pid`);
  let holder = null;
  try {
    holder = Number(fs.readFileSync(file, "utf8").trim());
  } catch (err) {
    if (err.code !== "ENOENT") throw err;
  }
  if (holder && holder !== process.pid && runningRabbitLock(holder)) {
    throw new Error(`Another RabbitLock run on this host (pid ${holder}) is using the agent user ${user}. ` +
      "Runners that share a host need different agent users (`ci run --user`), or run one job at a time.");
  }
  if (holder !== null) exec(["rm", "-f", file], { allowFail: true });
  fs.writeFileSync(file, `${process.pid}\n`, { flag: "wx", mode: 0o644 });
  return () => fs.rmSync(file, { force: true });
}

/**
 * On a persistent runner, a run that crashed can leave firewall chains and agent processes. Before
 * starting, kill the agent user's processes (they could read the next job's workspace) and remove
 * stale RabbitLock chains. Returns what was cleaned, for a warning.
 */
export function cleanupStale(uid, { ipv6 = true } = {}) {
  const cleaned = [];
  const killed = killProcessesOf(uid);
  if (killed) cleaned.push(`${killed} leftover process(es) of the agent user`);
  for (const tool of ["iptables", ...(ipv6 ? ["ip6tables"] : [])]) {
    const listed = exec([tool, "-w", "-S"], { allowFail: true });
    if (listed.status !== 0) continue;
    const commands = staleFirewallCommands(tool, listed.stdout);
    for (const argv of commands) exec(argv, { allowFail: true });
    const chains = commands.filter((argv) => argv[2] === "-X").length;
    if (chains) cleaned.push(`${chains} ${tool} chain(s) from an earlier run`);
  }
  return cleaned;
}

/**
 * The agent user: created if it doesn't exist (useradd, or BusyBox adduser), reused only if it is
 * unprivileged: not uid or gid 0, in no admin group, without sudo rights.
 */
export function ensureAgentUser(user) {
  if (!passwdEntry(user)) {
    if (have("useradd")) exec(["useradd", "--create-home", "--shell", have("bash") ? "/bin/bash" : "/bin/sh", user]);
    else exec(["adduser", "-D", "-s", have("bash") ? "/bin/bash" : "/bin/sh", user]);
  }
  const entry = passwdEntry(user);
  if (!entry) throw new Error(`Could not create the agent user ${user}.`);
  if (entry.uid === 0 || entry.gid === 0) throw new Error(`${user} has uid or gid 0. Use a dedicated unprivileged user (--user).`);
  const groups = spawnSync("id", ["-nG", user], { encoding: "utf8" }).stdout.trim().split(/\s+/);
  const risky = groups.filter((group) => PRIVILEGED_GROUPS.includes(group));
  if (risky.length) throw new Error(`${user} is in privileged group(s) ${risky.join(", ")}. Use a dedicated user (--user).`);
  if (have("sudo")) {
    const listed = spawnSync("sudo", ["-n", "-l", "-U", user], { encoding: "utf8" });
    if (/may run the following/i.test(listed.stdout ?? "")) throw new Error(`${user} has sudo rights. Use a dedicated user without them (--user).`);
  }
  return { uid: entry.uid, gid: entry.gid, home: entry.home || `/home/${user}` };
}

/** Gives the agent user the workspace (and passage to it) and denies it RabbitLock's and the runner's private dirs. */
export function grantWorkspace(user, workspace, denied) {
  const owner = process.getuid();
  for (let dir = path.dirname(workspace); dir !== path.dirname(dir); dir = path.dirname(dir)) {
    exec(["setfacl", "-m", `u:${user}:--x`, dir]);
  }
  exec(["setfacl", "-R", "-m", `u:${user}:rwX,d:u:${user}:rwX,d:u:${owner}:rwX`, workspace]);
  for (const dir of denied) {
    if (fs.existsSync(dir)) exec(["setfacl", "-m", `u:${user}:---`, dir]);
  }
}

/** Removes what grantWorkspace added, so on a persistent runner the agent user keeps no access to later jobs. */
export function revokeWorkspace(user, workspace) {
  exec(["setfacl", "-R", "-x", `u:${user},d:u:${user}`, workspace], { allowFail: true });
  for (let dir = path.dirname(workspace); dir !== path.dirname(dir); dir = path.dirname(dir)) {
    exec(["setfacl", "-x", `u:${user}`, dir], { allowFail: true });
  }
}

/** A fresh home for one run, so nothing an earlier agent wrote to its home (shell rc, git hooks, tool config) carries over. */
export function freshHome(user, agent, parent) {
  const home = fs.mkdtempSync(path.join(parent, `${user}-home-`));
  fs.chmodSync(home, 0o700);
  exec(["chown", `${agent.uid}:${agent.gid}`, home]);
  return home;
}

/**
 * argv and spawn options that run a command as the agent user. As root, Node drops to the user
 * directly (setgid, setgroups, setuid): no sudo or runuser needed, which also covers BusyBox
 * images. Otherwise through `sudo -n -u`.
 */
export function asAgent(user, agent, env, command, args) {
  if (isRoot()) return { argv: [command, ...args], options: { uid: agent.uid, gid: agent.gid, env } };
  return {
    argv: ["sudo", "-n", "-u", user, "--", "/usr/bin/env", "-i", ...Object.entries(env).map(([k, v]) => `${k}=${v}`), command, ...args],
    options: { env: {} },
  };
}
