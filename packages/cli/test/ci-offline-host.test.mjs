import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";

import { spawn } from "node:child_process";

import { claimAgentUser, firewallCommands, firewallError, ipv6Disabled, passwdEntry, processesOf, staleFirewallCommands } from "../src/ci-host.mjs";
import { CLI, ciEnv, makeWorkspace, run, startFakeGitHub, tmpRoot } from "./ci-helpers.mjs";

test("offline verification: the artifact verifies with the summary's key and checkpoint; a one-byte edit fails", async () => {
  const root = tmpRoot("rl-ci-offline-");
  const upstream = await startFakeGitHub(root);
  try {
    const workspace = makeWorkspace(root);
    const receipts = path.join(root, "receipts.jsonl");
    const env = ciEnv(root, upstream);
    const script = `await fetch("https://api.rabbitlock.test/repos/o/r", { headers: { authorization: "Bearer " + process.env.GITHUB_TOKEN } });`;
    const guarded = await run(process.execPath, [CLI, "ci", "run", "--isolation", "none", "--receipts", receipts, "--", process.execPath, "--input-type=module", "-e", script], { cwd: workspace, env });
    assert.equal(guarded.code, 0, guarded.stderr);

    // The summary prints the key and checkpoint; the same values sit next to the log for upload.
    const summary = fs.readFileSync(env.GITHUB_STEP_SUMMARY, "utf8");
    const key = /Receipt signing key \| `([A-Za-z0-9_-]+)`/.exec(summary)[1];
    const [, head, count] = /Receipt checkpoint \| `([0-9a-f]{64})` \((\d+) receipts\)/.exec(summary);
    assert.equal(fs.readFileSync(`${receipts}.pub`, "utf8").trim(), key);
    const checkpoint = JSON.parse(fs.readFileSync(`${receipts}.checkpoint.json`, "utf8"));
    assert.equal(checkpoint.head, head);
    assert.equal(checkpoint.count, Number(count));
    assert.match(summary, new RegExp(`rabbitlock receipts verify --key ${key} --checkpoint ${head} --count ${count} receipts\\.jsonl`));

    // A downloaded copy, verified somewhere else: no policy, no RabbitLock home, no local checkpoint.
    const elsewhere = tmpRoot("rl-ci-download-");
    const copy = path.join(elsewhere, "receipts.jsonl");
    fs.copyFileSync(receipts, copy);
    const offlineEnv = { PATH: process.env.PATH, HOME: elsewhere, RABBITLOCK_HOME: path.join(elsewhere, "home") };
    const verify = (args) => run(process.execPath, [CLI, "receipts", "verify", ...args, copy], { cwd: elsewhere, env: offlineEnv });

    const ok = await verify(["--key", key, "--checkpoint", head, "--count", count]);
    assert.equal(ok.code, 0, ok.stderr);
    assert.match(ok.stdout, new RegExp(`Verified ${count} signed receipt`));
    // Standard base64 and the uploaded .pub / .checkpoint.json files work too.
    const base64 = Buffer.from(key, "base64url").toString("base64");
    assert.equal((await verify(["--key", base64, "--checkpoint", head])).code, 0);
    assert.equal((await verify(["--key", `${receipts}.pub`, "--checkpoint", `${receipts}.checkpoint.json`])).code, 0);

    const wrongCount = await verify(["--key", key, "--checkpoint", head, "--count", String(Number(count) + 1)]);
    assert.notEqual(wrongCount.code, 0);

    const original = fs.readFileSync(copy);
    // One byte changed inside a receipt (a digit of the status code).
    const edited = Buffer.from(original);
    const at = edited.indexOf(Buffer.from('"status":200')) + '"status":2'.length;
    assert.ok(at > 20);
    edited[at] = "1".charCodeAt(0);
    fs.writeFileSync(copy, edited);
    const tampered = await verify(["--key", key, "--checkpoint", head]);
    assert.notEqual(tampered.code, 0);
    assert.match(tampered.stderr, /Invalid receipt chain at sequence \d+/);

    // The last line dropped: every remaining signature is valid, but the chain no longer ends at the checkpoint.
    const lines = original.toString("utf8").trimEnd().split("\n");
    fs.writeFileSync(copy, `${lines.slice(0, -1).join("\n")}\n`);
    const truncated = await verify(["--key", key, "--checkpoint", head]);
    assert.notEqual(truncated.code, 0);
    assert.match(truncated.stderr, /head differs from the checkpoint/);

    // Another key: nothing verifies.
    fs.writeFileSync(copy, original);
    const otherKey = "MCowBQYDK2VwAyEAGLU7jLMnfpo856tEfwfzRjArtoFu_VK0ABRXLQFo5o4";
    assert.notEqual((await verify(["--key", otherKey, "--checkpoint", head])).code, 0);
  } finally {
    upstream.server.close();
  }
});

test("self-hosted: stale RabbitLock chains are found; other chains are left alone", () => {
  const rules = [
    "-P OUTPUT ACCEPT",
    "-N DOCKER",
    "-N RL0123456789",
    "-N RLabcdefabcd",
    "-A OUTPUT -m owner --uid-owner 1001 -j RL0123456789",
    "-A OUTPUT -j DOCKER",
    "-A RL0123456789 -j REJECT --reject-with icmp-port-unreachable",
  ].join("\n");
  assert.deepEqual(staleFirewallCommands("iptables", rules), [
    ["iptables", "-w", "-D", "OUTPUT", "-m", "owner", "--uid-owner", "1001", "-j", "RL0123456789"],
    ["iptables", "-w", "-F", "RL0123456789"], ["iptables", "-w", "-X", "RL0123456789"],
    ["iptables", "-w", "-F", "RLabcdefabcd"], ["iptables", "-w", "-X", "RLabcdefabcd"],
  ]);
});

test("self-hosted: IPv6 rules are skipped only when IPv6 is really off", () => {
  const proc = tmpRoot("rl-proc-");
  fs.mkdirSync(path.join(proc, "sys", "net", "ipv6", "conf", "all"), { recursive: true });
  assert.equal(ipv6Disabled(proc), true, "no /proc/net/if_inet6");
  fs.mkdirSync(path.join(proc, "net"));
  fs.writeFileSync(path.join(proc, "net", "if_inet6"), "00000000000000000000000000000001 01 80 10 80       lo\n");
  fs.writeFileSync(path.join(proc, "sys", "net", "ipv6", "conf", "all", "disable_ipv6"), "0\n");
  assert.equal(ipv6Disabled(proc), false);
  fs.writeFileSync(path.join(proc, "sys", "net", "ipv6", "conf", "all", "disable_ipv6"), "1\n");
  assert.equal(ipv6Disabled(proc), true);

  const v4only = firewallCommands(1001, 4321, "RLabc", { ipv6: false });
  assert.ok(v4only.setup.every((c) => c[0] === "iptables") && v4only.teardown.every((c) => c[0] === "iptables"));
  assert.ok(firewallCommands(1001, 4321, "RLabc").setup.some((c) => c[0] === "ip6tables"));
});

test("self-hosted: iptables failures say what to do", () => {
  assert.match(firewallError("iptables v1.8.9 (nf_tables): Could not fetch rule set generation id: Permission denied (you must be root)"), /NET_ADMIN.*--cap-add NET_ADMIN.*capabilities: \{ add: \[NET_ADMIN\] \}/s);
  assert.match(firewallError("iptables v1.8.7 (legacy): can't initialize iptables table `filter': Permission denied (you must be root)"), /NET_ADMIN/);
  assert.match(firewallError("iptables v1.8.9: Couldn't load match `owner':No such file or directory"), /xt_owner/);
});

test("self-hosted: users come from /etc/passwd (no getent on BusyBox); processes by uid", () => {
  const dir = tmpRoot("rl-passwd-");
  const file = path.join(dir, "passwd");
  fs.writeFileSync(file, "root:x:0:0:root:/root:/bin/ash\nrabbitlock-agent:x:1001:1001::/home/rabbitlock-agent:/bin/sh\n");
  assert.deepEqual(passwdEntry("rabbitlock-agent", file), { uid: 1001, gid: 1001, home: "/home/rabbitlock-agent", shell: "/bin/sh" });
  assert.equal(passwdEntry("nobody-here", file), null);
  if (process.platform === "linux") assert.ok(processesOf(process.getuid()).includes(process.pid));
});

test("self-hosted: a second run on the same host with the same agent user is refused, a stale claim is taken over", { skip: process.platform !== "linux" && "needs /proc" }, async () => {
  const dir = tmpRoot("rl-claim-");
  const file = path.join(dir, "rabbitlock-agent-x.pid");
  // A live process that looks like another RabbitLock run.
  const other = spawn(process.execPath, ["-e", "setTimeout(() => {}, 30000)", "rabbitlock", "ci", "run"], { stdio: "ignore" });
  try {
    fs.writeFileSync(file, `${other.pid}\n`);
    assert.throws(() => claimAgentUser("agent-x", dir), /Another RabbitLock run on this host \(pid \d+\) is using the agent user agent-x/);
  } finally {
    other.kill();
  }
  await new Promise((resolve) => other.once("exit", resolve));
  const release = claimAgentUser("agent-x", dir);
  assert.equal(fs.readFileSync(file, "utf8").trim(), String(process.pid));
  release();
  assert.ok(!fs.existsSync(file));
});
