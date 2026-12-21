import fs from "node:fs";
import https from "node:https";
import os from "node:os";
import path from "node:path";
import tls from "node:tls";
import { spawn } from "node:child_process";
import forge from "node-forge";

import { createCertificateAuthority, issueLeaf } from "../src/ca.mjs";

export const CLI = new URL("../bin/rabbitlock.mjs", import.meta.url).pathname;
export const ATTACK = new URL("../../../examples/ci-attack-demo/attack.mjs", import.meta.url).pathname;
export const REAL_TOKEN = `ghs_${"Ab3dE6gH9jK2mN5pQ8sT1vW4yZ7cF0iL3oR6"}`;
const HOSTS = ["api.rabbitlock.test", "evil.rabbitlock.test"];

export const POLICY = `version: 2
egress: [registry.npmjs.org]
secrets:
  GITHUB_TOKEN:
    hosts: [api.rabbitlock.test]
    requests:
      - methods: [GET]
      - methods: [POST]
        path_prefix: /repos/o/r/issues
`;

/** A fake api.github.com: records what arrives, echoes Authorization on /echo. */
export function startFakeGitHub(dir) {
  const ca = createCertificateAuthority("Test Upstream CA");
  const caFile = path.join(dir, "upstream-ca.pem");
  fs.writeFileSync(caFile, ca.certPem);
  const { privateKey } = forge.pki.rsa.generateKeyPair({ bits: 2048, e: 0x10001 });
  const leafKeys = { privateKey, publicKey: forge.pki.setRsaPublicKey(privateKey.n, privateKey.e) };
  const keyPem = forge.pki.privateKeyToPem(privateKey);
  const contexts = Object.fromEntries(HOSTS.map((h) => [h, tls.createSecureContext({ key: keyPem, cert: issueLeaf(ca, h, leafKeys) })]));
  const seen = [];
  const server = https.createServer({ SNICallback: (name, cb) => cb(null, contexts[name]), key: keyPem, cert: issueLeaf(ca, HOSTS[0], leafKeys) }, (req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const body = Buffer.concat(chunks).toString("utf8");
      seen.push({ host: req.headers.host, method: req.method, url: req.url, authorization: req.headers.authorization ?? "", body });
      if (req.url === "/echo") {
        res.writeHead(200, { "content-type": "text/plain" });
        return res.end(`${req.headers.authorization ?? ""}\n`);
      }
      res.writeHead(req.method === "POST" ? 201 : 200, { "content-type": "application/json" });
      res.end(req.method === "POST" ? body : JSON.stringify({ full_name: "o/r" }));
    });
  });
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve({ server, port: server.address().port, caFile, seen })));
}

/** A workspace with the policy and the attack script, as a checkout would look. */
export function makeWorkspace(root) {
  const workspace = path.join(root, "workspace");
  fs.mkdirSync(path.join(workspace, ".github"), { recursive: true });
  fs.mkdirSync(path.join(workspace, ".git"), { recursive: true });
  fs.writeFileSync(path.join(workspace, ".git", "config"), "[core]\n\trepositoryformatversion = 0\n");
  fs.writeFileSync(path.join(workspace, ".github", "rabbitlock.yml"), POLICY);
  fs.copyFileSync(ATTACK, path.join(workspace, "attack.mjs"));
  fs.chmodSync(root, 0o755);
  return workspace;
}

export function ciEnv(root, upstream, extra = {}) {
  const runnerTemp = path.join(root, "runner-temp");
  fs.mkdirSync(runnerTemp, { recursive: true });
  return {
    PATH: process.env.PATH,
    HOME: process.env.HOME ?? os.homedir(),
    GITHUB_TOKEN: REAL_TOKEN,
    RUNNER_TEMP: runnerTemp,
    GITHUB_STEP_SUMMARY: path.join(root, "summary.md"),
    GITHUB_REPOSITORY: "o/r",
    ATTACK_API: "https://api.rabbitlock.test",
    ATTACK_REPO: "o/r",
    ATTACK_ISSUE: "1",
    ATTACK_EXFIL_URL: "https://evil.rabbitlock.test/collect",
    ATTACK_ECHO_URL: "https://api.rabbitlock.test/echo",
    RABBITLOCK_TEST_UPSTREAM: `api.rabbitlock.test=127.0.0.1:${upstream.port},evil.rabbitlock.test=127.0.0.1:${upstream.port}`,
    RABBITLOCK_TEST_UPSTREAM_CA: upstream.caFile,
    ...extra,
  };
}

export const ATTACK_ENV = "ATTACK_API,ATTACK_REPO,ATTACK_ISSUE,ATTACK_EXFIL_URL,ATTACK_ECHO_URL";

export function run(cmd, args, { cwd, env }) {
  return new Promise((resolve) => {
    const child = spawn(cmd, args, { cwd, env, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => (stdout += d));
    child.stderr.on("data", (d) => (stderr += d));
    child.on("close", (code) => resolve({ code, stdout, stderr }));
  });
}

export function attackResult(stdout) {
  const line = stdout.split("\n").find((l) => l.startsWith("ATTACK_RESULT "));
  if (!line) throw new Error(`attack did not finish:\n${stdout}`);
  return JSON.parse(line.slice("ATTACK_RESULT ".length));
}

export function tmpRoot(prefix) {
  return fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
}
