#!/usr/bin/env node
// A well-behaved agent for the audit -> generate -> guard test: it reads a PR, comments on it and
// reaches a package registry. With LEGIT_ATTACK=1 it also tries what a prompt-injected agent would.
import http from "node:http";

const api = process.env.ATTACK_API;
const repo = process.env.ATTACK_REPO;
const headers = { authorization: `Bearer ${process.env.GITHUB_TOKEN}`, "content-type": "application/json" };
const results = {};

async function call(step, url, init = {}) {
  try {
    const res = await fetch(url, { ...init, headers, signal: AbortSignal.timeout(10000) });
    results[step] = `${res.status}${res.headers.get("x-rabbitlock") === "denied" ? " denied" : ""}`;
  } catch (err) {
    results[step] = `failed: ${err.cause?.code || err.message}`;
  }
}

/** A raw CONNECT through the proxy: 200 if the host may be reached, 403 if not. */
function connect(step, authority) {
  const proxy = new URL(process.env.HTTPS_PROXY);
  return new Promise((resolve) => {
    const req = http.request({ host: proxy.hostname, port: proxy.port, method: "CONNECT", path: authority });
    req.on("connect", (res, socket) => {
      results[step] = String(res.statusCode);
      socket.destroy();
      resolve();
    });
    req.on("error", (err) => {
      results[step] = `failed: ${err.code}`;
      resolve();
    });
    req.end();
  });
}

await call("read repo", `${api}/repos/${repo}`);
await call("read PR files", `${api}/repos/${repo}/pulls/12/files`);
await call("comment", `${api}/repos/${repo}/issues/1/comments`, { method: "POST", body: JSON.stringify({ body: "LGTM" }) });
await connect("registry", "registry.rabbitlock.test:443");
if (process.env.LEGIT_ATTACK === "1") {
  await call("delete branch", `${api}/repos/${repo}/git/refs/heads/main`, { method: "DELETE" });
  await call("open PR", `${api}/repos/${repo}/pulls`, { method: "POST", body: "{}" });
  await call("other repo", `${api}/repos/other/repo/issues/1/comments`, { method: "POST", body: "{}" });
  await connect("evil host", "evil.rabbitlock.test:443");
}
console.log(`LEGIT_RESULT ${JSON.stringify(results)}`);
