import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import http2 from "node:http2";
import https from "node:https";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import tls from "node:tls";
import { execFile, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import WebSocket, { WebSocketServer } from "ws";

import { createApprovalGate } from "../src/approval.mjs";
import { createCertificateAuthority, createContextFactory, issueLeaf, rsaKeyPair } from "../src/ca.mjs";
import { makePlaceholders } from "../src/placeholders.mjs";
import { parsePolicy } from "../src/policy.mjs";
import { startProxy } from "../src/proxy.mjs";
import { createFrameParser, encodeFrame, WebSocketError } from "../src/websocket.mjs";

const VALUES = {
  API_TOKEN: "real-api-token-1234567890",
  WS_TOKEN: "real-ws-token-0987654321",
  HEADER_ONLY: "real-header-only-555555",
  GATED: "real-gated-token-777777",
};
const HOSTS = ["h2.rabbitlock.test", "h1.rabbitlock.test", "ws.rabbitlock.test"];
const POLICY = `version: 2
secrets:
  API_TOKEN:
    hosts: [h2.rabbitlock.test, h1.rabbitlock.test]
    inject: [header, url, body]
    requests:
      - methods: [GET, HEAD, POST]
        path_prefix: /v1
  WS_TOKEN:
    hosts: [ws.rabbitlock.test]
    inject: [header, body]
    requests:
      - methods: [GET]
        path_prefix: /socket
  HEADER_ONLY:
    hosts: [ws.rabbitlock.test]
  GATED:
    hosts: [ws.rabbitlock.test]
    approval: every
    inject: [body]
`;
const curlHttp2 = (() => {
  const out = spawnSync("curl", ["--version"], { encoding: "utf8" });
  return out.status === 0 && /\bHTTP2\b/.test(out.stdout);
})();

function tlsMaterial() {
  const ca = createCertificateAuthority("Test Upstream CA");
  const keys = rsaKeyPair();
  const contexts = Object.fromEntries(HOSTS.map((h) => [h, tls.createSecureContext({ key: keys.pem, cert: issueLeaf(ca, h, keys) })]));
  return { ca, options: { SNICallback: (name, cb) => cb(null, contexts[name]), key: keys.pem, cert: issueLeaf(ca, HOSTS[0], keys) } };
}

/** Echo handler shared by the HTTP/2 and HTTP/1.1 upstreams. */
function echo(seen) {
  return (req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const body = Buffer.concat(chunks).toString("utf8");
      const entry = {
        version: req.httpVersion,
        method: req.method,
        url: req.url,
        authority: req.headers[":authority"] ?? req.headers.host,
        authorization: req.headers.authorization ?? "",
        te: req.headers.te,
        body,
      };
      seen.push(entry);
      if (req.url.startsWith("/v1/empty")) {
        res.writeHead(204, { "x-echo": req.headers.authorization ?? "" });
        return res.end();
      }
      if (req.url.startsWith("/v1/trailers")) {
        res.writeHead(200, { "content-type": "text/plain", trailer: "x-checksum" });
        res.addTrailers({ "x-checksum": `sum ${req.headers.authorization}` });
        return res.end("with trailers\n");
      }
      res.writeHead(200, { "content-type": "application/json", "x-echo": req.headers.authorization ?? "" });
      res.end(JSON.stringify(entry));
    });
  };
}

async function setup(t, { egress = null, approver } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "rl-h2ws-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const upstreamTls = tlsMaterial();
  const caFile = path.join(dir, "upstream-ca.pem");
  fs.writeFileSync(caFile, upstreamTls.ca.certPem);

  const seen = [];
  let h2Sessions = 0;
  const h2 = http2.createSecureServer({ ...upstreamTls.options, allowHTTP1: true }, echo(seen));
  h2.on("session", () => h2Sessions++);
  const h1 = https.createServer(upstreamTls.options, echo(seen));

  const wsSeen = [];
  const wsHttps = https.createServer(upstreamTls.options, (req, res) => { res.writeHead(404); res.end(); });
  const wss = new WebSocketServer({ server: wsHttps, perMessageDeflate: true });
  wss.on("connection", (socket, req) => {
    const entry = { url: req.url, authorization: req.headers.authorization ?? "", extensions: req.headers["sec-websocket-extensions"], messages: [] };
    wsSeen.push(entry);
    socket.send(`hello ${entry.authorization}`);
    socket.on("message", (data, isBinary) => {
      const text = data.toString("utf8");
      entry.messages.push(text);
      if (text === "fragmented-please") {
        // The real value is split across fragments: the scrubber must still catch it.
        const value = VALUES.WS_TOKEN;
        socket.send(`part one ${value.slice(0, 7)}`, { fin: false });
        socket.send(`${value.slice(7)} part two`, { fin: true });
        return;
      }
      socket.send(isBinary ? data : `echo ${text}`, { binary: isBinary });
    });
  });

  const plainSeen = [];
  const plainHttp = http.createServer((req, res) => { res.writeHead(404); res.end(); });
  const plainWss = new WebSocketServer({ server: plainHttp });
  plainWss.on("connection", (socket, req) => {
    plainSeen.push(req.url);
    socket.on("message", (data) => socket.send(`plain ${data}`));
  });

  const listen = (server) => new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve(server.address().port)));
  const ports = { h2: await listen(h2), h1: await listen(h1), ws: await listen(wsHttps), plain: await listen(plainHttp) };
  t.after(() => {
    for (const server of [h2, h1, wsHttps, plainHttp]) {
      server.closeAllConnections?.();
      server.close();
    }
    for (const server of [wss, plainWss]) for (const client of server.clients) client.terminate();
  });

  process.env.RABBITLOCK_TEST_UPSTREAM = [
    `h2.rabbitlock.test=127.0.0.1:${ports.h2}`,
    `h1.rabbitlock.test=127.0.0.1:${ports.h1}`,
    `ws.rabbitlock.test=127.0.0.1:${ports.ws}`,
    `plain.rabbitlock.test=127.0.0.1:${ports.plain}`,
  ].join(",");
  process.env.RABBITLOCK_TEST_UPSTREAM_CA = caFile;

  const policy = parsePolicy(POLICY, path.join(dir, "rabbitlock.agent.yaml"));
  const placeholders = makePlaceholders(Object.keys(policy.secrets));
  const proxyCa = createCertificateAuthority("Test Proxy CA");
  const receipts = [];
  const record = (entry) => receipts.push(entry);
  const proxy = await startProxy({
    policy,
    placeholders,
    values: VALUES,
    contextFor: createContextFactory(proxyCa),
    approvalGate: createApprovalGate(policy, approver ?? (async () => ({ channel: "test", result: "once" })), { channel: "test", record }),
    receipt: record,
    egress,
  });
  t.after(() => proxy.close());
  const proxyCaFile = path.join(dir, "proxy-ca.pem");
  fs.writeFileSync(proxyCaFile, proxyCa.certPem);
  const ph = (name) => placeholders.get(name);
  return { proxy, proxyCa, proxyCaFile, receipts, seen, wsSeen, plainSeen, ph, h2Sessions: () => h2Sessions };
}

function tunnel(proxyUrl, host) {
  const { port } = new URL(proxyUrl);
  return new Promise((resolve, reject) => {
    const socket = net.connect(Number(port), "127.0.0.1", () => socket.write(`CONNECT ${host}:443 HTTP/1.1\r\nHost: ${host}:443\r\n\r\n`));
    let buffered = "";
    const onData = (chunk) => {
      buffered += chunk.toString("latin1");
      if (!buffered.includes("\r\n\r\n")) return;
      socket.off("data", onData);
      if (!buffered.startsWith("HTTP/1.1 200")) return reject(new Error(buffered.split("\r\n")[0]));
      resolve(socket);
    };
    socket.on("data", onData);
    socket.once("error", reject);
  });
}

async function h2Client(env, host) {
  const raw = await tunnel(env.proxy.url, host);
  const session = http2.connect(`https://${host}`, {
    createConnection: () => tls.connect({ socket: raw, servername: host, ca: env.proxyCa.certPem, ALPNProtocols: ["h2"] }),
  });
  session.on("error", () => {});
  return session;
}

function h2Request(session, headers, body) {
  return new Promise((resolve, reject) => {
    const stream = session.request(headers);
    let response;
    let trailers;
    const chunks = [];
    stream.on("response", (h) => { response = h; });
    stream.on("trailers", (h) => { trailers = h; });
    stream.on("data", (c) => chunks.push(c));
    stream.on("end", () => resolve({ status: response[":status"], headers: response, body: Buffer.concat(chunks).toString("utf8"), trailers }));
    stream.on("error", reject);
    stream.end(body);
  });
}

test("HTTP/2 agent: policy, substitution and scrubbing against HTTP/2 and HTTP/1.1 upstreams", async (t) => {
  const env = await setup(t);
  const token = env.ph("API_TOKEN");

  for (const [host, version] of [["h2.rabbitlock.test", "2.0"], ["h1.rabbitlock.test", "1.1"]]) {
    const session = await h2Client(env, host);
    t.after(() => session.close());
    const base = { ":scheme": "https", ":authority": host };

    // Header injection; the echoed value comes back as the placeholder, in body and headers.
    const get = await h2Request(session, { ...base, ":method": "GET", ":path": "/v1/echo", authorization: `Bearer ${token}` });
    assert.equal(get.status, 200);
    const echoed = JSON.parse(get.body);
    assert.equal(echoed.version, version, `upstream protocol for ${host}`);
    assert.equal(echoed.authority, host);
    assert.equal(env.seen.at(-1).authorization, `Bearer ${VALUES.API_TOKEN}`);
    assert.equal(echoed.authorization, `Bearer ${token}`);
    assert.equal(get.headers["x-echo"], `Bearer ${token}`);
    assert.ok(!get.body.includes(VALUES.API_TOKEN));

    // URL (:path) and JSON body injection.
    const post = await h2Request(
      session,
      { ...base, ":method": "POST", ":path": `/v1/items?key=${token}`, "content-type": "application/json" },
      JSON.stringify({ token }),
    );
    assert.equal(post.status, 200);
    assert.equal(env.seen.at(-1).url, `/v1/items?key=${VALUES.API_TOKEN}`);
    assert.equal(env.seen.at(-1).body, JSON.stringify({ token: VALUES.API_TOKEN }));
    assert.ok(!post.body.includes(VALUES.API_TOKEN));

    // Bodiless responses: 204 and HEAD.
    const empty = await h2Request(session, { ...base, ":method": "GET", ":path": "/v1/empty", authorization: `Bearer ${token}` });
    assert.equal(empty.status, 204);
    assert.equal(empty.headers["x-echo"], `Bearer ${token}`);
    const headOnly = await h2Request(session, { ...base, ":method": "HEAD", ":path": "/v1/echo", authorization: `Bearer ${token}` });
    assert.equal(headOnly.status, 200);
    assert.equal(headOnly.body, "");

    // Several concurrent streams on one connection.
    const many = await Promise.all(Array.from({ length: 5 }, (_, i) =>
      h2Request(session, { ...base, ":method": "GET", ":path": `/v1/n/${i}`, authorization: `Bearer ${token}` })));
    assert.deepEqual(many.map(({ status }) => status), [200, 200, 200, 200, 200]);

    // Path not allowed by policy.
    const denied = await h2Request(session, { ...base, ":method": "GET", ":path": "/admin", authorization: `Bearer ${token}` });
    assert.equal(denied.status, 403);
    assert.equal(denied.headers["x-rabbitlock"], "denied");

    // :authority must name the tunnel's host.
    const spoofed = await h2Request(session, { ":scheme": "https", ":authority": "evil.example", ":method": "GET", ":path": "/v1/echo", authorization: `Bearer ${token}` });
    assert.equal(spoofed.status, 403);
    const hostMismatch = await h2Request(session, { ...base, host: "evil.example", ":method": "GET", ":path": "/v1/echo", authorization: `Bearer ${token}` });
    assert.equal(hostMismatch.status, 403);
  }

  // Upstream HTTP/2 session reuse: one session for every request above.
  assert.equal(env.h2Sessions(), 1);
  assert.ok(!env.seen.some(({ url }) => url === "/admin"));
  assert.ok(!env.seen.some(({ authority }) => authority === "evil.example"));
  const decisions = env.receipts.map(({ decision }) => decision);
  assert.ok(decisions.includes("injected"));
  assert.ok(decisions.includes("scrubbed_response"));
  assert.equal(env.receipts.filter(({ decision }) => decision === "blocked_request").length, 2);
  assert.equal(env.receipts.filter(({ decision }) => decision === "blocked_host").length, 4);
  assert.ok(!JSON.stringify(env.receipts).includes(VALUES.API_TOKEN));
});

test("HTTP/2 trailers from an HTTP/2 upstream reach an HTTP/2 agent, scrubbed", async (t) => {
  const env = await setup(t);
  const token = env.ph("API_TOKEN");
  const session = await h2Client(env, "h2.rabbitlock.test");
  t.after(() => session.close());
  const res = await h2Request(session, {
    ":scheme": "https", ":authority": "h2.rabbitlock.test", ":method": "GET", ":path": "/v1/trailers", authorization: token, te: "trailers",
  });
  assert.equal(env.seen.at(-1).te, "trailers");
  assert.equal(res.status, 200);
  assert.equal(res.body, "with trailers\n");
  assert.equal(res.trailers?.["x-checksum"], `sum ${token}`);
  assert.equal(env.seen.at(-1).authorization, VALUES.API_TOKEN);
});

test("HTTP/1.1 agent through the HTTP/2-capable proxy reaches an HTTP/2 upstream", async (t) => {
  const env = await setup(t);
  const token = env.ph("API_TOKEN");
  const raw = await tunnel(env.proxy.url, "h2.rabbitlock.test");
  const body = await new Promise((resolve, reject) => {
    const req = https.request({
      host: "h2.rabbitlock.test",
      port: 443,
      path: "/v1/h1-agent",
      headers: { authorization: `Bearer ${token}` },
      createConnection: () => tls.connect({ socket: raw, servername: "h2.rabbitlock.test", ca: env.proxyCa.certPem, ALPNProtocols: ["http/1.1"] }),
    }, (res) => {
      let text = "";
      res.on("data", (c) => (text += c));
      res.on("end", () => resolve({ status: res.statusCode, text, version: res.httpVersion }));
    });
    req.on("error", reject);
    req.end();
  });
  assert.equal(body.status, 200, body.text);
  assert.equal(body.version, "1.1");
  assert.equal(JSON.parse(body.text).version, "2.0");
  assert.equal(env.seen.at(-1).authorization, `Bearer ${VALUES.API_TOKEN}`);
  assert.ok(!body.text.includes(VALUES.API_TOKEN));
});

function curl(args, env) {
  return new Promise((resolve) => {
    execFile("curl", ["-sS", "--max-time", "15", "-x", env.proxy.url, "--cacert", env.proxyCaFile, ...args], (error, stdout, stderr) =>
      resolve({ code: error?.code ?? 0, stdout, stderr }));
  });
}

test("curl --http2 and --http2-prior-knowledge negotiate HTTP/2 with the proxy for HTTP/2 and HTTP/1.1 upstreams", { skip: !curlHttp2 && "curl without HTTP/2" }, async (t) => {
  const env = await setup(t);
  const token = env.ph("API_TOKEN");
  for (const [host, version] of [["h2.rabbitlock.test", "2.0"], ["h1.rabbitlock.test", "1.1"]]) {
    const out = await curl(["--http2", "-H", `Authorization: Bearer ${token}`, "-w", "\nHTTP_VERSION %{http_version}", `https://${host}/v1/curl`], env);
    assert.equal(out.code, 0, out.stderr);
    assert.match(out.stdout, /HTTP_VERSION 2$/);
    const echoed = JSON.parse(out.stdout.split("\n")[0]);
    assert.equal(echoed.version, version);
    assert.equal(echoed.authorization, `Bearer ${token}`);
    assert.equal(env.seen.at(-1).authorization, `Bearer ${VALUES.API_TOKEN}`);
    assert.ok(!out.stdout.includes(VALUES.API_TOKEN));

    const denied = await curl(["--http2", "-o", "/dev/null", "-w", "%{http_code}", "-H", `Authorization: Bearer ${token}`, `https://${host}/admin`], env);
    assert.equal(denied.stdout, "403");
  }
  const prior = await curl(["--http2-prior-knowledge", "-H", `Authorization: Bearer ${token}`, "-w", "\nHTTP_VERSION %{http_version}", "https://h2.rabbitlock.test/v1/prior"], env);
  assert.equal(prior.code, 0, prior.stderr);
  assert.match(prior.stdout, /HTTP_VERSION 2$/);
  assert.equal(env.seen.at(-1).authorization, `Bearer ${VALUES.API_TOKEN}`);
  // --http1.1 still works on the same proxy.
  const h1 = await curl(["--http1.1", "-H", `Authorization: Bearer ${token}`, "-w", "\nHTTP_VERSION %{http_version}", "https://h2.rabbitlock.test/v1/curl"], env);
  assert.equal(h1.code, 0, h1.stderr);
  assert.match(h1.stdout, /HTTP_VERSION 1\.1$/);
  assert.equal(env.seen.at(-1).authorization, `Bearer ${VALUES.API_TOKEN}`);
});

async function wsClient(env, host, urlPath, options = {}) {
  const raw = await tunnel(env.proxy.url, host);
  return new WebSocket(`wss://${host}${urlPath}`, {
    ...options,
    createConnection: () => tls.connect({ socket: raw, servername: host, ca: env.proxyCa.certPem }),
  });
}

function nextMessage(socket) {
  return new Promise((resolve, reject) => {
    socket.once("message", (data) => resolve(data.toString("utf8")));
    socket.once("error", reject);
  });
}

function closed(socket) {
  return new Promise((resolve) => socket.once("close", (code, reason) => resolve({ code, reason: reason.toString() })));
}

const until = async (check) => {
  for (let i = 0; i < 100 && !check(); i++) await new Promise((r) => setTimeout(r, 20));
};

test("WebSocket: handshake and message substitution, scrubbing, no compression, receipts", async (t) => {
  const env = await setup(t);
  const token = env.ph("WS_TOKEN");
  const socket = await wsClient(env, "ws.rabbitlock.test", "/socket/live", { headers: { authorization: `Bearer ${token}` } });
  const hello = nextMessage(socket);
  await new Promise((resolve, reject) => { socket.once("open", resolve); socket.once("error", reject); });

  // Handshake header got the real value; the extension offer was stripped.
  const upstream = env.wsSeen.at(-1);
  assert.equal(upstream.authorization, `Bearer ${VALUES.WS_TOKEN}`);
  assert.equal(upstream.extensions, undefined);
  assert.equal(socket.extensions, "");
  // The server's greeting echoes the real value: the agent sees the placeholder.
  assert.equal(await hello, `hello Bearer ${token}`);

  // Text (JSON) message: substituted on the way up, scrubbed on the way back.
  let reply = nextMessage(socket);
  socket.send(JSON.stringify({ token }));
  assert.equal(await reply, `echo ${JSON.stringify({ token })}`);
  assert.equal(upstream.messages.at(-1), JSON.stringify({ token: VALUES.WS_TOKEN }));

  // Fragmented agent message with the placeholder split across fragments.
  reply = nextMessage(socket);
  socket.send(`frag ${token.slice(0, 10)}`, { fin: false });
  socket.send(`${token.slice(10)} end`, { fin: true });
  assert.equal(await reply, `echo frag ${token} end`);
  assert.equal(upstream.messages.at(-1), `frag ${VALUES.WS_TOKEN} end`);

  // Fragmented upstream message with the real value split across fragments.
  reply = nextMessage(socket);
  socket.send("fragmented-please");
  assert.equal(await reply, `part one ${token} part two`);

  // Binary messages are substituted and scrubbed too.
  const binary = new Promise((resolve) => socket.once("message", (data, isBinary) => resolve({ data: Buffer.from(data), isBinary })));
  socket.send(Buffer.concat([Buffer.from([0, 1, 2]), Buffer.from(token), Buffer.from([255])]));
  const got = await binary;
  assert.equal(got.isBinary, true);
  assert.deepEqual(got.data, Buffer.concat([Buffer.from([0, 1, 2]), Buffer.from(token), Buffer.from([255])]));

  // HEADER_ONLY may not go in bodies: its placeholder passes through unchanged.
  reply = nextMessage(socket);
  socket.send(`header-only ${env.ph("HEADER_ONLY")}`);
  assert.equal(await reply, `echo header-only ${env.ph("HEADER_ONLY")}`);
  assert.equal(upstream.messages.at(-1), `header-only ${env.ph("HEADER_ONLY")}`);

  // A message over the rewrite limit (1 MiB) is forwarded unchanged: its placeholder stays one.
  const large = `${"x".repeat(1024 * 1024)} ${token}`;
  reply = nextMessage(socket);
  socket.send(large);
  assert.equal(await reply, `echo ${large}`);
  assert.equal(upstream.messages.at(-1), large);

  const done = closed(socket);
  socket.close(1000, "bye");
  assert.equal((await done).code, 1000);
  await until(() => env.receipts.some(({ decision }) => decision === "websocket_close"));

  const open = env.receipts.find(({ decision }) => decision === "websocket_open");
  assert.deepEqual(open.secrets, ["WS_TOKEN"]);
  assert.equal(open.path, "/socket/live");
  assert.equal(open.status, 101);
  const close = env.receipts.find(({ decision }) => decision === "websocket_close");
  assert.deepEqual(close.injected, ["WS_TOKEN"]);
  assert.equal(close.injectedMessages, 3);
  assert.deepEqual(close.scrubbed, ["WS_TOKEN"]);
  assert.equal(close.count, 5);
  assert.equal(close.agentCloseCode, 1000);
  assert.equal(close.messagesFromAgent, 6);
  assert.ok(close.framesFromAgent >= 8);
  assert.ok(close.framesFromUpstream >= 7);
  assert.ok(env.receipts.some(({ decision, websocket, secrets }) => decision === "injected" && websocket && secrets[0] === "WS_TOKEN"));
});

test("WebSocket: disallowed path, disallowed host secret in a message, and denied approval", async (t) => {
  const env = await setup(t, { approver: async () => ({ channel: "test", result: "deny" }) });
  const token = env.ph("WS_TOKEN");

  // Handshake to a path outside the policy: refused before reaching upstream.
  const refused = await wsClient(env, "ws.rabbitlock.test", "/other", { headers: { authorization: `Bearer ${token}` } });
  const status = await new Promise((resolve) => {
    refused.once("unexpected-response", (_req, res) => resolve(res.statusCode));
    refused.once("error", () => {});
  });
  assert.equal(status, 403);
  assert.equal(env.wsSeen.length, 0);
  assert.ok(env.receipts.some(({ decision, websocket, path: p }) => decision === "blocked_request" && websocket && p === "/other"));

  // A message carrying a secret that is not allowed for this host closes the connection (1008).
  let socket = await wsClient(env, "ws.rabbitlock.test", "/socket/a");
  await new Promise((resolve) => socket.once("open", resolve));
  let done = closed(socket);
  socket.send(`leak ${env.ph("API_TOKEN")}`);
  assert.equal((await done).code, 1008);
  assert.ok(!env.wsSeen.at(-1).messages.some((m) => m.includes(VALUES.API_TOKEN) || m.includes(env.ph("API_TOKEN"))));
  assert.ok(env.receipts.some(({ decision, blocked }) => decision === "blocked_host" && blocked?.[0] === "API_TOKEN"));

  // A gated secret whose approval is denied also closes the connection, without sending the value.
  socket = await wsClient(env, "ws.rabbitlock.test", "/socket/b");
  await new Promise((resolve) => socket.once("open", resolve));
  done = closed(socket);
  socket.send(`gated ${env.ph("GATED")}`);
  assert.equal((await done).code, 1008);
  assert.ok(!env.wsSeen.at(-1).messages.some((m) => m.includes(VALUES.GATED)));
  assert.ok(env.receipts.some(({ decision }) => decision === "denied_approval"));
});

function plainHandshake(proxyUrl, target, extraHeaders = "") {
  const { port } = new URL(proxyUrl);
  const key = randomBytes(16).toString("base64");
  return new Promise((resolve, reject) => {
    const socket = net.connect(Number(port), "127.0.0.1", () => socket.write(
      `GET ${target} HTTP/1.1\r\nHost: ${new URL(target).host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n` +
      `Sec-WebSocket-Key: ${key}\r\nSec-WebSocket-Version: 13\r\n${extraHeaders}\r\n`,
    ));
    let buffered = Buffer.alloc(0);
    const onData = (chunk) => {
      buffered = Buffer.concat([buffered, chunk]);
      const end = buffered.indexOf("\r\n\r\n");
      if (end === -1) return;
      socket.off("data", onData);
      resolve({ socket, status: Number(buffered.toString("latin1").split(" ")[1]), rest: buffered.subarray(end + 4) });
    };
    socket.on("data", onData);
    socket.once("error", reject);
  });
}

test("plain-HTTP WebSocket upgrades follow egress rules and never carry secrets", async (t) => {
  const open = await setup(t, { egress: null });
  const { socket, status, rest } = await plainHandshake(open.proxy.url, "http://plain.rabbitlock.test/chat");
  assert.equal(status, 101);
  const parser = createFrameParser({ masked: false });
  const message = new Promise((resolve) => {
    const frames = parser.push(rest);
    if (frames.length) resolve(frames[0]);
    socket.on("data", (chunk) => {
      const more = parser.push(chunk);
      if (more.length) resolve(more[0]);
    });
  });
  socket.write(encodeFrame({ opcode: 1, payload: Buffer.from("hi") }, true));
  const frame = await message;
  assert.equal(frame.payload.toString(), "plain hi");
  socket.destroy();

  // A placeholder in a cleartext handshake is refused.
  const leak = await plainHandshake(open.proxy.url, "http://plain.rabbitlock.test/chat", `Authorization: Bearer ${open.ph("WS_TOKEN")}\r\n`);
  assert.equal(leak.status, 403);
  leak.socket.destroy();
  assert.ok(open.receipts.some(({ decision, websocket }) => decision === "blocked_insecure" && websocket));

  const closedEnv = await setup(t, { egress: [] });
  const blocked = await plainHandshake(closedEnv.proxy.url, "http://plain.rabbitlock.test/chat");
  assert.equal(blocked.status, 403);
  blocked.socket.destroy();
  assert.ok(closedEnv.receipts.some(({ decision, host }) => decision === "blocked_egress" && host === "plain.rabbitlock.test"));
});

test("WebSocket frame codec: masking, lengths, fragmentation and protocol errors", () => {
  for (const size of [0, 5, 125, 126, 65535, 65536, 200000]) {
    const payload = randomBytes(size);
    for (const masked of [true, false]) {
      const bytes = encodeFrame({ fin: true, opcode: 2, payload }, masked);
      const parser = createFrameParser({ masked });
      const frames = [];
      // Feed in uneven pieces to exercise reassembly across chunks.
      for (let i = 0; i < bytes.length; i += 7777) frames.push(...parser.push(bytes.subarray(i, i + 7777)));
      if (bytes.length === 0) frames.push(...parser.push(bytes));
      assert.equal(frames.length, 1);
      assert.deepEqual(frames[0].payload, payload);
    }
  }
  const parser = createFrameParser({ masked: true });
  const frames = parser.push(Buffer.concat([
    encodeFrame({ fin: false, opcode: 1, payload: Buffer.from("ab") }, true),
    encodeFrame({ fin: true, opcode: 9, payload: Buffer.from("p") }, true),
    encodeFrame({ fin: true, opcode: 0, payload: Buffer.from("cd") }, true),
  ]));
  assert.deepEqual(frames.map(({ fin, opcode, payload }) => [fin, opcode, payload.toString()]), [[false, 1, "ab"], [true, 9, "p"], [true, 0, "cd"]]);

  const code = (fn) => { try { fn(); } catch (err) { assert.ok(err instanceof WebSocketError); return err.code; } return null; };
  assert.equal(code(() => createFrameParser({ masked: true }).push(encodeFrame({ opcode: 1, payload: Buffer.from("x") }, false))), 1002);
  assert.equal(code(() => createFrameParser({ masked: false }).push(encodeFrame({ opcode: 1, payload: Buffer.from("x") }, true))), 1002);
  assert.equal(code(() => createFrameParser({ masked: false }).push(Buffer.from([0xc1, 0x00]))), 1002, "RSV1 without an extension");
  assert.equal(code(() => createFrameParser({ masked: false }).push(Buffer.from([0x03, 0x00]))), 1002, "unknown opcode");
  assert.equal(code(() => createFrameParser({ masked: false }).push(Buffer.from([0x09, 0x00]))), 1002, "fragmented control frame");
  assert.equal(code(() => createFrameParser({ masked: false, maxPayload: 10 }).push(encodeFrame({ opcode: 2, payload: randomBytes(11) }))), 1009);
});
