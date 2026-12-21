import fs from "node:fs";
import http from "node:http";
import http2 from "node:http2";
import https from "node:https";
import net from "node:net";
import tls from "node:tls";

import { bodyKind, createScrubber, detectInText, detectLocations, substituteBody, substituteBytes, substituteSecrets } from "./placeholders.mjs";
import { INJECT_LOCATIONS, egressAllowed, hostMatches, interceptHosts, secretAllowedForHost, secretAllowedForRequest } from "./policy.mjs";
import { createUpstreams, fromH2Headers, stripHopByHop, toH2Headers } from "./upstream.mjs";
import { relayWebSocket } from "./websocket.mjs";

export function parseHostPort(authority, defaultPort) {
  const ipv6 = /^\[([^\]]+)\](?::(\d+))?$/.exec(authority);
  if (ipv6) {
    return { host: ipv6[1].toLowerCase(), port: Number(ipv6[2] ?? defaultPort) };
  }
  const idx = authority.lastIndexOf(":");
  if (idx > -1 && /^\d+$/.test(authority.slice(idx + 1))) {
    return { host: authority.slice(0, idx).toLowerCase(), port: Number(authority.slice(idx + 1)) };
  }
  return { host: authority.toLowerCase(), port: defaultPort };
}

/**
 * Test-only routing: RABBITLOCK_TEST_UPSTREAM="host=127.0.0.1:8443,other=127.0.0.1:8443"
 * and RABBITLOCK_TEST_UPSTREAM_CA=<pem file>. TLS identity is still checked against the
 * original host name.
 */
function loadTestRouting() {
  const routes = new Map();
  for (const pair of (process.env.RABBITLOCK_TEST_UPSTREAM ?? "").split(",").filter(Boolean)) {
    const [host, target] = pair.split("=");
    routes.set(host.toLowerCase(), parseHostPort(target, 443));
  }
  const caFile = process.env.RABBITLOCK_TEST_UPSTREAM_CA;
  return { routes, ca: caFile ? fs.readFileSync(caFile, "utf8") : undefined };
}

export const MAX_BODY_BYTES = 1024 * 1024;

/**
 * Reads up to `limit` bytes of the request body. Returns the chunks read and whether the whole
 * body fit. If it did not fit, the caller forwards the chunks and then streams the remainder.
 */
function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    const onData = (chunk) => {
      chunks.push(chunk);
      size += chunk.length;
      if (size > limit) {
        cleanup();
        req.pause();
        resolve({ chunks, complete: false });
      }
    };
    const onEnd = () => {
      cleanup();
      resolve({ chunks, complete: true });
    };
    const onError = (err) => {
      cleanup();
      reject(err);
    };
    const cleanup = () => {
      req.off("data", onData);
      req.off("end", onEnd);
      req.off("error", onError);
    };
    req.on("data", onData);
    req.on("end", onEnd);
    req.on("error", onError);
  });
}

function pathWithoutQuery(url) {
  const idx = url.indexOf("?");
  return idx === -1 ? url : url.slice(0, idx);
}

const AUTHORITY = /^[a-z0-9.-]+(?::[0-9]+)?$/i;

function authorityMatches(authority, host, port) {
  if (typeof authority !== "string" || !AUTHORITY.test(authority)) return false;
  const target = parseHostPort(authority, 443);
  return target.host === host && target.port === port;
}

function hasMatchingAuthority(req, host, port) {
  const headers = req.rawHeaders.filter((_, i) => i % 2 === 0);
  if (headers.filter((name) => name.toLowerCase() === "host").length !== 1) return false;
  return authorityMatches(req.headers.host, host, port);
}

/**
 * The HTTP/2 form of the Host check: at most one `:authority` and one `host`, equal if both are
 * sent, naming the tunnel's host and port, with `:scheme` https.
 */
function h2AuthorityMatches(headers, rawHeaders, host, port) {
  const names = Array.isArray(rawHeaders) ? rawHeaders.filter((_, i) => i % 2 === 0).map((name) => name.toLowerCase()) : null;
  const count = (name) => (names ? names.filter((n) => n === name).length : headers[name] === undefined ? 0 : 1);
  if (count(":authority") > 1 || count("host") > 1 || headers[":scheme"] !== "https") return false;
  const authority = headers[":authority"];
  if (authority !== undefined && headers.host !== undefined && authority !== headers.host) return false;
  return authorityMatches(authority ?? headers.host, host, port);
}

const noop = () => {};

// Response sinks: one interface over an HTTP/1.1 response, an HTTP/2 stream and a raw socket.
function h1Sink(res) {
  return {
    get sent() { return res.headersSent; },
    get closed() { return res.destroyed; },
    head: (status, headers) => res.writeHead(status, headers),
    write: (chunk) => res.write(chunk),
    end: (chunk) => res.end(chunk),
    onDrain: (fn) => res.once("drain", fn),
    onClose: (fn) => res.once("close", fn),
    offClose: (fn) => res.off("close", fn),
    destroy: () => res.destroy(),
  };
}

function h2Sink(stream) {
  return {
    trailers: true,
    get sent() { return stream.headersSent; },
    get closed() { return stream.destroyed || stream.closed; },
    head(status, headers, { trailers } = {}) {
      try {
        stream.respond({ ...toH2Headers(headers), ":status": status }, { waitForTrailers: Boolean(trailers) });
      } catch {
        stream.destroy();
        return;
      }
      if (trailers) stream.once("wantTrailers", () => stream.sendTrailers(toH2Headers(trailers())));
    },
    write: (chunk) => stream.write(chunk),
    end: (chunk) => stream.end(chunk),
    onDrain: (fn) => stream.once("drain", fn),
    onClose: (fn) => stream.once("close", fn),
    offClose: (fn) => stream.off("close", fn),
    destroy: () => stream.close(http2.constants.NGHTTP2_INTERNAL_ERROR),
  };
}

/** An HTTP/1.1 response written on a raw socket (a refused or failed upgrade); the body is close-delimited. */
function socketSink(socket) {
  let sent = false;
  return {
    get sent() { return sent; },
    get closed() { return socket.destroyed; },
    head(status, headers) {
      sent = true;
      const lines = [`HTTP/1.1 ${status} ${http.STATUS_CODES[status] ?? ""}`];
      for (const [key, value] of Object.entries(headers)) {
        if (key.toLowerCase() === "connection") continue;
        for (const one of [value].flat()) lines.push(`${key}: ${one}`);
      }
      lines.push("connection: close");
      socket.write(`${lines.join("\r\n")}\r\n\r\n`);
    },
    write: (chunk) => socket.write(chunk),
    end: (chunk) => socket.end(chunk),
    onDrain: (fn) => socket.once("drain", fn),
    onClose: (fn) => socket.once("close", fn),
    offClose: (fn) => socket.off("close", fn),
    destroy: () => socket.destroy(),
  };
}

function deny(sink, status, message) {
  if (sink.closed) return;
  if (sink.sent) return sink.destroy();
  sink.head(status, { "content-type": "text/plain; charset=utf-8", "x-rabbitlock": "denied" });
  sink.end(`RabbitLock: ${message}\n`);
}

const isWebSocketUpgrade = (req) => String(req.headers.upgrade ?? "").toLowerCase() === "websocket";

function looksLikeJson(payload) {
  const text = payload.toString("utf8").trim();
  if (!/^[[{]/.test(text)) return false;
  try {
    JSON.parse(text);
    return true;
  } catch {
    return false;
  }
}

/**
 * Starts the local broker proxy.
 *
 * - CONNECT to a host listed in policy: TLS is terminated with a leaf cert from the local CA,
 *   offering ALPN h2 and http/1.1. Placeholders are swapped for real values only if policy +
 *   approval allow, then the request is re-sent upstream over verified TLS: HTTP/2 if the
 *   upstream negotiates it, else HTTP/1.1. WebSocket upgrades are relayed frame by frame.
 * - CONNECT to any other host: opaque TCP tunnel if egress policy allows the host, else 403.
 *   Such traffic can only ever carry placeholders.
 * - Plain HTTP, including upgrades: forwarded if egress allows, but never injected (no real
 *   secrets in cleartext).
 * - A real value in a response or WebSocket message from an intercepted host is replaced with its
 *   placeholder before the agent sees it.
 *
 * `egress` overrides the policy's egress list (null: any host; []: only the policy's secret hosts).
 */
export async function startProxy({
  policy, placeholders, values, contextFor, approvalGate, receipt, egress = policy.egress, recordEgress = false, approveOutOfPolicy = false,
}) {
  const intercepted = interceptHosts(policy);
  const shouldIntercept = (host) => intercepted.some((pattern) => hostMatches(pattern, host));
  const routing = loadTestRouting();
  const upstreams = createUpstreams(routing);
  const targets = new WeakMap();
  const approvals = new Map();
  const sessions = new Set();
  const upgraded = new Set();
  let closing = false;

  const enabled = (where) => (name) => policy.secrets[name].inject.includes(where);
  const defaultAuthority = ({ protocol, host, port }) =>
    port === (protocol === "https" ? 443 : 80) ? host : `${net.isIPv6(host) ? `[${host}]` : host}:${port}`;
  const newScrubber = (scrubbed) =>
    createScrubber(placeholders, values, (name, count) => scrubbed.set(name, (scrubbed.get(name) ?? 0) + count));
  const total = (counts) => [...counts.values()].reduce((a, b) => a + b, 0);

  async function ask(names, request, signal, extra = {}) {
    const controller = new AbortController();
    const abort = () => controller.abort();
    signal.addEventListener("abort", abort, { once: true });
    const pending = approvalGate(names, request, { signal: controller.signal, ...extra });
    approvals.set(controller, pending);
    try {
      return await pending;
    } finally {
      approvals.delete(controller);
      signal.removeEventListener("abort", abort);
    }
  }

  function blockedForRequest(names, method, path) {
    const pathnameContainsPlaceholder = [...placeholders.values()].some((placeholder) => path.includes(placeholder));
    return names.filter((name) => {
      const rule = policy.secrets[name];
      const pathScoped = rule.requests?.some((request) => request.path !== undefined || request.path_prefix !== undefined);
      return (pathScoped && pathnameContainsPlaceholder) || !secretAllowedForRequest(rule, method, path);
    });
  }

  /**
   * The policy and approval checks shared by every request form (HTTP/1.1, HTTP/2, WebSocket
   * handshake). Returns `{ approvalIds }`, or null after denying the request on `ex.sink`.
   */
  async function authorize(ex, target, names, injected, extra = {}, { readBody: readForApproval = null } = {}) {
    const { protocol, host, port } = target;
    const base = { secrets: names, host, method: ex.method, path: pathWithoutQuery(ex.url), ...extra };
    if (names.length === 0) return {};
    if (protocol !== "https") {
      receipt({ ...base, decision: "blocked_insecure" });
      deny(ex.sink, 403, "secrets are only injected over HTTPS");
      return null;
    }
    const disallowed = names.filter((name) => !secretAllowedForHost(policy.secrets[name], host));
    if (disallowed.length > 0) {
      receipt({ ...base, decision: "blocked_host", blocked: disallowed });
      deny(ex.sink, 403, `${disallowed.join(", ")} is not allowed for host ${host}`);
      return null;
    }
    if (policy.version === 2 && (!ex.authorityOk() || !ex.url.startsWith("/") || ex.url.startsWith("//"))) {
      receipt({ ...base, decision: "blocked_host", blocked: names });
      deny(ex.sink, 403, "request authority must match the HTTPS tunnel");
      return null;
    }
    const blocked = blockedForRequest(names, ex.method, base.path);
    // CI with approvals.out_of_policy: ask: a request blocked only by method/path rules, for
    // secrets that would be injected, is held for a person instead of denied.
    const placeholderInPath = [...placeholders.values()].some((placeholder) => base.path.includes(placeholder));
    const outOfPolicy = approveOutOfPolicy && !placeholderInPath && blocked.every((name) => injected.includes(name)) ? blocked : [];
    if (blocked.length > 0 && !outOfPolicy.length) {
      receipt({ ...base, decision: "blocked_request", blocked });
      deny(ex.sink, 403, `${blocked.join(", ")} is not allowed for this method or path`);
      return null;
    }
    if (closing || ex.sink.closed) {
      deny(ex.sink, 503, "session closed");
      return null;
    }
    let approval = { ok: true };
    if (injected.length > 0) {
      const closed = new AbortController();
      const abort = () => closed.abort();
      ex.sink.onClose(abort);
      try {
        approval = await ask(injected, { host, port, method: ex.method, path: base.path }, closed.signal, {
          // The body, read on demand, binds an approval to the exact request.
          ...(readForApproval && { body: readForApproval }),
          ...(outOfPolicy.length && { outOfPolicy }),
        });
      } finally {
        ex.sink.offClose(abort);
      }
    }
    if (ex.sink.closed || closing) return null;
    if (!approval.ok) {
      deny(ex.sink, 403, `use of ${approval.secret} was not approved`);
      return null;
    }
    return { approvalIds: approval.approvalIds };
  }

  /** Sends an upstream response to the agent, scrubbing real values, and receipts it. */
  function relayResponse(ex, up, { where, secrets, passthrough, approvalIds, scrubbed, upstream, locations }) {
    const { sink } = ex;
    const scrubber = newScrubber(scrubbed);
    const encoding = up.headers["content-encoding"];
    const scrub = scrubber.active && (!encoding || encoding === "identity");
    const responseHeaders = {};
    for (const [key, value] of Object.entries(stripHopByHop(up.headers))) {
      if (scrub && key.toLowerCase() === "content-length") continue;
      responseHeaders[key] = !scrub ? value
        : Array.isArray(value) ? value.map((v) => scrubber.text(v)) : typeof value === "string" ? scrubber.text(value) : value;
    }
    if (secrets.length > 0) {
      receipt({ ...where, secrets, decision: "injected", status: up.status, approvalIds, ...(locations && { inject: locations }), ...(passthrough.length && { passthrough }) });
    }
    // HTTP/2 trailers (gRPC status, for one) pass through to HTTP/2 agents, scrubbed.
    const trailers = sink.trailers && up.trailers && !up.endAfterHeaders
      ? () => Object.fromEntries(Object.entries(up.trailers() ?? {})
        .map(([key, value]) => [key, scrub && typeof value === "string" ? scrubber.text(value) : value]))
      : undefined;
    if (!sink.closed) sink.head(up.status ?? 502, responseHeaders, { trailers });
    if (sink.closed) {
      upstream.destroy();
      return;
    }
    let ended = false;
    sink.onClose(() => {
      if (!ended) upstream.destroy();
    });
    up.body.on("data", (chunk) => {
      const out = scrub ? scrubber.write(chunk) : chunk;
      if (out.length && sink.write(out) === false) {
        up.body.pause();
        sink.onDrain(() => up.body.resume());
      }
    });
    up.body.on("end", () => {
      ended = true;
      sink.end(scrub ? scrubber.end() : undefined);
      if (scrubbed.size > 0) {
        receipt({ ...where, secrets: [...scrubbed.keys()], decision: "scrubbed_response", status: up.status, count: total(scrubbed) });
      }
    });
    up.body.on("error", () => sink.destroy());
  }

  async function forward(ex, target, { url, headers, secrets, passthrough, body, approvalIds, locations }) {
    const { host } = target;
    const where = { host, method: ex.method, path: pathWithoutQuery(ex.url) };
    const scrubbed = new Map();
    const outgoing = stripHopByHop(headers);
    // `te: trailers` is kept for HTTP/2 upstreams (gRPC servers use it to detect proxies that drop trailers).
    if (String(headers.te ?? "").trim().toLowerCase() === "trailers") outgoing.te = "trailers";
    // Ask for an uncompressed response so a real value echoed back can be found and replaced.
    if (newScrubber(scrubbed).active) {
      for (const key of Object.keys(outgoing)) if (key.toLowerCase() === "accept-encoding") delete outgoing[key];
      outgoing["accept-encoding"] = "identity";
    }
    let failed = false;
    const fail = (err) => {
      if (failed) return;
      failed = true;
      if (secrets.length > 0) {
        receipt({ ...where, secrets, decision: "upstream_error", error: err.code ?? "error", approvalIds });
      }
      deny(ex.sink, 502, `upstream ${host} failed (${err.code ?? err.message})`);
    };
    let upstream;
    try {
      upstream = await upstreams.request(
        target,
        { method: ex.method, path: url, authority: ex.authority ?? defaultAuthority(target), headers: outgoing },
        (up) => relayResponse(ex, up, { where, secrets, passthrough, approvalIds, scrubbed, upstream, locations }),
      );
    } catch (err) {
      return fail(err);
    }
    upstream.on("error", fail);
    if (ex.sink.closed) return upstream.destroy();
    if (!body) {
      ex.body.pipe(upstream);
    } else if (body.complete) {
      upstream.end(Buffer.concat(body.chunks));
    } else {
      for (const chunk of body.chunks) upstream.write(chunk);
      ex.body.pipe(upstream);
      ex.body.resume();
    }
  }

  /**
   * One request from the agent over HTTP/1.1 or HTTP/2:
   * `{ method, url, headers, authority, authorityOk(), body, sink }`.
   */
  async function handle(ex, target) {
    const { header, url } = detectLocations({ url: ex.url, headers: ex.headers }, placeholders);
    const names = new Set([...header, ...url]);

    // Bodies are only buffered for formats we can rewrite safely and when not compressed.
    const kind = bodyKind(ex.headers["content-type"]);
    const encoded = ex.headers["content-encoding"] && ex.headers["content-encoding"] !== "identity";
    let body = null;
    let bodyNames = new Set();
    if (kind && !encoded && ex.method !== "GET" && ex.method !== "HEAD") {
      body = await readBody(ex.body, MAX_BODY_BYTES);
      if (body.complete) {
        bodyNames = detectInText(Buffer.concat(body.chunks).toString("utf8"), placeholders);
        for (const name of bodyNames) names.add(name);
      }
    }
    // Placeholders are swapped only where each secret's policy allows (headers by default). A
    // placeholder anywhere else is forwarded as is: echoing it into a PR comment publishes nothing.
    const inject = {
      header: [...header].filter(enabled("header")),
      url: [...url].filter(enabled("url")),
      body: [...bodyNames].filter(enabled("body")),
    };
    const injected = [...new Set([...inject.header, ...inject.url, ...inject.body])];
    const passthrough = [...names].filter((name) => !injected.includes(name));
    const readForApproval = async () => {
      body ??= await readBody(ex.body, MAX_BODY_BYTES);
      return body.complete ? Buffer.concat(body.chunks) : null;
    };
    const verdict = await authorize(ex, target, [...names], injected, {}, { readBody: readForApproval });
    if (!verdict) return;

    const swapped = injected.length > 0
      ? substituteSecrets({ url: ex.url, headers: ex.headers }, inject.header, placeholders, values, inject.url)
      : { url: ex.url, headers: ex.headers };

    if (body?.complete && inject.body.length > 0) {
      const rewritten = Buffer.from(
        substituteBody(Buffer.concat(body.chunks).toString("utf8"), kind, inject.body, placeholders, values),
        "utf8",
      );
      body = { chunks: [rewritten], complete: true };
      swapped.headers = { ...swapped.headers, "content-length": String(rewritten.length) };
    } else if (body?.complete) {
      swapped.headers = { ...swapped.headers, "content-length": String(Buffer.concat(body.chunks).length) };
    }

    const locations = Object.fromEntries(injected.map((name) => [name, INJECT_LOCATIONS.filter((where) => inject[where].includes(name))]));
    await forward(ex, target, { url: swapped.url, headers: swapped.headers, secrets: injected, passthrough, body, approvalIds: verdict.approvalIds, locations });
  }

  /**
   * A WebSocket handshake (HTTP/1.1 Upgrade). It gets the same checks and substitution as a GET;
   * the extension offer is removed so frames stay uncompressed. After a 101 every frame is
   * relayed: agent messages get placeholders swapped where `inject` includes `body` (after the same
   * host, path and approval checks), upstream messages are scrubbed.
   */
  async function websocket(req, socket, head, target) {
    const { protocol, host, port } = target;
    const sink = socketSink(socket);
    const path = pathWithoutQuery(req.url);
    const where = { host, method: "GET", path, websocket: true };
    if (req.method !== "GET") return deny(sink, 400, "a WebSocket handshake must be a GET");

    const { header, url } = detectLocations({ url: req.url, headers: req.headers }, placeholders);
    const names = [...new Set([...header, ...url])];
    const inject = { header: [...header].filter(enabled("header")), url: [...url].filter(enabled("url")) };
    const injected = [...new Set([...inject.header, ...inject.url])];
    const passthrough = names.filter((name) => !injected.includes(name));
    const ex = { method: "GET", url: req.url, headers: req.headers, sink, authorityOk: () => hasMatchingAuthority(req, host, port) };
    const verdict = await authorize(ex, target, names, injected, { websocket: true });
    if (!verdict) return;
    const swapped = injected.length > 0
      ? substituteSecrets({ url: req.url, headers: req.headers }, inject.header, placeholders, values, inject.url)
      : { url: req.url, headers: req.headers };

    const headers = stripHopByHop(swapped.headers);
    for (const key of Object.keys(headers)) if (key.toLowerCase() === "sec-websocket-extensions") delete headers[key];
    headers.connection = "Upgrade";
    headers.upgrade = req.headers.upgrade;

    const scrubbed = new Map();
    const route = routing.routes.get(host);
    const upstream = (protocol === "https" ? https : http).request({
      host: route?.host ?? host,
      port: route?.port ?? port,
      method: "GET",
      path: swapped.url,
      headers,
      ...(protocol === "https" && { servername: net.isIP(host) ? undefined : host, ca: routing.ca }),
      agent: false,
    });
    const fail = (error) => {
      if (injected.length > 0) receipt({ ...where, secrets: injected, decision: "upstream_error", error, approvalIds: verdict.approvalIds });
      deny(sink, 502, `upstream ${host} failed (${error})`);
    };
    upstream.on("error", (err) => fail(err.code ?? err.message));
    socket.once("close", () => upstream.destroy());
    upstream.on("response", (upRes) => {
      // Upgrade refused: relay the response like any other.
      relayResponse(ex, { status: upRes.statusCode, headers: upRes.headers, body: upRes }, {
        where, secrets: injected, passthrough, approvalIds: verdict.approvalIds, scrubbed, upstream,
      });
    });
    upstream.on("upgrade", (upRes, upSocket, upHead) => {
      upSocket.on("error", noop);
      if (upRes.headers["sec-websocket-extensions"] || !isWebSocketUpgrade(upRes)) {
        upSocket.destroy();
        return fail("unsupported_upgrade");
      }
      if (socket.destroyed || closing) return upSocket.destroy();
      const scrubber = newScrubber(scrubbed);
      const lines = ["HTTP/1.1 101 Switching Protocols"];
      for (let i = 0; i < upRes.rawHeaders.length; i += 2) {
        lines.push(`${upRes.rawHeaders[i]}: ${scrubber.active ? scrubber.text(upRes.rawHeaders[i + 1]) : upRes.rawHeaders[i + 1]}`);
      }
      socket.write(`${lines.join("\r\n")}\r\n\r\n`);
      receipt({ ...where, secrets: injected, decision: "websocket_open", status: 101, approvalIds: verdict.approvalIds, ...(passthrough.length && { passthrough }) });

      const frameInjected = new Map();
      const connection = new AbortController();
      const live = { client: socket, server: upSocket };
      upgraded.add(live);
      relayWebSocket({
        client: socket,
        server: upSocket,
        clientHead: head,
        serverHead: upHead,
        maxMessage: MAX_BODY_BYTES,
        scrubber: () => newScrubber(scrubbed),
        onClientMessage: (message) => websocketMessage(message, { target, path, signal: connection.signal, frameInjected }),
        onEnd(stats) {
          upgraded.delete(live);
          connection.abort();
          const used = [...new Set([...injected, ...frameInjected.keys()])];
          receipt({
            ...where,
            secrets: [...new Set([...used, ...scrubbed.keys()])],
            decision: "websocket_close",
            injected: used,
            injectedMessages: total(frameInjected),
            scrubbed: [...scrubbed.keys()],
            count: total(scrubbed),
            ...stats,
          });
        },
      });
    });
    upstream.end();
  }

  /** One reassembled agent message: the handshake's host, method (GET) and path rules apply. */
  async function websocketMessage({ opcode, payload }, { target, path, signal, frameInjected }) {
    const { protocol, host, port } = target;
    const text = payload.toString("latin1");
    const names = [...placeholders].filter(([, placeholder]) => text.includes(placeholder)).map(([name]) => name);
    if (names.length === 0) return { payload };
    const base = { secrets: names, host, method: "GET", path, websocket: true };
    if (protocol !== "https") {
      receipt({ ...base, decision: "blocked_insecure" });
      return { fail: [1008, "secrets are only injected over HTTPS"] };
    }
    const disallowed = names.filter((name) => !secretAllowedForHost(policy.secrets[name], host));
    if (disallowed.length > 0) {
      receipt({ ...base, decision: "blocked_host", blocked: disallowed });
      return { fail: [1008, `${disallowed.join(", ")} is not allowed for host ${host}`] };
    }
    const blocked = blockedForRequest(names, "GET", path);
    if (blocked.length > 0) {
      receipt({ ...base, decision: "blocked_request", blocked });
      return { fail: [1008, `${blocked.join(", ")} is not allowed for this path`] };
    }
    const injectable = names.filter(enabled("body"));
    if (injectable.length === 0) return { payload };
    if (closing) return { fail: [1001, "session closed"] };
    const approval = await ask(injectable, { host, port, method: "GET", path }, signal);
    if (!approval.ok) return { fail: [1008, `use of ${approval.secret} was not approved`] };
    const first = injectable.filter((name) => !frameInjected.has(name));
    for (const name of injectable) frameInjected.set(name, (frameInjected.get(name) ?? 0) + 1);
    if (first.length > 0) {
      // The first message carrying each secret is receipted; websocket_close has the totals.
      receipt({ ...base, secrets: first, decision: "injected", approvalIds: approval.approvalIds });
    }
    const kind = opcode === 1 && looksLikeJson(payload) ? "json" : "text";
    return { payload: substituteBytes(payload, kind, injectable, placeholders, values) };
  }

  /** A plain-HTTP upgrade to something other than WebSocket: relayed opaquely, like a CONNECT tunnel. */
  function tunnelUpgrade(req, socket, head, { host, port }) {
    const route = routing.routes.get(host);
    const upstream = net.connect(route?.port ?? port, route?.host ?? host, () => {
      const lines = [`${req.method} ${req.url} HTTP/1.1`];
      for (let i = 0; i < req.rawHeaders.length; i += 2) {
        if (/^proxy-/i.test(req.rawHeaders[i])) continue;
        lines.push(`${req.rawHeaders[i]}: ${req.rawHeaders[i + 1]}`);
      }
      upstream.write(`${lines.join("\r\n")}\r\n\r\n`);
      if (head?.length) upstream.write(head);
      upstream.pipe(socket);
      socket.pipe(upstream);
      socket.resume();
    });
    upstream.on("error", () => socket.end("HTTP/1.1 502 Bad Gateway\r\nconnection: close\r\n\r\n"));
    socket.on("close", () => upstream.destroy());
  }

  function http2Session(tlsSocket) {
    if (http2.performServerHandshake) return http2.performServerHandshake(tlsSocket);
    let created;
    const server = http2.createServer();
    server.once("session", (session) => { created = session; });
    server.emit("connection", tlsSocket);
    return created;
  }

  function serveHttp2(tlsSocket, target) {
    const session = http2Session(tlsSocket);
    sessions.add(session);
    session.on("error", noop);
    session.once("close", () => sessions.delete(session));
    session.on("stream", (stream, headers, _flags, rawHeaders) => {
      stream.on("error", noop);
      const sink = h2Sink(stream);
      const method = headers[":method"];
      if (method === "CONNECT") return deny(sink, 405, "CONNECT is not supported over HTTP/2");
      const ex = {
        method,
        url: headers[":path"] ?? "",
        headers: fromH2Headers(headers),
        authority: headers[":authority"] ?? headers.host,
        authorityOk: () => h2AuthorityMatches(headers, rawHeaders, target.host, target.port),
        body: stream,
        sink,
      };
      handle(ex, target).catch((err) => deny(sink, 500, err.message));
    });
  }

  // HTTP/1.1 requests arriving inside intercepted TLS tunnels.
  const mitm = http.createServer((req, res) => {
    const sink = h1Sink(res);
    const target = targets.get(req.socket);
    if (!target) return deny(sink, 500, "lost tunnel target");
    const ex = {
      method: req.method, url: req.url, headers: req.headers, authority: req.headers.host,
      authorityOk: () => hasMatchingAuthority(req, target.host, target.port), body: req, sink,
    };
    handle(ex, target).catch((err) => deny(sink, 500, err.message));
  });
  mitm.on("upgrade", (req, socket, head) => {
    socket.pause();
    socket.on("error", () => socket.destroy());
    const sink = socketSink(socket);
    const target = targets.get(socket);
    if (!target) return socket.destroy();
    if (!isWebSocketUpgrade(req)) return deny(sink, 501, "only WebSocket upgrades are supported");
    websocket(req, socket, head, target).catch((err) => deny(sink, 500, err.message));
  });

  // Plain-HTTP proxy requests (absolute-form URLs).
  function plainTarget(req, sink) {
    let parsed;
    try {
      parsed = new URL(req.url);
    } catch {
      deny(sink, 400, "expected an absolute URL (this is a proxy)");
      return null;
    }
    const { host, port } = parseHostPort(parsed.host, 80);
    if (!egressAllowed(policy, host, egress)) {
      receipt({ decision: "blocked_egress", host, port, method: req.method, path: parsed.pathname });
      deny(sink, 403, `egress to ${host} is not allowed by policy`);
      return null;
    }
    if (recordEgress) receipt({ decision: "allowed_egress", host, port, method: req.method, path: parsed.pathname });
    req.url = `${parsed.pathname}${parsed.search}`;
    return { protocol: "http", host, port };
  }
  const server = http.createServer((req, res) => {
    const sink = h1Sink(res);
    const target = plainTarget(req, sink);
    if (!target) return;
    const ex = {
      method: req.method, url: req.url, headers: req.headers, authority: req.headers.host,
      authorityOk: () => hasMatchingAuthority(req, target.host, target.port), body: req, sink,
    };
    handle(ex, target).catch((err) => deny(sink, 500, err.message));
  });
  server.on("upgrade", (req, socket, head) => {
    socket.pause();
    socket.on("error", () => socket.destroy());
    const sink = socketSink(socket);
    const target = plainTarget(req, sink);
    if (!target) return;
    if (isWebSocketUpgrade(req)) {
      websocket(req, socket, head, target).catch((err) => deny(sink, 500, err.message));
      return;
    }
    const { header, url } = detectLocations({ url: req.url, headers: req.headers }, placeholders);
    const names = [...new Set([...header, ...url])];
    if (names.length > 0) {
      receipt({ secrets: names, host: target.host, method: req.method, path: pathWithoutQuery(req.url), decision: "blocked_insecure" });
      return deny(sink, 403, "secrets are only injected over HTTPS");
    }
    tunnelUpgrade(req, socket, head, target);
  });

  server.on("connect", (req, clientSocket, head) => {
    const { host, port } = parseHostPort(req.url, 443);
    clientSocket.on("error", () => clientSocket.destroy());
    if (recordEgress && egressAllowed(policy, host, egress)) receipt({ decision: "allowed_egress", host, port, method: "CONNECT" });

    if (shouldIntercept(host)) {
      clientSocket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      if (head?.length) clientSocket.unshift(head);
      const tlsSocket = new tls.TLSSocket(clientSocket, {
        isServer: true,
        secureContext: contextFor(host),
        ALPNProtocols: ["h2", "http/1.1"],
      });
      tlsSocket.on("error", () => tlsSocket.destroy());
      const target = { protocol: "https", host, port };
      tlsSocket.once("secure", () => {
        if (closing) return tlsSocket.destroy();
        // What tls.Server does on 'secureConnection'; node:http2 waits for it before reading.
        tlsSocket.secureConnecting = false;
        if (tlsSocket.alpnProtocol === "h2") return serveHttp2(tlsSocket, target);
        targets.set(tlsSocket, target);
        mitm.emit("connection", tlsSocket);
      });
      return;
    }

    if (!egressAllowed(policy, host, egress)) {
      receipt({ decision: "blocked_egress", host, port, method: "CONNECT" });
      clientSocket.end("HTTP/1.1 403 Forbidden\r\nx-rabbitlock: denied\r\ncontent-length: 0\r\n\r\n");
      return;
    }
    const route = routing.routes.get(host);
    const upstream = net.connect(route?.port ?? port, route?.host ?? host, () => {
      clientSocket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      if (head?.length) upstream.write(head);
      upstream.pipe(clientSocket);
      clientSocket.pipe(upstream);
    });
    upstream.on("error", () => {
      clientSocket.end("HTTP/1.1 502 Bad Gateway\r\n\r\n");
    });
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();

  return {
    url: `http://127.0.0.1:${port}`,
    close: async () => {
      closing = true;
      for (const controller of approvals.keys()) controller.abort();
      await Promise.allSettled(approvals.values());
      for (const session of sessions) session.destroy();
      for (const { client, server: up } of upgraded) {
        client.destroy();
        up.destroy();
      }
      upstreams.close();
      await new Promise((resolve) => {
        server.closeAllConnections?.();
        mitm.closeAllConnections?.();
        server.close(() => resolve());
      });
    },
  };
}
