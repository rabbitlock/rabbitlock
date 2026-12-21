import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import tls from "node:tls";

import { bodyKind, createScrubber, detectInText, detectLocations, substituteBody, substituteSecrets } from "./placeholders.mjs";
import { INJECT_LOCATIONS, egressAllowed, hostMatches, interceptHosts, secretAllowedForHost, secretAllowedForRequest } from "./policy.mjs";

const HOP_BY_HOP = new Set([
  "connection",
  "proxy-connection",
  "keep-alive",
  "proxy-authorization",
  "proxy-authenticate",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
]);

function stripHopByHop(headers) {
  const out = {};
  for (const [key, value] of Object.entries(headers)) {
    if (!HOP_BY_HOP.has(key.toLowerCase())) {
      out[key] = value;
    }
  }
  return out;
}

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

function hasMatchingAuthority(req, host, port) {
  const authority = req.headers.host;
  if (!authority || !/^[a-z0-9.-]+(?::[0-9]+)?$/i.test(authority)) return false;
  const headers = req.rawHeaders.filter((_, i) => i % 2 === 0);
  if (headers.filter((name) => name.toLowerCase() === "host").length !== 1) return false;
  const target = parseHostPort(authority, 443);
  return target.host === host && target.port === port;
}

function deny(res, status, message) {
  if (!res.headersSent) {
    res.writeHead(status, { "content-type": "text/plain; charset=utf-8", "x-rabbitlock": "denied" });
  }
  res.end(`RabbitLock: ${message}\n`);
}

/**
 * Starts the local broker proxy.
 *
 * - CONNECT to a host listed in policy: TLS is terminated with a leaf cert from the local CA,
 *   placeholders are swapped for real values only if policy + approval allow, then the request
 *   is re-sent upstream over verified TLS.
 * - CONNECT to any other host: opaque TCP tunnel if egress policy allows the host, else 403.
 *   Such traffic can only ever carry placeholders.
 * - Plain HTTP: forwarded if egress allows, but never injected (no real secrets in cleartext).
 * - A real value in a response from an intercepted host is replaced with its placeholder before
 *   the agent sees it.
 *
 * `egress` overrides the policy's egress list (null: any host; []: only the policy's secret hosts).
 * `recordEgress` also receipts every connection that is let through (`allowed_egress`), as audit mode needs.
 * `approveOutOfPolicy` (CI): a request that a secret's method/path rules block on one of its hosts
 * is held and sent to `approvalGate` with `outOfPolicy` instead of being denied outright.
 */
export async function startProxy({ policy, placeholders, values, contextFor, approvalGate, receipt, egress = policy.egress, recordEgress = false, approveOutOfPolicy = false }) {
  const intercepted = interceptHosts(policy);
  const shouldIntercept = (host) => intercepted.some((pattern) => hostMatches(pattern, host));
  const routing = loadTestRouting();
  const targets = new WeakMap();
  const approvals = new Map();
  let closing = false;

  function forward(req, res, { protocol, host, port, url, headers, secrets, passthrough, body, approvalIds, locations }) {
    const route = routing.routes.get(host);
    const transport = protocol === "https" ? https : http;
    const where = { host, method: req.method, path: pathWithoutQuery(req.url) };
    const scrubbed = new Map();
    const scrubber = createScrubber(placeholders, values, (name, count) => scrubbed.set(name, (scrubbed.get(name) ?? 0) + count));
    const outgoing = stripHopByHop(headers);
    // Ask for an uncompressed response so a real value echoed back can be found and replaced.
    if (scrubber.active) {
      for (const key of Object.keys(outgoing)) if (key.toLowerCase() === "accept-encoding") delete outgoing[key];
      outgoing["accept-encoding"] = "identity";
    }
    const upstream = transport.request(
      {
        host: route?.host ?? host,
        port: route?.port ?? port,
        method: req.method,
        path: url,
        headers: outgoing,
        servername: protocol === "https" && !net.isIP(host) ? host : undefined,
        ca: protocol === "https" ? routing.ca : undefined,
        agent: false,
      },
      (upRes) => {
        const encoding = upRes.headers["content-encoding"];
        const scrub = scrubber.active && (!encoding || encoding === "identity");
        const responseHeaders = {};
        for (const [key, value] of Object.entries(stripHopByHop(upRes.headers))) {
          if (scrub && key.toLowerCase() === "content-length") continue;
          responseHeaders[key] = !scrub ? value
            : Array.isArray(value) ? value.map((v) => scrubber.text(v)) : typeof value === "string" ? scrubber.text(value) : value;
        }
        res.writeHead(upRes.statusCode ?? 502, responseHeaders);
        if (secrets.length > 0) {
          receipt({ ...where, secrets, decision: "injected", status: upRes.statusCode, approvalIds, inject: locations, ...(passthrough.length && { passthrough }) });
        }
        if (!scrub) {
          upRes.pipe(res);
          return;
        }
        upRes.on("data", (chunk) => {
          const out = scrubber.write(chunk);
          if (out.length && !res.write(out)) {
            upRes.pause();
            res.once("drain", () => upRes.resume());
          }
        });
        upRes.on("end", () => {
          res.end(scrubber.end());
          if (scrubbed.size > 0) {
            receipt({ ...where, secrets: [...scrubbed.keys()], decision: "scrubbed_response", status: upRes.statusCode, count: [...scrubbed.values()].reduce((a, b) => a + b, 0) });
          }
        });
        upRes.on("error", () => res.destroy());
      },
    );
    upstream.on("error", (err) => {
      if (secrets.length > 0) {
        receipt({ secrets, host, method: req.method, path: pathWithoutQuery(req.url), decision: "upstream_error", error: err.code ?? "error", approvalIds });
      }
      deny(res, 502, `upstream ${host} failed (${err.code ?? err.message})`);
    });
    if (!body) {
      req.pipe(upstream);
    } else if (body.complete) {
      upstream.end(Buffer.concat(body.chunks));
    } else {
      for (const chunk of body.chunks) upstream.write(chunk);
      req.pipe(upstream);
      req.resume();
    }
  }

  async function handle(req, res, target) {
    const { header, url } = detectLocations({ url: req.url, headers: req.headers }, placeholders);
    const names = new Set([...header, ...url]);

    // Bodies are only buffered for formats we can rewrite safely and when not compressed.
    const kind = bodyKind(req.headers["content-type"]);
    const encoded = req.headers["content-encoding"] && req.headers["content-encoding"] !== "identity";
    let body = null;
    let bodyNames = new Set();
    if (kind && !encoded && req.method !== "GET" && req.method !== "HEAD") {
      body = await readBody(req, MAX_BODY_BYTES);
      if (body.complete) {
        bodyNames = detectInText(Buffer.concat(body.chunks).toString("utf8"), placeholders);
        for (const name of bodyNames) names.add(name);
      }
    }
    // Placeholders are swapped only where each secret's policy allows (headers by default). A
    // placeholder anywhere else is forwarded as is: echoing it into a PR comment publishes nothing.
    const enabled = (where) => (name) => policy.secrets[name].inject.includes(where);
    const inject = {
      header: [...header].filter(enabled("header")),
      url: [...url].filter(enabled("url")),
      body: [...bodyNames].filter(enabled("body")),
    };
    return decide(req, res, target, [...names], body, kind, inject);
  }

  async function decide(req, res, target, names, body, kind, inject) {
    const injected = [...new Set([...inject.header, ...inject.url, ...inject.body])];
    const passthrough = names.filter((name) => !injected.includes(name));
    const { protocol, host, port } = target;
    const base = { secrets: names, host, method: req.method, path: pathWithoutQuery(req.url) };
    let approvalIds;

    if (names.length > 0) {
      if (protocol !== "https") {
        receipt({ ...base, decision: "blocked_insecure" });
        return deny(res, 403, "secrets are only injected over HTTPS");
      }
      const disallowed = names.filter((name) => !secretAllowedForHost(policy.secrets[name], host));
      if (disallowed.length > 0) {
        receipt({ ...base, decision: "blocked_host", blocked: disallowed });
        return deny(res, 403, `${disallowed.join(", ")} is not allowed for host ${host}`);
      }
      if (policy.version === 2 && (!hasMatchingAuthority(req, host, port) || !req.url.startsWith("/") || req.url.startsWith("//"))) {
        receipt({ ...base, decision: "blocked_host", blocked: names });
        return deny(res, 403, "request authority must match the HTTPS tunnel");
      }
      const pathnameContainsPlaceholder = [...placeholders.values()].some((placeholder) => base.path.includes(placeholder));
      const blocked = names.filter((name) => {
        const rule = policy.secrets[name];
        const pathScoped = rule.requests?.some((request) => request.path !== undefined || request.path_prefix !== undefined);
        return (pathScoped && pathnameContainsPlaceholder) || !secretAllowedForRequest(rule, req.method, base.path);
      });
      const outOfPolicy = approveOutOfPolicy && !pathnameContainsPlaceholder && blocked.every((name) => injected.includes(name)) ? blocked : [];
      if (blocked.length > 0 && !outOfPolicy.length) {
        receipt({ ...base, decision: "blocked_request", blocked });
        return deny(res, 403, `${blocked.join(", ")} is not allowed for this method or path`);
      }
      const controller = new AbortController();
      const abort = () => controller.abort();
      if (closing || res.destroyed) return deny(res, 503, "session closed");
      res.once("close", abort);
      // The body, read on demand, binds an approval to the exact request.
      const readForApproval = async () => {
        body ??= await readBody(req, MAX_BODY_BYTES);
        return body.complete ? Buffer.concat(body.chunks) : null;
      };
      const pending = injected.length === 0 ? Promise.resolve({ ok: true })
        : approvalGate(injected, { host, port, method: req.method, path: base.path }, {
          signal: controller.signal, body: readForApproval, ...(outOfPolicy.length && { outOfPolicy }),
        });
      approvals.set(controller, pending);
      let approval;
      try {
        approval = await pending;
      } finally {
        approvals.delete(controller);
        res.off("close", abort);
      }
      if (res.destroyed || closing) return;
      if (!approval.ok) {
        return deny(res, 403, `use of ${approval.secret} was not approved`);
      }
      approvalIds = approval.approvalIds;
    }

    const swapped = injected.length > 0
      ? substituteSecrets({ url: req.url, headers: req.headers }, inject.header, placeholders, values, inject.url)
      : { url: req.url, headers: req.headers };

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
    forward(req, res, { protocol, host, port, url: swapped.url, headers: swapped.headers, secrets: injected, passthrough, body, approvalIds, locations });
  }

  // Requests arriving inside intercepted TLS tunnels.
  const mitm = http.createServer((req, res) => {
    const target = targets.get(req.socket);
    if (!target) return deny(res, 500, "lost tunnel target");
    handle(req, res, target).catch((err) => deny(res, 500, err.message));
  });

  // Plain-HTTP proxy requests (absolute-form URLs).
  const server = http.createServer((req, res) => {
    let parsed;
    try {
      parsed = new URL(req.url);
    } catch {
      return deny(res, 400, "expected an absolute URL (this is a proxy)");
    }
    const { host, port } = parseHostPort(parsed.host, 80);
    const path = `${parsed.pathname}${parsed.search}`;
    if (!egressAllowed(policy, host, egress)) {
      receipt({ decision: "blocked_egress", host, port, method: req.method, path: parsed.pathname });
      return deny(res, 403, `egress to ${host} is not allowed by policy`);
    }
    if (recordEgress) receipt({ decision: "allowed_egress", host, port, method: req.method, path: parsed.pathname });
    req.url = path;
    handle(req, res, { protocol: "http", host, port }).catch((err) => deny(res, 500, err.message));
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
        ALPNProtocols: ["http/1.1"],
      });
      tlsSocket.on("error", () => tlsSocket.destroy());
      targets.set(tlsSocket, { protocol: "https", host, port });
      mitm.emit("connection", tlsSocket);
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
      await new Promise((resolve) => {
        server.closeAllConnections?.();
        mitm.closeAllConnections?.();
        server.close(() => resolve());
      });
    },
  };
}
