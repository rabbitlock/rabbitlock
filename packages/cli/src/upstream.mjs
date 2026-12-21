import http from "node:http";
import http2 from "node:http2";
import https from "node:https";
import net from "node:net";
import tls from "node:tls";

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

/** Connection-specific header fields, which HTTP/2 forbids (RFC 9113 section 8.2.2). */
const H2_FORBIDDEN = new Set(["connection", "proxy-connection", "keep-alive", "transfer-encoding", "upgrade", "http2-settings", "host"]);

/** Drops hop-by-hop headers, including any the Connection header names. */
export function stripHopByHop(headers) {
  const listed = new Set();
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() !== "connection") continue;
    for (const token of [value].flat().join(",").split(",")) listed.add(token.trim().toLowerCase());
  }
  const out = {};
  for (const [key, value] of Object.entries(headers)) {
    const name = key.toLowerCase();
    if (!HOP_BY_HOP.has(name) && !listed.has(name)) out[key] = value;
  }
  return out;
}

/** Headers safe to send in an HTTP/2 HEADERS frame: lowercase, no pseudo or connection-specific fields. */
export function toH2Headers(headers) {
  const out = {};
  for (const [key, value] of Object.entries(headers)) {
    const name = key.toLowerCase();
    if (value === undefined || name.startsWith(":") || H2_FORBIDDEN.has(name)) continue;
    if (name === "te" && String(value).trim().toLowerCase() !== "trailers") continue;
    out[name] = value;
  }
  return out;
}

/** An HTTP/2 header block without its pseudo-headers. */
export function fromH2Headers(headers) {
  const out = {};
  for (const [key, value] of Object.entries(headers)) {
    if (!key.startsWith(":")) out[key] = value;
  }
  return out;
}

const noop = () => {};

/**
 * Upstream connections for forwarded requests. Over TLS the first request to a host offers ALPN
 * `h2` and `http/1.1`: a host that picks h2 gets one shared HTTP/2 session (reused until it closes
 * or sends GOAWAY); a host that picks HTTP/1.1, or nothing, gets a fresh HTTPS/1.1 connection per
 * request, as before. Plain HTTP is always HTTP/1.1.
 *
 * `routes` and `ca` are the test-only routing overrides; TLS identity is always checked against
 * the original host name.
 */
export function createUpstreams({ routes, ca }) {
  const h1Only = new Set();
  const sessions = new Map();
  const probes = new Map();
  let closed = false;

  const address = (host, port) => {
    const route = routes.get(host);
    return { host: route?.host ?? host, port: route?.port ?? port };
  };
  const servername = (host) => (net.isIP(host) ? undefined : host);

  function connectTls(host, port) {
    const to = address(host, port);
    return new Promise((resolve, reject) => {
      const socket = tls.connect({ ...to, servername: servername(host), ca, ALPNProtocols: ["h2", "http/1.1"] });
      socket.once("secureConnect", () => {
        socket.off("error", reject);
        resolve(socket);
      });
      socket.once("error", reject);
    });
  }

  async function probe(key, host, port) {
    const socket = await connectTls(host, port);
    if (socket.alpnProtocol !== "h2") {
      h1Only.add(key);
      return { socket };
    }
    const session = http2.connect(`https://${host}:${port}`, { createConnection: () => socket, settings: { enablePush: false } });
    const forget = () => {
      if (sessions.get(key) === session) sessions.delete(key);
    };
    session.on("error", noop);
    session.on("goaway", forget);
    session.on("close", forget);
    sessions.set(key, session);
    if (closed) session.destroy();
    return { session };
  }

  /** `{ session }` for HTTP/2, `{ socket }` for a fresh HTTP/1.1 TLS socket, `{}` for a new HTTPS/1.1 request. */
  async function connection(host, port) {
    const key = `${host}:${port}`;
    for (let attempt = 0; attempt < 3; attempt++) {
      if (h1Only.has(key)) return {};
      const live = sessions.get(key);
      if (live && !live.closed && !live.destroyed) return { session: live };
      const pending = probes.get(key);
      if (pending) {
        await pending.catch(noop);
        continue;
      }
      const started = probe(key, host, port);
      probes.set(key, started);
      try {
        return await started;
      } finally {
        if (probes.get(key) === started) probes.delete(key);
      }
    }
    return {};
  }

  function h1Request(transport, target, { method, path, authority, headers }, onResponse, socket) {
    const to = address(target.host, target.port);
    const outgoing = { ...headers };
    delete outgoing.te;
    if (!Object.keys(outgoing).some((key) => key.toLowerCase() === "host")) outgoing.host = authority;
    const request = transport.request({
      host: to.host,
      port: to.port,
      method,
      path,
      headers: outgoing,
      ...(transport === https && { servername: servername(target.host), ca }),
      ...(socket ? { createConnection: () => socket } : { agent: false }),
    }, (res) => onResponse({ status: res.statusCode, headers: res.headers, body: res, version: "1.1" }));
    return request;
  }

  function h2Request(session, { method, path, authority, headers }, onResponse) {
    const outgoing = toH2Headers(headers);
    delete outgoing.expect;
    const stream = session.request({ ...outgoing, ":method": method, ":path": path, ":authority": authority, ":scheme": "https" });
    stream.once("response", (responseHeaders) => {
      let trailers = null;
      stream.once("trailers", (received) => { trailers = fromH2Headers(received); });
      onResponse({
        status: responseHeaders[":status"],
        headers: fromH2Headers(responseHeaders),
        body: stream,
        version: "2",
        endAfterHeaders: stream.endAfterHeaders,
        trailers: () => trailers,
      });
    });
    return stream;
  }

  return {
    /**
     * Sends one request upstream. Resolves with the writable request (write the body to it; it
     * emits `error`) once a connection exists; rejects if none could be made. `onResponse` gets
     * `{ status, headers, body, version, trailers? }`.
     */
    async request(target, request, onResponse) {
      if (target.protocol !== "https") return h1Request(http, target, request, onResponse);
      for (let attempt = 0; ; attempt++) {
        const conn = await connection(target.host, target.port);
        if (!conn.session) return h1Request(https, target, request, onResponse, conn.socket);
        try {
          return h2Request(conn.session, request, onResponse);
        } catch (err) {
          // The session went away between lookup and use (GOAWAY, close): open a new one once.
          if (sessions.get(`${target.host}:${target.port}`) === conn.session) sessions.delete(`${target.host}:${target.port}`);
          if (attempt > 0) throw err;
        }
      }
    },
    close() {
      closed = true;
      for (const session of sessions.values()) session.destroy();
      sessions.clear();
    },
  };
}
