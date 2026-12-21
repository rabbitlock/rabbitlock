import { setTimeout as sleep } from "node:timers/promises";

/**
 * Client for the RabbitLock cloud API v1 (docs/design/cloud-api.md). It authenticates with the
 * workflow's GitHub Actions OIDC token (audience `rabbitlock`) and holds no customer secret.
 * The OIDC request variables stay in the guard: the agent never gets ACTIONS_* (isForbiddenEnv).
 */

export const DEFAULT_CLOUD_URL = "https://rabbitlock.com/api/v1";
export const OIDC_AUDIENCE = "rabbitlock";
// The request must stay under the 4.5 MB body limit of rabbitlock.com's host, JSON escaping included.
export const MAX_RUN_UPLOAD_BYTES = 4 * 1024 * 1024;
const REQUEST_TIMEOUT_MS = 30000;
const ATTEMPTS = 3;

export class CloudError extends Error {
  constructor(status, code, message) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

function isLoopback(url) {
  return ["127.0.0.1", "[::1]", "localhost"].includes(url.hostname);
}

/** HTTPS, or plain HTTP on loopback (tests and local development). */
export function cloudBaseUrl(env = process.env) {
  const value = env.RABBITLOCK_CLOUD_URL || DEFAULT_CLOUD_URL;
  let url;
  try {
    url = new URL(value);
  } catch {
    throw new Error("RABBITLOCK_CLOUD_URL must be a URL.");
  }
  if ((url.protocol !== "https:" && !(url.protocol === "http:" && isLoopback(url))) || url.username || url.password || url.search || url.hash) {
    throw new Error("RABBITLOCK_CLOUD_URL must be an HTTPS URL without credentials, query or fragment.");
  }
  return url.href.replace(/\/+$/, "");
}

function jwtExpiry(token) {
  try {
    const { exp } = JSON.parse(Buffer.from(token.split(".")[1], "base64url").toString("utf8"));
    return Number.isFinite(exp) ? exp * 1000 : null;
  } catch {
    return null;
  }
}

/** Requests the job's OIDC token for `audience`. Needs `permissions: id-token: write`. */
export async function getOidcToken({ env = process.env, fetch: fetchImpl = globalThis.fetch, audience = OIDC_AUDIENCE } = {}) {
  const requestUrl = env.ACTIONS_ID_TOKEN_REQUEST_URL;
  const requestToken = env.ACTIONS_ID_TOKEN_REQUEST_TOKEN;
  if (!requestUrl || !requestToken) {
    throw new Error("RabbitLock cloud features need the workflow's OIDC token: add `permissions: id-token: write` to the job.");
  }
  const url = new URL(requestUrl);
  url.searchParams.set("audience", audience);
  const response = await fetchImpl(url, {
    headers: { authorization: `bearer ${requestToken}`, accept: "application/json" },
    redirect: "error",
    signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
  });
  const body = await response.json().catch(() => null);
  if (!response.ok || typeof body?.value !== "string" || !body.value) {
    throw new Error(`Could not get the GitHub Actions OIDC token (HTTP ${response.status}).`);
  }
  return body.value;
}

const APPROVAL_ID = /^apr_[A-Za-z0-9_-]{1,128}$/;
const APPROVAL_STATUSES = new Set(["pending", "approved", "denied", "expired"]);

/**
 * fetchOrgPolicy(), mintToken(permissions), createApproval(body), pollApproval(id), uploadRun(run).
 * Errors are CloudError with the server's `error` code when it sent one.
 */
export function createCloudClient({ env = process.env, fetch: fetchImpl = globalThis.fetch } = {}) {
  const baseUrl = cloudBaseUrl(env);
  let cached = null;

  async function oidc() {
    if (cached && (cached.expiresAt === null || cached.expiresAt - Date.now() > 60000)) return cached.token;
    const token = await getOidcToken({ env, fetch: fetchImpl });
    cached = { token, expiresAt: jwtExpiry(token) };
    return token;
  }

  async function call(method, path, body, { retry = method === "GET" } = {}) {
    let lastError;
    for (let attempt = 1; attempt <= (retry ? ATTEMPTS : 1); attempt += 1) {
      if (attempt > 1) await sleep(500 * 2 ** (attempt - 2));
      const token = await oidc();
      let response;
      try {
        response = await fetchImpl(`${baseUrl}${path}`, {
          method,
          headers: {
            authorization: `Bearer ${token}`,
            accept: "application/json",
            ...(body !== undefined && { "content-type": "application/json" }),
          },
          body: body === undefined ? undefined : JSON.stringify(body),
          redirect: "error",
          signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
        });
      } catch (err) {
        lastError = new CloudError(0, "unreachable", `RabbitLock cloud is unreachable (${err.cause?.code ?? err.name ?? "error"}).`);
        continue;
      }
      const data = await response.json().catch(() => null);
      if (response.ok && data && typeof data === "object") return data;
      const code = typeof data?.error === "string" ? data.error : response.ok ? "invalid_response" : `http_${response.status}`;
      const message = typeof data?.message === "string" ? data.message.slice(0, 500) : `HTTP ${response.status}`;
      lastError = new CloudError(response.status, code, `RabbitLock cloud ${method} ${path}: ${code}: ${message}`);
      if (response.status < 500 && response.status !== 429) break;
    }
    throw lastError;
  }

  return {
    baseUrl,

    /** GET /policy: the org policy YAML text (or null), where it came from, and the approval page base URL. */
    async fetchOrgPolicy() {
      const data = await call("GET", "/policy");
      if (data.policy !== null && typeof data.policy !== "string") throw new CloudError(200, "invalid_response", "RabbitLock cloud returned an invalid policy.");
      return { policy: data.policy ?? null, source: typeof data.source === "string" ? data.source : null, approvalUrlBase: data.approval_url_base ?? null };
    },

    /** POST /token: a short-lived installation token for this repository with `permissions` ({ name: read|write }). */
    async mintToken(permissions) {
      const data = await call("POST", "/token", { permissions });
      if (typeof data.token !== "string" || data.token.length < 8 || /\s/.test(data.token) || typeof data.expires_at !== "string") {
        throw new CloudError(200, "invalid_response", "RabbitLock cloud returned an invalid token response.");
      }
      return { token: data.token, expiresAt: data.expires_at, permissions: data.permissions ?? permissions };
    },

    /** POST /approvals: `{ request: { secret, method, host, path, body_sha256 }, reason, expires_in }`. */
    async createApproval(body) {
      const data = await call("POST", "/approvals", body);
      if (!APPROVAL_ID.test(data.id ?? "") || typeof data.url !== "string") {
        throw new CloudError(201, "invalid_response", "RabbitLock cloud returned an invalid approval.");
      }
      const url = new URL(data.url);
      if (url.protocol !== "https:" && !isLoopback(url)) throw new CloudError(201, "invalid_response", "Approval URL must be HTTPS.");
      return { id: data.id, url: url.href, expiresAt: data.expires_at ?? null };
    },

    /** GET /approvals/{id}: status pending|approved|denied|expired, approver, decided_at and the passkey assertion. */
    async pollApproval(id) {
      if (!APPROVAL_ID.test(id)) throw new CloudError(0, "invalid_id", "Invalid approval id.");
      const data = await call("GET", `/approvals/${id}`);
      if (data.id !== id || !APPROVAL_STATUSES.has(data.status)) {
        throw new CloudError(200, "invalid_response", "RabbitLock cloud returned an invalid approval status.");
      }
      const approver = data.approver && typeof data.approver.login === "string"
        ? { login: data.approver.login, id: data.approver.id ?? null }
        : null;
      return { id, status: data.status, approver, decidedAt: data.decided_at ?? null, assertion: data.assertion ?? null };
    },

    /** POST /runs: `{ job, public_key, checkpoint, receipts }`. Returns `{ id, url, verified }`. */
    async uploadRun({ job, publicKey, checkpoint, receipts }) {
      const body = { job, public_key: publicKey, checkpoint, receipts };
      if (Buffer.byteLength(JSON.stringify(body)) > MAX_RUN_UPLOAD_BYTES) {
        throw new CloudError(413, "too_large", "Receipts are larger than the 4 MB upload limit.");
      }
      const data = await call("POST", "/runs", body);
      return { id: data.id ?? null, url: typeof data.url === "string" ? data.url : null, verified: data.verified === true };
    },
  };
}

/** Approval channel `rabbitlock`: a passkey page on rabbitlock.com. */
export function createCloudApprover(client, { log = () => {}, notice = () => {}, pollMs = 3000 } = {}) {
  const denied = (reason, extra = {}) => ({ channel: "rabbitlock", result: "deny", reason, ...extra });
  return async ({ secret, method, host, path, bodySha256, reason }, { signal, deadline }) => {
    let created;
    try {
      created = await client.createApproval({
        request: { secret, method, host, path, body_sha256: bodySha256 },
        reason,
        expires_in: Math.max(1, Math.ceil((deadline - Date.now()) / 1000)),
      });
    } catch (err) {
      log(`approval request failed: ${err.message}`);
      return denied("cloud_error", { detail: err.code ?? "error" });
    }
    notice(`Approve or deny ${method} ${host}${path} with ${secret}: ${created.url}`, created);
    const ref = { id: created.id, url: created.url };
    let wait = pollMs;
    while (!signal.aborted && Date.now() < deadline) {
      let status;
      try {
        status = await client.pollApproval(created.id);
      } catch (err) {
        log(`approval status check failed: ${err.message}`);
      }
      if (status && status.status !== "pending") {
        if (status.status === "approved" && status.approver) {
          return { channel: "rabbitlock", result: "once", reason: "approver", approver: status.approver, ...ref, decidedAt: status.decidedAt, assertion: status.assertion };
        }
        return denied(status.status === "approved" ? "invalid_response" : status.status, { approver: status.approver, ...ref, decidedAt: status.decidedAt, assertion: status.assertion });
      }
      try {
        await sleep(Math.min(wait, Math.max(0, deadline - Date.now())), undefined, { signal });
      } catch {
        break;
      }
      wait = Math.min(wait * 1.5, pollMs * 5);
    }
    return denied(signal.aborted ? signal.reason ?? "cancelled" : "timeout", ref);
  };
}
