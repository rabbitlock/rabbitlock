import http from "node:http";

function listen(server) {
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve(server.address().port)));
}

function readJson(req) {
  return new Promise((resolve) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const text = Buffer.concat(chunks).toString("utf8");
      try {
        resolve(text ? JSON.parse(text) : null);
      } catch {
        resolve(null);
      }
    });
  });
}

function send(res, status, body, headers = {}) {
  res.writeHead(status, { "content-type": "application/json", ...headers });
  res.end(JSON.stringify(body));
}

/**
 * A fake GitHub REST API (plain HTTP on loopback) for the comment approval channel.
 * state.permissions: login → admin|maintain|write|read; state.tokenOwners: token → login;
 * state.onComment(comment, state): called after the guard posts a comment.
 */
export async function startFakeGitHubApi({ repo = "o/r", token = "job-token" } = {}) {
  const state = {
    comments: [], nextId: 1000, permissions: {}, tokenOwners: {}, teams: {}, pulls: {}, requests: [],
    failPost: null, rateLimitListOnce: false, onComment: null,
  };
  state.addComment = (login, body, { type = "User", id } = {}) => {
    const comment = {
      id: state.nextId++, body, user: { login, id: id ?? login.length * 1000, type },
      html_url: `https://github.test/${repo}/issues/1#c${state.nextId}`, created_at: new Date().toISOString(), updated_at: new Date().toISOString(),
    };
    state.comments.push(comment);
    return comment;
  };
  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, "http://x");
    const body = await readJson(req);
    const auth = req.headers.authorization ?? "";
    state.requests.push({ method: req.method, path: url.pathname, search: url.search, auth, body });
    if (url.pathname === "/user") {
      const login = state.tokenOwners[auth.replace(/^Bearer /, "")];
      return login ? send(res, 200, { login }) : send(res, 403, { message: "Resource not accessible by integration" });
    }
    if (auth !== `Bearer ${token}`) return send(res, 401, { message: "Bad credentials" });
    let m;
    if (req.method === "POST" && (m = new RegExp(`^/repos/${repo}/issues/(\\d+)/comments$`).exec(url.pathname))) {
      if (state.failPost) return send(res, state.failPost, { message: "Resource not accessible by integration" });
      const comment = state.addComment("github-actions[bot]", body.body, { type: "Bot" });
      comment.issue = Number(m[1]);
      send(res, 201, comment);
      state.onComment?.(comment, state);
      return;
    }
    if (req.method === "GET" && new RegExp(`^/repos/${repo}/issues/\\d+/comments$`).test(url.pathname)) {
      if (state.rateLimitListOnce) {
        state.rateLimitListOnce = false;
        return send(res, 403, { message: "API rate limit exceeded" }, { "x-ratelimit-remaining": "0", "x-ratelimit-reset": String(Math.ceil(Date.now() / 1000) + 1) });
      }
      const since = url.searchParams.get("since");
      return send(res, 200, url.searchParams.get("page") === "1" ? state.comments.filter((c) => !since || c.updated_at >= since) : []);
    }
    if (req.method === "PATCH" && (m = new RegExp(`^/repos/${repo}/issues/comments/(\\d+)$`).exec(url.pathname))) {
      const comment = state.comments.find((c) => c.id === Number(m[1]));
      if (!comment) return send(res, 404, { message: "Not Found" });
      comment.body = body.body;
      return send(res, 200, comment);
    }
    if (req.method === "GET" && (m = new RegExp(`^/repos/${repo}/collaborators/([^/]+)/permission$`).exec(url.pathname))) {
      const permission = state.permissions[decodeURIComponent(m[1])];
      if (!permission) return send(res, 404, { message: "Not Found" });
      return send(res, 200, { permission: permission === "maintain" ? "write" : permission, role_name: permission });
    }
    if (req.method === "GET" && (m = new RegExp(`^/repos/${repo}/pulls/(\\d+)$`).exec(url.pathname))) {
      const pr = state.pulls[m[1]];
      return pr ? send(res, 200, pr) : send(res, 404, { message: "Not Found" });
    }
    if (req.method === "GET" && (m = /^\/orgs\/([^/]+)\/teams\/([^/]+)\/memberships\/([^/]+)$/.exec(url.pathname))) {
      const members = state.teams[`${m[1]}/${m[2]}`] ?? [];
      return members.includes(m[3]) ? send(res, 200, { state: "active" }) : send(res, 404, { message: "Not Found" });
    }
    send(res, 404, { message: "Not Found" });
  });
  const port = await listen(server);
  return { server, state, url: `http://127.0.0.1:${port}`, close: () => server.close() };
}

export function fakeJwt(claims = {}) {
  const part = (value) => Buffer.from(JSON.stringify(value)).toString("base64url");
  return `${part({ alg: "RS256" })}.${part({ exp: Math.floor(Date.now() / 1000) + 3600, aud: "rabbitlock", ...claims })}.c2ln`;
}

/**
 * A fake rabbitlock.com API v1 and GitHub OIDC token endpoint, per docs/design/cloud-api.md.
 * state.orgPolicy: YAML text or null; state.approvals: id → { status, approver, assertion };
 * state.onApproval(approval, state): called after POST /approvals.
 */
export async function startFakeCloud({ requestToken = "oidc-request-token" } = {}) {
  const state = {
    orgPolicy: null, source: "o/.github/rabbitlock/policy.yml", mint: { token: "ghs_MintedTokenForThisJob0000000000000000", expires_at: "2026-12-21T13:00:00Z" },
    ceiling: null, approvals: {}, runs: [], requests: [], oidcRequests: [], failRuns: false, onApproval: null, nextApproval: 1,
  };
  const jwt = fakeJwt({ repository: "o/r" });
  let base;
  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, "http://x");
    const body = await readJson(req);
    if (url.pathname === "/oidc") {
      state.oidcRequests.push({ audience: url.searchParams.get("audience"), auth: req.headers.authorization, keep: url.searchParams.get("keep") });
      if (req.headers.authorization !== `bearer ${requestToken}`) return send(res, 401, { message: "no" });
      return send(res, 200, { value: jwt });
    }
    state.requests.push({ method: req.method, path: url.pathname, auth: req.headers.authorization, body });
    if (req.headers.authorization !== `Bearer ${jwt}`) return send(res, 401, { error: "invalid_token", message: "OIDC token required" });
    const route = url.pathname.replace(/^\/api\/v1/, "");
    if (req.method === "GET" && route === "/policy") {
      return send(res, 200, { policy: state.orgPolicy, source: state.orgPolicy === null ? null : state.source, approval_url_base: `${base}/approve` });
    }
    if (req.method === "POST" && route === "/token") {
      const exceeded = state.ceiling && Object.entries(body.permissions).find(([name, level]) => !state.ceiling[name] || (level === "write" && state.ceiling[name] !== "write"));
      if (exceeded) return send(res, 403, { error: "permission_exceeds_policy", message: `${exceeded[0]}: ${exceeded[1]} exceeds the org policy` });
      return send(res, 200, { ...state.mint, permissions: body.permissions });
    }
    if (req.method === "POST" && route === "/approvals") {
      const id = `apr_test${state.nextApproval++}`;
      const approval = { id, request: body.request, reason: body.reason, expires_in: body.expires_in, status: "pending", approver: null, assertion: null, decided_at: null, polls: 0 };
      state.approvals[id] = approval;
      send(res, 201, { id, url: `${base}/approve/${id}`, expires_at: new Date(Date.now() + body.expires_in * 1000).toISOString() });
      state.onApproval?.(approval, state);
      return;
    }
    let m;
    if (req.method === "GET" && (m = /^\/approvals\/(apr_[A-Za-z0-9_-]+)$/.exec(route))) {
      const approval = state.approvals[m[1]];
      if (!approval) return send(res, 404, { error: "not_found", message: "no such approval" });
      approval.polls += 1;
      const { id, status, approver, decided_at, assertion } = approval;
      return send(res, 200, { id, status, approver, decided_at, assertion });
    }
    if (req.method === "POST" && route === "/runs") {
      if (state.failRuns) return send(res, 503, { error: "unavailable", message: "try later" });
      state.runs.push(body);
      return send(res, 201, { id: "run_test1", url: `${base}/app/o/runs/run_test1`, verified: true });
    }
    send(res, 404, { error: "not_found", message: route });
  });
  const port = await listen(server);
  base = `http://127.0.0.1:${port}`;
  return {
    server, state, jwt, url: `${base}/api/v1`,
    env: { RABBITLOCK_CLOUD_URL: `${base}/api/v1`, ACTIONS_ID_TOKEN_REQUEST_URL: `${base}/oidc?keep=1`, ACTIONS_ID_TOKEN_REQUEST_TOKEN: requestToken },
    close: () => server.close(),
  };
}
