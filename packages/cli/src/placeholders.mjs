import { randomBytes } from "node:crypto";

/** One random placeholder per secret per session. Leaking a placeholder reveals nothing. */
export function makePlaceholders(names) {
  const byName = new Map();
  for (const name of names) {
    byName.set(name, `rl_ph_${name}_${randomBytes(16).toString("hex")}`);
  }
  return byName;
}

function decodeBasic(value) {
  const match = /^basic\s+([A-Za-z0-9+/=]+)\s*$/i.exec(value);
  if (!match) {
    return null;
  }
  return Buffer.from(match[1], "base64").toString("utf8");
}

function headerValues(headers) {
  const values = [];
  for (const value of Object.values(headers)) {
    if (Array.isArray(value)) {
      values.push(...value);
    } else if (typeof value === "string") {
      values.push(value);
    }
  }
  return values;
}

function namesIn(haystacks, placeholders) {
  const found = new Set();
  for (const [name, placeholder] of placeholders) {
    if (haystacks.some((h) => h.includes(placeholder))) found.add(name);
  }
  return found;
}

/**
 * Secret names whose placeholders appear in the request headers (including inside a base64
 * `Authorization: Basic` credential, as git over HTTPS sends) and in the URL, separately.
 */
export function detectLocations({ url, headers }, placeholders) {
  const values = headerValues(headers);
  const basic = typeof headers.authorization === "string" ? decodeBasic(headers.authorization) : null;
  if (basic) values.push(basic);
  return { header: namesIn(values, placeholders), url: namesIn([url], placeholders) };
}

/** Secret names whose placeholders appear anywhere in the request URL or headers. */
export function detectSecrets(request, placeholders) {
  const { header, url } = detectLocations(request, placeholders);
  return new Set([...header, ...url]);
}

function replaceAll(text, names, placeholders, values) {
  let out = text;
  for (const name of names) {
    out = out.split(placeholders.get(name)).join(values[name]);
  }
  return out;
}

/** Secret names whose placeholders appear in a decoded request body. */
export function detectInText(text, placeholders) {
  const found = new Set();
  for (const [name, placeholder] of placeholders) {
    if (text.includes(placeholder)) found.add(name);
  }
  return found;
}

const BODY_ENCODERS = {
  json: (value) => JSON.stringify(value).slice(1, -1),
  form: (value) => encodeURIComponent(value),
  text: (value) => value,
};

/** Body kind RabbitLock can rewrite safely, or null to leave the body untouched. */
export function bodyKind(contentType) {
  const type = (contentType ?? "").split(";")[0].trim().toLowerCase();
  if (type === "application/json" || type.endsWith("+json")) return "json";
  if (type === "application/x-www-form-urlencoded") return "form";
  if (type.startsWith("text/")) return "text";
  return null;
}

/** Swaps placeholders in a body, escaping each value for the body's format. */
export function substituteBody(text, kind, names, placeholders, values) {
  const encode = BODY_ENCODERS[kind];
  let out = text;
  for (const name of names) {
    out = out.split(placeholders.get(name)).join(encode(values[name]));
  }
  return out;
}

/**
 * Swaps placeholders in raw bytes (a WebSocket message), escaping each value for `kind`. Works on
 * bytes, so binary payloads and text split mid-character are safe.
 */
export function substituteBytes(buffer, kind, names, placeholders, values) {
  const encode = BODY_ENCODERS[kind];
  let out = buffer.toString("latin1");
  for (const name of names) {
    out = out.split(placeholders.get(name)).join(Buffer.from(encode(values[name]), "utf8").toString("latin1"));
  }
  return Buffer.from(out, "latin1");
}

/**
 * Swaps placeholders for real values: `names` in headers, `urlNames` in the URL (defaults to the
 * same names). Only call after policy has approved every name.
 */
export function substituteSecrets({ url, headers }, names, placeholders, values, urlNames = names) {
  const nextHeaders = {};
  for (const [key, value] of Object.entries(headers)) {
    if (Array.isArray(value)) {
      nextHeaders[key] = value.map((v) => replaceAll(v, names, placeholders, values));
    } else if (typeof value === "string") {
      nextHeaders[key] = replaceAll(value, names, placeholders, values);
    }
  }
  if (typeof headers.authorization === "string") {
    const basic = decodeBasic(headers.authorization);
    if (basic) {
      const swapped = replaceAll(basic, names, placeholders, values);
      if (swapped !== basic) {
        nextHeaders.authorization = `Basic ${Buffer.from(swapped, "utf8").toString("base64")}`;
      }
    }
  }
  let nextUrl = url;
  for (const name of urlNames) {
    nextUrl = nextUrl.split(placeholders.get(name)).join(encodeURIComponent(values[name]));
  }
  return { url: nextUrl, headers: nextHeaders };
}

/**
 * Replaces real values with their placeholders in a response stream, including matches split
 * across chunks. Works on bytes (latin1 maps each byte to one code unit), so binary bodies are safe.
 */
export function createScrubber(placeholders, values, onScrub) {
  const pairs = [...placeholders]
    .filter(([name]) => typeof values[name] === "string" && values[name].length >= 6)
    .map(([name, placeholder]) => [name, Buffer.from(values[name], "utf8").toString("latin1"), placeholder]);
  const keep = Math.max(0, ...pairs.map(([, value]) => value.length - 1));
  let carry = "";
  const scrub = (text) => {
    let out = text;
    for (const [name, value, placeholder] of pairs) {
      const parts = out.split(value);
      if (parts.length > 1) {
        onScrub(name, parts.length - 1);
        out = parts.join(placeholder);
      }
    }
    return out;
  };
  return {
    active: pairs.length > 0,
    write(chunk) {
      const text = scrub(carry + chunk.toString("latin1"));
      const cut = Math.max(0, text.length - keep);
      carry = text.slice(cut);
      return Buffer.from(text.slice(0, cut), "latin1");
    },
    end() {
      const rest = Buffer.from(scrub(carry), "latin1");
      carry = "";
      return rest;
    },
    text: (value) => Buffer.from(scrub(Buffer.from(value, "utf8").toString("latin1")), "latin1").toString("utf8"),
  };
}
