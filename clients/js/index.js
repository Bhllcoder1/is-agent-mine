// Signs requests in the format that SECURITY.md describes. Uses only Web Crypto and fetch.

export const HEADER = "is-agent-mine-auth";
const REQUEST_LABEL = "is-agent-mine/v1/request";
const VERSION = "v1";
const MAX_TOKEN = 4096;
const MAX_ID = 200;
const MAX_REDIRECTS = 20;

const BOTH = ["user", "agent"];
// The same default as in the server, for a policy without "signed_headers"
const SIGNED_HEADERS = ["content-encoding", "content-type"];
// The same defaults as AI_FIELDS in the server, for a policy without "fields"
const AI_FIELDS = {
  client: { required: BOTH, allowed: ["web", "cli", "ide", "mobile", "desktop", "sdk"] },
  client_version: { required: BOTH },
  organization: {},
  session_id: {},
  run_id: { required: ["agent"] },
  parent_run_id: {},
  trigger: { required: ["agent"], allowed: ["user", "schedule", "agent", "api"] },
};

// fetch adds these after signing, so a missing one would be a wrong signature on the server
const ADDED_BY_FETCH = /^(accept|accept-encoding|accept-language|connection|content-length|user-agent|sec-.*)$/;

// Only what HTTP calls whitespace. trim() removes more, for example U+00A0.
const OUTER_SPACE = /^[ \t]+|[ \t]+$/g;
const HEADER_NAME = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;

const encoder = new TextEncoder();
const utf8 = (text) => encoder.encode(text);

function isObject(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function toBase64url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}

/** Put the 8-byte big-endian length before every part. */
function pack(parts) {
  const out = new Uint8Array(parts.reduce((size, part) => size + 8 + part.length, 0));
  const view = new DataView(out.buffer);
  let offset = 0;
  for (const part of parts) {
    view.setBigUint64(offset, BigInt(part.length));
    out.set(part, offset + 8);
    offset += 8 + part.length;
  }
  return out;
}

function checkId(value, name, { empty = false } = {}) {
  // Python counts code points and rejects lone surrogates, so do the same
  if (typeof value !== "string" || /\p{Surrogate}/u.test(value) || [...value].length > MAX_ID || !(value || empty)) {
    throw new TypeError(`invalid ${name}`);
  }
  return value;
}

function checkInt(value, name, low, high) {
  if (!Number.isInteger(value) || value < low || value > high) throw new TypeError(`invalid ${name}`);
  return value;
}

function checkList(value, name) {
  if (!Array.isArray(value)) throw new TypeError(`${name} must be a list`);
  return value.map((item) => checkId(item, name));
}

function checkKeys(object, known, name) {
  if (!isObject(object)) throw new TypeError(`invalid ${name}`);
  for (const key of Object.keys(object)) {
    if (!known.includes(key)) throw new TypeError(`invalid ${name}: unknown setting ${JSON.stringify(key)}`);
  }
}

/** JSON.parse silently keeps the last of two equal names. `text` must be valid JSON. */
function hasRepeatedName(text) {
  const open = [];
  // In valid JSON, a string with a colon after it is always a name
  for (const [token, string, colon] of text.matchAll(/("(?:[^"\\]|\\.)*")\s*(:?)|[{}]/g)) {
    if (token === "{") open.push(new Set());
    else if (token === "}") open.pop();
    else if (colon) {
      const names = open.at(-1);
      const name = JSON.parse(string);
      if (names.has(name)) return true;
      names.add(name);
    }
  }
  return false;
}

function fromJson(input, name) {
  if (typeof input !== "string") return input;
  let data;
  try {
    data = JSON.parse(input);
  } catch {
    // The original message can quote the text, and the text can contain a key
    throw new TypeError(`invalid ${name}: not valid JSON`);
  }
  if (hasRepeatedName(input)) throw new TypeError(`invalid ${name}: repeated name`);
  return data;
}

function checkHeaderNames(value) {
  if (!Array.isArray(value)) throw new TypeError("signed_headers must be a list");
  const names = value.map((name) => {
    if (typeof name !== "string" || !HEADER_NAME.test(name)) {
      throw new TypeError(`signed_headers: ${JSON.stringify(name)} is not a valid HTTP header name`);
    }
    return name.toLowerCase();
  });
  if (names.includes(HEADER)) throw new TypeError(`${HEADER} cannot be a signed header`);
  return [...new Set(names)].sort();
}

export function parseCredential(input) {
  const data = fromJson(input, "credential");
  if (!isObject(data)) throw new TypeError("invalid credential");
  if (!BOTH.includes(data.kind)) throw new TypeError("kind must be user or agent");
  // 43 base64url characters are 32 bytes
  if (typeof data.key !== "string" || !/^[\w-]{43}=?$/.test(data.key)) throw new TypeError("invalid key");
  return {
    kind: data.kind,
    id: checkId(data.id, "id"),
    owner: checkId(data.owner ?? "", "owner", { empty: true }),
    key_id: checkId(data.key_id, "key_id"),
    generation: checkInt(data.generation, "generation", 1, 2 ** 31),
    key: data.key,
  };
}

export function parsePolicy(input) {
  const data = fromJson(input, "policy");
  checkKeys(data, ["audience", "signed_headers", "max_age", "fields"], "policy");
  const { audience, signed_headers = SIGNED_HEADERS, max_age = 60, fields = AI_FIELDS } = data;
  if (!isObject(fields)) throw new TypeError("fields must be an object");
  const rules = Object.entries(fields).map(([name, rule]) => {
    checkId(name, "field name");
    checkKeys(rule, ["required", "allowed"], `rule for ${JSON.stringify(name)}`);
    const required = checkList(rule.required ?? [], "required");
    if (!required.every((kind) => BOTH.includes(kind))) {
      throw new TypeError("required can only contain 'user' and 'agent'");
    }
    return [name, { required, allowed: rule.allowed == null ? null : checkList(rule.allowed, "allowed") }];
  });
  return {
    audience: checkId(audience, "audience"),
    max_age: checkInt(max_age, "max_age", 1, 3600),
    signed_headers: checkHeaderNames(signed_headers),
    fields: Object.fromEntries(rules),
  };
}

function checkPlain(values) {
  // A Map has no own entries, so its fields would silently disappear
  if (!isObject(values) || values instanceof Map) throw new TypeError("fields must be a plain object");
  return values;
}

function checkParsedFields(policy, kind, values) {
  checkPlain(values);
  for (const [name, value] of Object.entries(values)) {
    if (!Object.hasOwn(policy.fields, name)) throw new TypeError(`unknown field ${JSON.stringify(name)}`);
    checkId(value, `field ${JSON.stringify(name)}`);
    const { allowed } = policy.fields[name];
    if (allowed && !allowed.includes(value)) {
      throw new TypeError(`field ${JSON.stringify(name)} must be one of ${JSON.stringify(allowed)}`);
    }
  }
  for (const [name, rule] of Object.entries(policy.fields)) {
    if (rule.required.includes(kind) && !Object.hasOwn(values, name)) {
      throw new TypeError(`field ${JSON.stringify(name)} is required for ${kind} requests`);
    }
  }
}

export function checkFields(policy, kind, values) {
  if (!BOTH.includes(kind)) throw new TypeError("kind must be user or agent");
  checkParsedFields(parsePolicy(policy), kind, values);
}

function importKey(credential) {
  if (!globalThis.crypto?.subtle) throw new Error("Web Crypto is not available. Browsers need HTTPS or localhost");
  const binary = atob(credential.key.replace("=", "").replaceAll("-", "+").replaceAll("_", "/"));
  const bytes = Uint8Array.from(binary, (char) => char.charCodeAt(0));
  return crypto.subtle.importKey("raw", bytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
}

function headerList(headers) {
  const list = typeof headers[Symbol.iterator] === "function" ? [...headers] : Object.entries(headers);
  for (const [name, value] of list) {
    if (typeof name !== "string" || typeof value !== "string") throw new TypeError("header values must be strings");
  }
  return list;
}

/** `credential` and `policy` are already parsed here. */
async function createToken(credential, policy, key, { method, target, headers, body, fields, now, nonce }) {
  checkParsedFields(policy, credential.kind, fields);
  const claims = toBase64url(utf8(JSON.stringify({
    kid: credential.key_id,
    kind: credential.kind,
    id: credential.id,
    own: credential.owner,
    gen: credential.generation,
    ts: checkInt(Math.floor(now ?? Date.now() / 1000), "now", 0, Number.MAX_SAFE_INTEGER),
    n: nonce ? checkId(nonce, "nonce") : toBase64url(crypto.getRandomValues(new Uint8Array(16))),
    f: fields,
  })));

  const signed = [];
  for (const name of policy.signed_headers) {
    const values = headers.filter(([other]) => other.toLowerCase() === name)
      .map(([, value]) => value.replace(OUTER_SPACE, ""));
    signed.push(name, String(values.length), ...values);
  }
  const mark = target.indexOf("?");
  const signature = await crypto.subtle.sign("HMAC", key, pack([
    utf8(REQUEST_LABEL), utf8(policy.audience), utf8(claims), utf8(method.toUpperCase()),
    utf8(mark < 0 ? target : target.slice(0, mark)), utf8(mark < 0 ? "" : target.slice(mark + 1)),
    pack(signed.map(utf8)), new Uint8Array(await crypto.subtle.digest("SHA-256", body)),
  ]));
  const token = `${VERSION}.${claims}.${toBase64url(new Uint8Array(signature))}`;
  if (token.length > MAX_TOKEN) throw new TypeError("the field values are too long");
  return token;
}

const isBuffer = (value) =>
  ArrayBuffer.isView(value) || Object.prototype.toString.call(value) === "[object ArrayBuffer]";

export async function sign(credential, policy, request) {
  const { method, target, headers = [], body = "", fields = {}, now, nonce } = request;
  if (typeof method !== "string" || !method) throw new TypeError("method is required");
  // Anything else is not what goes over the network, so the server would reject the signature
  if (typeof target !== "string" || !/^(\/[!-~]*|\*)$/.test(target) || target.includes("#")) {
    throw new TypeError("target must be the percent-encoded path and query, for example /v1/items?q=%C3%BC");
  }
  if (typeof body !== "string" && !isBuffer(body)) {
    throw new TypeError("sign() needs the exact body as a string or bytes. createFetch() accepts more types");
  }
  const parsed = parseCredential(credential);
  return createToken(parsed, parsePolicy(policy), await importKey(parsed), {
    method, target, headers: headerList(headers), body: typeof body === "string" ? utf8(body) : body, fields, now, nonce,
  });
}

function checkBody(body) {
  if (body == null || typeof body === "string" || isBuffer(body)) return;
  if (body instanceof URLSearchParams || body instanceof FormData || body instanceof Blob) return;
  if (typeof body === "object" && (typeof body.getReader === "function" || Symbol.asyncIterator in body)) {
    throw new TypeError("a stream cannot be signed, because the signature needs the full body first. Read it into memory");
  }
  throw new TypeError("body must be a string, bytes, Blob, URLSearchParams or FormData. Use JSON.stringify for objects");
}

/** The options of a Request object that a new fetch call would lose. */
function requestOptions(input) {
  if (!(input instanceof Request)) return {};
  const { cache, credentials, integrity, keepalive, mode, redirect, referrer, referrerPolicy, signal } = input;
  return { cache, credentials, integrity, keepalive, mode, redirect, referrer, referrerPolicy, signal };
}

export function createFetch(credential, policy, options = {}) {
  const parsedCredential = parseCredential(credential);
  const parsedPolicy = parsePolicy(policy);
  const { fields = {}, fetch: send = globalThis.fetch } = options;
  let key;

  return async function signedFetch(input, init = {}) {
    init ??= {};
    checkBody(init.body);
    // Request encodes the URL and the body, and chooses Content-Type and the multipart boundary
    const request = new Request(input, init);
    const settings = { ...requestOptions(input), ...init };
    const redirect = settings.redirect ?? "follow";
    const headers = new Headers(request.headers);
    let url = new URL(request.url);
    let method = request.method.toUpperCase();
    let body = new Uint8Array(await request.arrayBuffer());
    // Copied, so that a later change by the caller has no effect
    const values = { ...checkPlain(typeof fields === "function" ? await fields() : fields) };
    key ??= importKey(parsedCredential);

    for (let count = 0; ; count++) {
      const signedHeaders = [...headers];
      for (const name of parsedPolicy.signed_headers) {
        if (headers.has(name)) continue;
        if (name === "host") signedHeaders.push([name, url.host]);
        else if (ADDED_BY_FETCH.test(name)) {
          throw new TypeError(`the policy signs ${name}, which fetch adds by itself. Set it on the request`);
        }
      }
      headers.set(HEADER, await createToken(parsedCredential, parsedPolicy, await key, {
        method, target: url.pathname + url.search, headers: signedHeaders, body, fields: values,
      }));
      const response = await send(url.href, {
        ...settings, method, headers, body: body.length ? body : undefined, redirect: "manual",
      });

      if (response.type === "opaqueredirect") {
        if (redirect === "manual") return response;
        throw new TypeError("the server sent a redirect, and this runtime hides its address. Use the final URL");
      }
      const location = [301, 302, 303, 307, 308].includes(response.status) && response.headers.get("location");
      if (!location || redirect === "manual") return response;

      await response.body?.cancel();
      if (redirect === "error") throw new TypeError("the server sent a redirect");
      if (count >= MAX_REDIRECTS) throw new TypeError("too many redirects");
      const next = new URL(location, url);
      if (next.origin !== url.origin) {
        throw new TypeError(`redirect from ${url.origin} to another origin (${next.origin}) was not followed`);
      }
      url = next;
      // The same method changes as in the fetch standard
      if ((response.status === 303 && method !== "GET" && method !== "HEAD")
          || (response.status <= 302 && method === "POST")) {
        method = "GET";
        body = new Uint8Array();
        for (const name of ["encoding", "language", "length", "location", "type"]) headers.delete(`content-${name}`);
      }
    }
  };
}
