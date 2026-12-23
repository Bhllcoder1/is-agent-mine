import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Readable } from "node:stream";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";

import { HEADER, createFetch } from "../index.js";

const root = fileURLToPath(new URL("../../../", import.meta.url));
const python = process.env.PYTHON
  ?? [".venv/Scripts/python.exe", ".venv/bin/python"].map((p) => join(root, p)).find((p) => existsSync(p)) ?? "python3";
const FIELDS = { client: "sdk", client_version: "1", run_id: "r1", trigger: "api", note: 'ü "\\ / 🤖' };
const BYTES = Uint8Array.from({ length: 256 }, (_, i) => i);

let child, directory, base, policy, user, agent, other, otherUrl;
const received = [];

before(async () => {
  directory = mkdtempSync(join(tmpdir(), "signed-fetch-"));
  child = spawn(python, ["-B", fileURLToPath(new URL("server.py", import.meta.url)), directory],
    { stdio: ["pipe", "pipe", "inherit"], env: { ...process.env, PYTHONUTF8: "1" } });
  const port = await new Promise((resolve, reject) => {
    child.on("error", reject);
    child.on("exit", (code) => reject(new Error(`the server stopped with code ${code}`)));
    child.stdout.once("data", (data) => resolve(Number(data)));
  });
  base = `http://127.0.0.1:${port}`;
  const read = (name) => readFileSync(join(directory, name), "utf8");
  policy = read("is-agent-mine.json");
  user = createFetch(read("user.json"), policy, { fields: FIELDS });
  agent = createFetch(read("agent.json"), policy, { fields: async () => FIELDS });
  // A different port is a different origin
  other = createServer((req, res) => { received.push(req.headers); res.end("other"); });
  await new Promise((resolve) => other.listen(0, "127.0.0.1", resolve));
  otherUrl = `http://127.0.0.1:${other.address().port}/`;
});

after(async () => {
  other?.close();
  if (child && child.exitCode === null) {
    const stopped = new Promise((resolve) => child.once("exit", resolve));
    child.stdin.end();
    await stopped;
  }
  rmSync(directory, { recursive: true, force: true });
});

async function verified(response) {
  assert.equal(response.status, 200);
  const result = await response.json();
  assert.equal(result.reason, "ok");
  result.bytes = Buffer.from(result.body, "base64");
  return result;
}

test("user and agent", async () => {
  const u = await verified(await user(`${base}/a`));
  assert.deepEqual([u.origin, u.id, u.owner, u.fields], ["user", "ayşe-🤖", "", FIELDS]);
  const a = await verified(await agent(`${base}/a`));
  assert.deepEqual([a.origin, a.id, a.owner], ["agent", "bot", "ayşe-🤖"]);
});

test("enforce mode", async () => {
  await verified(await user(`${base}/enforced`, { method: "POST", body: "x" }));
  assert.equal((await fetch(`${base}/enforced`)).status, 401);
});

for (const path of ["/", "/a?", "/a?x=1&x=2&y=%20&e=", "/a?x=b?c", "/a%2Fb/%C3%BC", "/ü/ş b/日本/🤖?q=ğ ı&🤖=ü#part",
  "/a/../b/./c", "/a//b", "/%zz%?100%", "/a|b[c]^{d}'\"<>`?a|b[c]^{d}'\"<>`\\", "/a\\b", "/a?q=a+b%2B", "/a;x=1,2:@$&()*!~"]) {
  test(`path: ${path}`, async () => {
    const r = await verified(await user(base + path));
    const url = new URL(base + path);
    assert.equal(r.target, url.pathname);
    assert.equal(r.query, url.search.slice(1));
    await verified(await user(new URL(base + path), { method: "POST", body: "ş" }));
  });
}

test("methods", async () => {
  for (const method of ["get", "POST", "put", "patch", "DELETE"]) {
    assert.equal((await verified(await user(`${base}/a`, { method }))).method, method.toUpperCase());
  }
});

test("bodies", async () => {
  const post = async (body, headers) => verified(await user(`${base}/a`, { method: "POST", body, headers }));
  const type = (r) => r.headers.find(([name]) => name === "content-type")?.[1];

  let r = await post("ğ 🤖 \ud800");
  assert.equal(r.bytes.toString(), "ğ 🤖 \ufffd");
  assert.equal(type(r), "text/plain;charset=UTF-8");
  r = await post('{"a":"ğ"}', { "Content-Type": "application/json" });
  assert.equal(type(r), "application/json");

  for (const body of [BYTES, BYTES.buffer, new DataView(BYTES.buffer), Buffer.from(BYTES), new Blob([BYTES])]) {
    assert.deepEqual((await post(body)).bytes, Buffer.from(BYTES));
  }
  assert.deepEqual((await post(BYTES.subarray(10, 20))).bytes, Buffer.from(BYTES.subarray(10, 20)));
  assert.equal((await post(new Uint8Array(3_000_000).fill(7))).bytes.length, 3_000_000);

  r = await post(new URLSearchParams({ a: "ğ b", c: "&" }));
  assert.equal(r.bytes.toString(), "a=%C4%9F+b&c=%26");
  assert.match(type(r), /^application\/x-www-form-urlencoded/);

  const form = new FormData();
  form.append("alan", "değer");
  form.append("file", new Blob([BYTES]), "ş.bin");
  r = await post(form);
  const back = await new Response(r.bytes, { headers: { "content-type": type(r) } }).formData();
  assert.equal(back.get("alan"), "değer");
  assert.equal(back.get("file").name, "ş.bin");
  assert.deepEqual(new Uint8Array(await back.get("file").arrayBuffer()), BYTES);

  for (const empty of ["", null, undefined, new Uint8Array()]) assert.equal((await post(empty)).bytes.length, 0);
});

test("bodies that cannot be signed", async () => {
  const send = (body) => user(`${base}/a`, { method: "POST", body, duplex: "half" });
  for (const body of [new ReadableStream(), Readable.from(["a"]), (async function* () {})()]) {
    await assert.rejects(send(body), /stream cannot be signed/);
  }
  for (const body of [{ a: 1 }, 5, true, []]) await assert.rejects(send(body), /JSON.stringify/);
});

test("Request objects", async () => {
  const request = new Request(`${base}/ü?q=ş`, { method: "PUT", body: "ğ", headers: { "x-client-version": "7" } });
  const r = await verified(await user(request));
  assert.deepEqual([r.method, r.bytes.toString()], ["PUT", "ğ"]);
  const aborted = new Request(`${base}/a`, { signal: AbortSignal.abort() });
  await assert.rejects(user(aborted), { name: "AbortError" });
  await assert.rejects(user(new Request(`${base}/redirect/302?to=/a`, { redirect: "error" })), /sent a redirect/);
});

test("signed headers", async () => {
  // Values: repeated, empty, surrounding space, and bytes that are not ASCII
  for (const values of [["1", "2"], [""], [" 1 "], ["\u00fcber"], ["\u00a01\u0085"]]) {
    const headers = new Headers();
    for (const value of values) headers.append("X-Client-Version", value);
    await verified(await user(`${base}/a`, { headers }));
  }
  // A change after signing is found
  const changed = createFetch(readFileSync(join(directory, "user.json"), "utf8"), policy, {
    fields: FIELDS,
    fetch: (url, init) => { init.headers.set("x-client-version", "2"); return fetch(url, init); },
  });
  assert.equal((await (await changed(`${base}/a`, { headers: { "x-client-version": "1" } })).json()).reason, "bad_signature");
});

test("default signed headers", async () => {
  const defaults = readFileSync(join(directory, "default.json"), "utf8");
  assert.ok(!("signed_headers" in JSON.parse(defaults)));
  const make = (change) => createFetch(readFileSync(join(directory, "user.json"), "utf8"), defaults, {
    fields: FIELDS, fetch: (url, init) => { change?.(init.headers); return fetch(url, init); },
  });
  const type = (r) => r.headers.find(([name]) => name === "content-type")?.[1];
  const form = new FormData();
  form.append("a", "b");
  for (const [body, headers, expected] of [
    ['{"a":1}', { "Content-Type": "application/json" }, /^application\/json$/],
    ["text", {}, /^text\/plain;charset=UTF-8$/],
    [new URLSearchParams({ a: "b" }), {}, /^application\/x-www-form-urlencoded/],
    [form, {}, /^multipart\/form-data; boundary=/],
    [new Blob(["x"], { type: "image/png" }), {}, /^image\/png$/],
    [new Blob(["x"]), {}, undefined],
    [BYTES, {}, undefined],
    [BYTES, { "Content-Encoding": "x-test", "content-type": "a/b" }, /^a\/b$/],
    [undefined, {}, undefined],
  ]) {
    const r = await verified(await make()(`${base}/default`, { method: "POST", body, headers }));
    if (expected) assert.match(type(r), expected);
    else assert.equal(type(r), undefined);
  }
  await verified(await make()(`${base}/default`));

  const json = { method: "POST", body: "{}", headers: { "Content-Type": "application/json" } };
  for (const [name, change] of Object.entries({
    changed: (headers) => headers.set("content-type", "text/plain"),
    removed: (headers) => headers.delete("content-type"),
    added: (headers) => headers.set("content-encoding", "gzip"),
  })) {
    assert.equal((await make(change)(`${base}/default`, json)).status, 401, name);
  }
  assert.equal((await make((headers) => headers.set("content-type", "a/b"))(`${base}/default`)).status, 401);
});

test("a signed header that fetch adds by itself", async () => {
  const send = createFetch(readFileSync(join(directory, "user.json"), "utf8"),
    { audience: "a", fields: {}, signed_headers: ["User-Agent"] });
  await assert.rejects(send(`${base}/a`), /fetch adds by itself/);
  assert.equal((await send(`${base}/a`, { headers: { "user-agent": "x" } })).status, 200);
});

test("wrong fields are not sent", async () => {
  const send = createFetch(readFileSync(join(directory, "user.json"), "utf8"), policy,
    { fields: { client: "tv" }, fetch: () => assert.fail("sent") });
  await assert.rejects(send(`${base}/a`), /must be one of/);
});

test("a copied request is rejected", async () => {
  let copy;
  const send = createFetch(readFileSync(join(directory, "user.json"), "utf8"), policy,
    { fields: FIELDS, fetch: (url, init) => { copy = [url, init]; return fetch(url, init); } });
  await verified(await send(`${base}/a`));
  assert.equal((await (await fetch(...copy)).json()).reason, "replayed");
});

test("redirects on the same origin get a new signature", async () => {
  const to = encodeURIComponent("/ü?q=ş");
  for (const [status, method, expected] of [[301, "POST", "GET"], [302, "POST", "GET"], [302, "PUT", "PUT"],
    [303, "PUT", "GET"], [307, "POST", "POST"], [308, "PUT", "PUT"], [307, "GET", "GET"]]) {
    const body = method === "GET" ? undefined : "ğ";
    const r = await verified(await user(`${base}/redirect/${status}?to=${to}`, { method, body }));
    assert.deepEqual([r.method, r.bytes.toString()], [expected, expected === "GET" ? "" : "ğ"], `${status} ${method}`);
    if (method !== "GET" && expected === "GET") assert.ok(!r.headers.some(([name]) => name === "content-type"));
  }
});

test("redirects to another origin are never followed", async () => {
  const targets = [otherUrl, otherUrl.replace("http:", ""), otherUrl.replace("127.0.0.1", "localhost")];
  for (const target of targets) {
    for (const status of [301, 302, 303, 307, 308]) {
      const url = `${base}/redirect/${status}?to=${encodeURIComponent(target)}`;
      await assert.rejects(user(url, { method: "POST", body: "x" }), /another origin/);
      const twice = `${base}/redirect/307?to=${encodeURIComponent(url)}`;
      await assert.rejects(user(twice), /another origin/);
    }
  }
  assert.equal(received.length, 0);
  // The other server does work
  assert.equal(await (await fetch(otherUrl)).text(), "other");
  assert.equal(received.length, 1);
});

test("redirect modes", async () => {
  const url = `${base}/redirect/302?to=${encodeURIComponent(otherUrl)}`;
  const count = received.length;
  assert.equal((await user(url, { redirect: "manual" })).status, 302);
  await assert.rejects(user(url, { redirect: "error" }), /sent a redirect/);
  assert.equal(received.length, count);
  let sent = 0;
  const loop = createFetch(readFileSync(join(directory, "user.json"), "utf8"), policy, {
    fields: FIELDS, fetch: async () => { sent++; return new Response(null, { status: 302, headers: { location: "/a" } }); },
  });
  await assert.rejects(loop(`${base}/a`), /too many redirects/);
  assert.equal(sent, 21);
});

test("many requests at once", async () => {
  await Promise.all(Array.from({ length: 50 }, async (_, i) => verified(await agent(`${base}/a?i=${i}`))));
});

test("the caller's objects are not changed", async () => {
  const headers = new Headers({ "x-client-version": "1" });
  const init = { method: "POST", body: "x", headers };
  await user(`${base}/a`, init);
  assert.ok(!headers.has(HEADER));
  assert.deepEqual(Object.keys(init), ["method", "body", "headers"]);
});
