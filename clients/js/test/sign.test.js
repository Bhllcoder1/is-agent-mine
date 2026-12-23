import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { checkFields, createFetch, parseCredential, parsePolicy, sign } from "../index.js";

const { vectors } = JSON.parse(readFileSync(new URL("../../../spec/vectors.json", import.meta.url), "utf8"));
const { credential } = vectors[0];
const policy = { audience: "a", fields: { note: {} } };
const get = { method: "GET", target: "/" };

const run = (v, change = {}) => sign(v.credential, v.policy, {
  method: v.method, target: v.target, headers: v.headers, body: Buffer.from(v.body_base64url, "base64url"),
  fields: v.fields, now: v.ts, nonce: v.nonce, ...change,
});

test("there are vectors", () => assert.ok(vectors.length >= 17));

for (const v of vectors) {
  test(`vector: ${v.name}`, async () => {
    const [version, claims, signature] = (await run(v)).split(".");
    assert.equal(version, "v1");
    assert.equal(claims, v.claims);
    assert.equal(signature, v.signature);
  });
}

test("files can be given as text", async () => {
  const [v] = vectors;
  assert.equal(await run({ ...v, credential: JSON.stringify(v.credential), policy: JSON.stringify(v.policy) }), v.token);
});

test("headers can be a list, an object or Headers", async () => {
  const v = { ...vectors[0], policy: { ...policy, signed_headers: ["X-A"] } };
  const tokens = await Promise.all([[["x-a", "1"]], { "X-A": "1" }, new Headers({ "x-a": "1" })].map((headers) => run(v, { headers })));
  assert.equal(new Set(tokens).size, 1);
  assert.notEqual(tokens[0], await run(v, { headers: [] }));
});

test("the default one-time number and time are new", async () => {
  const claims = async () => JSON.parse(Buffer.from((await sign(credential, policy, get)).split(".")[1], "base64url"));
  const [a, b] = [await claims(), await claims()];
  assert.notEqual(a.n, b.n);
  assert.equal(a.n.length, 22);
  assert.ok(Math.abs(a.ts - Date.now() / 1000) < 5);
});

test("sign rejects input that cannot match the request", async () => {
  for (const target of ["https://example.com/", "/ü", "/a b", "/a#b", "", undefined]) {
    await assert.rejects(sign(credential, policy, { ...get, target }), /target must be/);
  }
  for (const body of [new FormData(), new ReadableStream(), {}, null]) {
    await assert.rejects(sign(credential, policy, { ...get, body }), /exact body/);
  }
  await assert.rejects(sign(credential, policy, { target: "/" }), /method/);
  await assert.rejects(sign(credential, policy, { ...get, headers: { a: ["1"] } }), /strings/);
  const long = Object.fromEntries(["a", "b", "c", "d"].map((name) => [name, "\u{1F916}".repeat(200)]));
  const rules = { a: {}, b: {}, c: {}, d: {} };
  await assert.rejects(sign(credential, { ...policy, fields: rules }, { ...get, fields: long }), /too long/);
});

test("field rules", () => {
  const rules = { audience: "a" }; // default fields
  const user = { client: "web", client_version: "1" };
  const agent = { ...user, run_id: "r", trigger: "api" };
  checkFields(rules, "user", user);
  checkFields(rules, "agent", agent);
  assert.throws(() => checkFields(rules, "agent", user), /"run_id" is required for agent/);
  assert.throws(() => checkFields(rules, "user", {}), /"client" is required/);
  assert.throws(() => checkFields(rules, "user", { ...user, client: "tv" }), /must be one of/);
  assert.throws(() => checkFields(rules, "user", { ...user, other: "1" }), /unknown field "other"/);
  assert.throws(() => checkFields(rules, "user", { ...user, toString: "1" }), /unknown field/);
  assert.throws(() => checkFields(rules, "unknown", user), /kind/);
  for (const bad of ["", 1, null, undefined, "\ud800", "x".repeat(201)]) {
    assert.throws(() => checkFields(policy, "user", { note: bad }), /invalid field "note"/);
  }
  // Python counts an emoji as one character
  checkFields(policy, "user", { note: "\u{1F916}".repeat(200) });
  for (const bad of [new Map([["note", "1"]]), [], null, "x"]) {
    assert.throws(() => checkFields(policy, "user", bad), /plain object/);
  }
});

test("policy errors", () => {
  assert.deepEqual(parsePolicy({ audience: "a", signed_headers: ["X-B", "x-a", "x-b"] }).signed_headers, ["x-a", "x-b"]);
  assert.deepEqual(parsePolicy(parsePolicy(policy)), parsePolicy(policy));
  for (const bad of [null, [], {}, "{", { audience: "" }, { audience: "a", max_agee: 1 }, { audience: "a", max_age: 0 },
    { audience: "a", max_age: 3601 }, { audience: "a", signed_headers: "x-a" },
    { audience: "a", signed_headers: ["Is-Agent-Mine-Auth"] }, { audience: "a", fields: [] },
    { audience: "a", fields: { x: { requierd: [] } } }, { audience: "a", fields: { x: { required: ["admin"] } } },
    { audience: "a", fields: { x: { allowed: "abc" } } }]) {
    assert.throws(() => parsePolicy(bad), TypeError, JSON.stringify(bad));
  }
});

test("default signed headers", async () => {
  const names = ["content-encoding", "content-type"];
  assert.deepEqual(parsePolicy({ audience: "a" }).signed_headers, names);
  assert.deepEqual(parsePolicy('{"audience":"a"}').signed_headers, names);
  assert.deepEqual(parsePolicy({ audience: "a", signed_headers: [] }).signed_headers, []);
  const vector = vectors.find((v) => v.name === "content type signed");
  const { signed_headers: _, ...rest } = vector.policy;
  assert.equal(await run({ ...vector, policy: rest }), vector.token);
  assert.throws(() => parsePolicy({ audience: "a", signed_headers: null }), TypeError);
});

test("signed header names must be HTTP tokens", () => {
  const all = "!#$%&'*+-.^_`|~09azAZ";
  assert.deepEqual(parsePolicy({ audience: "a", signed_headers: [all] }).signed_headers, [all.toLowerCase()]);
  for (const bad of ["", " x", "x ", "x y", "x:", "x\n", "x\0", "x,y", "\u00fc", "\u212a", 1, null]) {
    assert.throws(() => parsePolicy({ audience: "a", signed_headers: [bad] }), /valid HTTP header name/, JSON.stringify(bad));
  }
});

test("only spaces and tabs around a header value are removed", async () => {
  const v = { ...vectors[0], policy: { ...policy, signed_headers: ["x"] } };
  const token = (value) => run(v, { headers: [["x", value]] });
  assert.equal(await token("\t 1 \t"), await token("1"));
  for (const space of ["\x0b", "\x0c", "\x1c", "\x1f", "\x85", "\xa0", "\u2003"]) {
    assert.notEqual(await token(`${space}1`), await token("1"), JSON.stringify(space));
    assert.notEqual(await token(`1${space}`), await token("1"), JSON.stringify(space));
  }
});

test("repeated names in a file are errors", () => {
  for (const bad of ['{"audience":"a","audience":"b"}', '{"audience":"a","\\u0061udience":"a"}',
    '{"audience":"a","fields":{"x":{},"x" : {}}}', '{"audience":"a","fields":{"x":{"required":[],"required":[]}}}',
    '{"audience":"a","fields":{"x\\"":{},"y":{},"x\\"":{}}}']) {
    assert.throws(() => parsePolicy(bad), /repeated name/, bad);
  }
  // The same text in another object, or as a value, is not a repeated name
  parsePolicy('{"audience":"fields","fields":{"audience":{"allowed":["allowed","{\\"a\\":1,","allowed"]},"b":{"allowed":["x"]}}}');
  const text = JSON.stringify(credential);
  assert.throws(() => parseCredential(text.replace("{", '{"id":"a",')), /repeated name/);
});

test("a key has exactly 32 bytes", () => {
  for (const size of [0, 16, 31, 33, 64]) {
    assert.throws(() => parseCredential({ ...credential, key: Buffer.alloc(size, 1).toString("base64url") }), /invalid key/);
  }
  parseCredential({ ...credential, key: Buffer.alloc(32, 1).toString("base64url") });
});

test("credential errors do not show the key", () => {
  for (const change of [{ kind: "unknown" }, { id: "" }, { id: 1 }, { key: "" }, { key: "a!" }, { key: credential.key.slice(1) },
    { key_id: "" }, { generation: 0 }, { generation: "1" }, { generation: 1.5 }, { owner: 1 }]) {
    assert.throws(() => parseCredential({ ...credential, ...change }), TypeError, JSON.stringify(change));
  }
  assert.throws(() => parseCredential(`${credential.key} {`), (e) => !`${e.stack}${e.cause}`.includes(credential.key.slice(0, 8)));
  assert.throws(() => createFetch({}, policy), TypeError);
});
