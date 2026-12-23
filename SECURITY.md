# Security

is-agent-mine has **not** had an independent security review. The project checked itself: see
[docs/security-review.md](docs/security-review.md). Get your own review before you depend on it for important decisions.

## Report a vulnerability

Do not describe it in a public issue. On GitHub, open the **Security** tab of the
[repository](https://github.com/Bhllcoder1/is-agent-mine) and choose **Report a vulnerability**.

## Signature format, version 1

You can write a client or a verifier from this section. Check it with the [test vectors](spec/README.md).

### Basic rules

- Text is encoded as UTF-8, except where this page says something else. Numbers in a signature are decimal text, for example `1`.
- `base64url` uses `A-Z a-z 0-9 - _` and has no `=` padding.
- `pack(a, b, ...)` writes, for each part, its length in bytes as an 8-byte big-endian number, and then the part itself.
  `pack()` without parts is empty.
- `mac(key, a, b, ...)` is `HMAC-SHA256(key, pack(a, b, ...))`. The result is 32 raw bytes.

### The header

```
Is-Agent-Mine-Auth: v1.<claims>.<signature>
```

`<claims>` is the base64url form of a JSON object in UTF-8. `<signature>` is the base64url form of the signature.

| Claim | Type | Meaning |
|---|---|---|
| `kid` | text, 1 to 200 characters | Id of the master key |
| `kind` | `"user"` or `"agent"` | Kind of credential |
| `id` | text, 1 to 200 characters | Id of the client or agent |
| `own` | text, 0 to 200 characters | Owner, or `""` |
| `gen` | integer, 1 to 2^31 | Generation of the credential |
| `ts` | integer, 0 to 2^53 | Time of signing, in seconds since 1970 (UTC) |
| `n` | text, 1 to 200 characters | One-time number: random, new for each request, at least 128 bits |
| `f` | object | Fields: names, with text values of 1 to 200 characters |

All claims are required. Write each name once. The order of names and the spaces are free, because the encoded text is
signed exactly as it is sent.

### The calculation

```
client key = mac(master key, "is-agent-mine/v1/key", kind, id, own, gen)

signature  = mac(client key, "is-agent-mine/v1/request", audience, claims, METHOD, path, query,
                 pack(header parts), SHA-256(body))
```

- `master key`: the raw bytes. In `IS_AGENT_MINE_KEYS=<kid>:<key>,<kid>:<key>` each key is base64url. It has at least 32 bytes.
- `client key`: the 32 raw bytes. In a credential file it is `key`, in base64url. The file has the other inputs too:
  `kind`, `id`, `owner` and `generation`.
- `audience`: from the settings file. It is not sent.
- `claims`: the base64url text, not the JSON.
- `METHOD`: in capital letters. For a WebSocket handshake it is `GET`.
- `path` and `query`: the parts of the request target before and after the first `?`, without the `?`. They are used exactly
  as sent, still percent-encoded. Without a `?`, the query is empty. The path contains no scheme and no host.
- `SHA-256(body)`: the 32 raw bytes of the hash. An empty body is hashed too.

**Header parts.** Take the names in `signed_headers`, in lowercase, sorted, each once. For each name, add these parts:

1. the lowercase name
2. how many times the header is in the request. An absent header has the number `0`, and an empty header has `1`
3. each value, in the order sent

Remove spaces and tabs around a value, and nothing else. Read the bytes of the value as Latin-1 text and encode that text as
UTF-8. For example, the byte `FC` is signed as `C3 BC`. If the settings file has no `signed_headers`, the names are
`content-encoding` and `content-type`.

### What a verifier must do, in this order

If a check fails, stop and report the request as unknown.

| # | Check | Reason if it fails |
|---|---|---|
| 1 | There is a signature header | `missing` |
| 2 | There is exactly one, at most 4096 characters, with version `v1` and claims as in the table | `malformed` |
| 3 | `ts` and the clock of the server differ by at most `max_age` seconds | `expired` |
| 4 | The master key `kid` is known | `unknown_key` |
| 5 | The signature text is equal. Compare it in constant time | `bad_signature` |
| 6 | `gen` is not revoked for this `kind` and `id` | `revoked` |
| 7 | Every field name is in the settings, every value is allowed, and no required field is missing | `invalid_fields` |
| 8 | `kind`, `id` and `n` were not used together before. Check and save this in one atomic step | `replayed` |

Keep used numbers until at least `ts + max_age + 600` seconds. The extra 600 seconds cover clock differences and slow checks.
Use the store only after check 5, so that forged requests cannot fill it. If the store fails, never accept: the reason is
`store_error`. The middleware can also report `body_too_large`.

## What it guarantees

These hold while the keys are secret and all servers share one working store.

| Threat | Protection |
|---|---|
| Forged request, or a changed method, path, query, body, field or listed header | The signature fails |
| Agent credential presented as a user credential | `kind` is part of the key, so the signature fails |
| Request sent again | It is accepted once: one-time number and time limit |
| Request signed for another API | `audience` is part of the signature |
| One credential leaks | Revoke it. This stops every credential with that kind and id, up to that generation, **for every owner** |
| Store is not available | Never reported as verified. Enforce mode answers 503. Observe mode continues with `unknown` |

## What it does not guarantee

- **That a person sent the request.** A script or an agent with a user credential is reported as `user`.
- **That the client program is unmodified.** Users can read a credential on their own computer.
- **That a field is true.** The client chooses the value.
- **Anything after a master key leak.** An attacker can then create any credential. Remove the leaked key from every server at
  once, restart, and issue all its credentials again. Do not keep it next to the new key.
- **Headers that are not listed.** By default only `Content-Type` and `Content-Encoding` are signed. `Host` and all others can
  be changed. A valid but misspelled name in `signed_headers` is not detected.
- **Privacy.** Nothing is encrypted. Use HTTPS.
- **WebSocket messages.** Only the handshake is signed. A token for `GET` also opens a WebSocket on the same path.
- **A limit to one audience.** The holder of a credential can sign for every audience that uses the same master key. Use one
  master key for each audience.
- **Immediate revocation of running requests.** A request that is already being checked can still pass. The next one fails.
- **Protection against repeats when time or data is wrong.** A repeat can be accepted for a short time if server clocks differ by
  more than the 600 seconds, if you raise `max_age` by more than that, or if the store loses data.
- **Protection against floods.** There is no rate limit, and a forged but well-formed header makes the server read one body.

## Operating advice

- Keep the master key in a secret manager and on servers only. Do not log the `Is-Agent-Mine-Auth` header.
- Keep `max_age` small, and synchronize all clocks (NTP).
- Give every client and agent a unique id.
- If the store is deleted or restored from an old copy, revoked credentials work again and recent requests can be repeated.
  Keep a list of revocations and run them again. Repeating a revocation is safe.
- Copy a SQLite database with its `.backup` command, not by copying the file.

More: [docs/deployment.md](docs/deployment.md).
