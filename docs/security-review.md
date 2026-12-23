# Security review by the project itself

**This is not an independent review.** The project tested its own code in December 2026 with automated tools and AI-assisted
testing. The same project wrote, tested and fixed the code, so it can have missed its own mistakes. An independent review has
not been done.

The review looked at the signature format, hostile input, replay and time, the middleware, key handling, resource use, proxies
and the documents. It attacked only local test servers. No way to forge a request without a key was found. That does not prove
that there is none.

- **Fixed:** the code changed, and there is a test for it.
- **Documented:** the behaviour stays. The documents tell you what to do.
- **Open:** known, and not solved.

"Medium" and "low" are our own ratings. One finding had the rating "high", none had "critical".

## Fixed

| Finding | Severity |
|---|---|
| In observe mode, a body in very many small pieces could block the server without a credential | High |
| `Content-Type` and `Content-Encoding` were not signed by default, so a body could get another meaning | Medium |
| The Python client could send a usable signature to another host, for example after a redirect | Medium |
| With a server that gives no raw path, a changed path could be accepted | Medium |
| A copy sent just before the time limit could be accepted a second time | Medium |
| Small clock differences could make a repeated request valid again | Medium |
| Text that is not valid Unicode raised an error instead of a result | Medium |
| A store failure stopped requests in observe mode, and waiting for SQLite had no limit | Medium |
| Bodies were read, and held twice, before the signature header was looked at | Medium |
| One request deleted all expired entries and made others wait | Medium |
| On Windows, other accounts could read `.env` and credential files in some folders | Medium |
| Unusual blank characters around a signed header value were ignored | Low |
| Impossible names in `signed_headers` were accepted and protected nothing | Low |
| Weak or repeated master keys and damaged credential files were accepted or gave unclear errors | Low |
| An error message could print a master key if id and key were swapped | Low |
| Several processes that started together on a new SQLite database could crash | Low |
| `revoke` reported success when nothing useful was revoked | Low |
| Repeated settings, repeated key lines and a failed `init` were handled badly | Low |
| `issue` did not say which master key it used | Low |
| Log lines could be as long as the path in the request | Low |

## Documented

| Finding | Severity | What to do |
|---|---|---|
| A proxy cache can give the answer of a signed request to an unsigned one | Medium | Do not cache verified routes |
| Some proxy settings change paths or limit bodies, so valid requests fail | Medium | [Deployment](deployment.md) |
| SQLite accepts roughly 500 to 1,000 requests per second, and one client can use all of it | Medium | Add a rate limit, or use another store |
| `exempt` compares the full path, including `--root-path` | Low | List the full path |
| Revocation uses kind and id, not the owner | Low | Use unique ids |
| Copying or emptying a database can lose revocations | Low | Use `.backup`. A new or empty SQLite database gives a warning in the log |
| Redis without persistence, or with eviction, can lose revocations | Not rated | [Deployment](deployment.md) |
| Django's `runserver` adds a `Content-Type`, so signed requests without one fail there | Not rated | Use another server, or send the header |

## Open

| Finding | Severity | Why |
|---|---|---|
| A credential can sign for every audience that uses the same master key | Low | Needs a new format version. Until then, use one master key for each audience |
| A token for `GET` also opens a WebSocket on the same path | Low | Needs a new format version |
| A forged but well-formed header makes the server hold one body in memory | Medium | Needs a new format version. Lower `max_body`, and limit connections |
| There is no time limit for slow bodies | Not rated | Set one in the proxy |
| A request in progress can pass after its credential is revoked | Low | The next request fails |
| If PostgreSQL freezes but stays connected, a request can wait without a limit | Not rated | Set a time limit in the proxy. Nothing was accepted in the test |
| A `.env` file in UTF-16 gives an unclear error | Low | Save it as UTF-8 |

## Not tested

Independent review, long use with real traffic, real CDNs, HTTP/3, Redis Cluster, Sentinel and TLS connections to Redis,
PgBouncer, PostgreSQL failover and TLS, network file systems, a real power failure, and macOS.
