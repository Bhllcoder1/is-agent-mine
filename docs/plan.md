# Plan

The goals, users and open questions are in [prd.md](prd.md). "Done" means that the code and its tests are in this repository. It
does not mean that a company has used it.

## Milestone 1: working verifier

| # | Step | Done when | Status |
|---|---|---|---|
| 1 | Core: key derivation, signing, verification | Every tampering, expiry, replay and malformed-input test passes | Done |
| 2 | Stores: memory and SQLite | One nonce is accepted once under parallel use | Done |
| 3 | ASGI middleware: observe and enforce | Tests pass against a real HTTP server | Done |
| 4 | httpx client and command line tool | Init, issue, sign, verify and revoke work together | Done |
| 5 | Signed fields: defaults for AI products, changed in a file | Every field rule is enforced on client and server | Done |
| 6 | Examples | Run as separate processes, exactly as the README says | Done |
| 7 | Documents in English | Limits are stated, commands were executed | Done |

## Later milestones

| # | Step | Status |
|---|---|---|
| 1 | Redis and PostgreSQL stores for several machines | Done |
| 2 | WSGI middleware for Flask and Django | Done |
| 3 | Clients for JavaScript, Go and Java | Done, not published as packages |
| 4 | [Security review by the project itself](security-review.md), and fixes | Done |
| 5 | Interviews with 10 API teams, then continue, change or stop ([why](market.md#what-would-change-our-view)) | Not started |
| 6 | Independent security review | Not done |
| 7 | Observe mode on the real traffic of 3 external teams | Not done |

Interviews come before new features. A format version 2 would solve the open points in the security review: a key for each
audience, separate WebSocket signatures, and a check of the header before the body is read. It is not planned yet.

## Approaches considered

| Approach | Trade-off | Decision |
|---|---|---|
| One fixed formula in every client | Simple, but broken once the formula is known | Rejected |
| HMAC-SHA256 with a derived key per client | Fast, no key database; the server can compute every key | **Chosen** |
| Ed25519 signature per client | Server holds no signing keys; needs a key database and a dependency | Later, if teams ask |
