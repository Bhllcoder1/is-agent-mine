# Changes

## 0.1.0 (beta)

First public version. It is not on PyPI or npm. The signature format is version 1.

- Verifier for user and agent credentials, with observe and enforce modes
- ASGI middleware (FastAPI, Starlette) and WSGI middleware (Flask, Django)
- Stores: memory, SQLite, Redis and PostgreSQL
- Signed fields and signed headers that you choose in a settings file
- Command line tool: `init`, `keygen`, `issue` and `revoke`
- Clients for Python (httpx), JavaScript, Go and Java
- Fixes from the project's own [security review](docs/security-review.md). There has been no independent review
