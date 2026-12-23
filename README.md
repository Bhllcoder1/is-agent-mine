# is-agent-mine

![is-agent-mine shows which credential signed each API request: a user, an agent, or unknown](docs/images/banner.png)

A self-hosted Python package that checks, with HMAC-SHA256 and your own secret keys, which credential signed a request to
your API: a **user client** or an **AI agent**.

> **Status: beta, version 0.1.0.** There has been no independent security review. As far as we know, no company uses it
> in production. Start in observe mode.

## What it answers, and what it does not

**It answers:** which credential signed this request, is it for a user or an agent, who owns the agent, and was the request
changed or sent before? **It does not answer:** did a person send this?

- You decide `user` or `agent` when you issue a credential. The package reports your decision. It does not detect humans.
- **An agent that uses a user's own credential is reported as `user`.**
- It does not prove that the client program is unmodified, or that the extra fields are true. The client chooses them.
- It does not replace login, permissions or HTTPS.

## How it works

```mermaid
flowchart LR
    I["is-agent-mine issue"] -->|user credential| U[User client]
    I -->|agent credential| A[AI agent]
    U -->|signed request| M[Middleware on your server]
    A -->|signed request| M
    M <-->|used requests, revocations| S[(Store)]
    M -->|user, agent or unknown| Y[Your API code]
```

Each credential has its own key, which is calculated from your master key. The signature covers the method, path, query,
body, time, a one-time number, your fields and the listed headers. The kind (user or agent) is part of the key, so an agent
key cannot sign as a user. Reading this source code does not help an attacker, because every signature needs a secret key.

## Quick start

You need Python 3.10 or later and Git. The package is not on PyPI, so install it from the repository.

```sh
git clone https://github.com/Bhllcoder1/is-agent-mine
cd is-agent-mine
python -m venv .venv
. .venv/bin/activate          # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install ".[client]" fastapi uvicorn
is-agent-mine init --audience example-api
is-agent-mine issue --kind user --id alice --out alice.credential.json
is-agent-mine issue --kind agent --id helper-bot --owner alice --out bot.credential.json
uvicorn server:app --app-dir examples
```

In a second terminal, in the same directory and with the same environment active:
```sh
python examples/client.py alice.credential.json
python examples/client.py bot.credential.json
```

The first command prints `'origin': 'user'`. The second prints `'origin': 'agent'` and `'owner': 'alice'`.

## Add it to your server

Install it in your own project. The extras are `client` (httpx), `redis` and `postgres`.

```sh
pip install "is-agent-mine[client] @ git+https://github.com/Bhllcoder1/is-agent-mine"
```

Run `is-agent-mine init` in the directory where your server starts. The middleware reads its two files there.

**FastAPI, Starlette and other ASGI applications**

```python
from fastapi import FastAPI, Request
from is_agent_mine import SQLiteStore, Verifier, load_keys, load_policy
from is_agent_mine.asgi import AgentMineMiddleware

verifier = Verifier(load_keys(), load_policy(), SQLiteStore("is-agent-mine.db"))

app = FastAPI()
app.add_middleware(AgentMineMiddleware, verifier=verifier, enforce=False, exempt=["/health"])

@app.post("/v1/messages")
async def messages(request: Request):
    who = request.state.is_agent_mine   # who.origin, who.id, who.owner, who.fields, who.reason
    return {"origin": who.origin, "id": who.id}
```

**Flask, or Django in `wsgi.py`**, with the same `verifier`:

```python
from is_agent_mine.wsgi import AgentMineMiddleware

# Flask. In a view: who = request.environ["is_agent_mine"]
app.wsgi_app = AgentMineMiddleware(app.wsgi_app, verifier, enforce=False, exempt=["/health"])

# Django. In a view: who = request.META["is_agent_mine"]
application = AgentMineMiddleware(get_wsgi_application(), verifier, enforce=False, exempt=["/health"])
```

`exempt` lists exact paths that are not checked. The result does not exist on those paths. Django's `runserver` adds a
`Content-Type` to requests that have none, so there a signed GET is `unknown` unless the client sends `Content-Type`.

## Sign requests

| Language | Where | Notes |
|---|---|---|
| Python 3.10+ | `is_agent_mine.client`, for httpx | Below, and [examples/client.py](examples/client.py) |
| JavaScript | [clients/js](clients/js/README.md) | Node 20+. Not on npm. Do not put a credential in browser code |
| Go 1.21+ | [clients/go](clients/go/README.md) | Standard library only |
| Java 17+ | [clients/java](clients/java/README.md) | JDK only |

```python
from pathlib import Path
import httpx
from is_agent_mine import Credential, load_policy
from is_agent_mine.client import AgentMineAuth

url = "http://127.0.0.1:8000"
credential = Credential.from_json(Path("alice.credential.json").read_text(encoding="utf-8"))
auth = AgentMineAuth(credential, load_policy(), {"client": "cli", "client_version": "1.0"}, origin=url)
print(httpx.post(f"{url}/v1/messages", json={"text": "Hello"}, auth=auth).json())
```

Always pass `origin`: the client then signs for your API only. Use `auth=None` for other hosts. Python requests are not
signed again after a redirect, so call the final address. For another language, use the format in [SECURITY.md](SECURITY.md)
and the [test vectors](spec/README.md).

## Settings and your own fields

`init` creates two files:

- **`.env`** holds `IS_AGENT_MINE_KEYS`, your random master key. Never commit it or give it to a client. In production, set
  this environment variable from your secret manager. Use a different master key for each audience, and for test and production.
- **`is-agent-mine.json`** holds the settings. It is not secret. Servers and clients need the same copy.

Only the account that created `.env` or a credential file can read it. A service under another account needs access.

| Setting | Meaning |
|---|---|
| `audience` | Name of your API. A signature for one audience is not valid for another |
| `max_age` | Largest difference in seconds between request time and server clock: 1 to 3600, default 60. Keep it small |
| `signed_headers` | Headers in the signature. Default: `content-encoding` and `content-type`. **Other headers, also `Host`, are not protected.** A misspelled name is not detected |
| `fields` | Extra information that clients send, and its rules |

Default fields: `client` and `client_version` are required for both kinds. `run_id` and `trigger` are required for agents.
`organization`, `session_id` and `parent_run_id` are optional. To add your own, edit `fields` in `is-agent-mine.json`:

```json
"region": { "required": ["user", "agent"], "allowed": ["eu", "us"] }
```

Leave out `allowed` to accept any text of 1 to 200 characters. The whole signature header is limited to 4096 characters.
Add a new field as optional on the servers first, then on the clients, and only then make it required. Change
`signed_headers` on servers and clients together. Do not put messages, email addresses or other personal data in fields.

## Stores

The store remembers used requests and revocations.

| Store | Use it for | Create it |
|---|---|---|
| `MemoryStore` | Tests. One process; forgets everything on restart | `MemoryStore()` |
| `SQLiteStore` | Many processes on one machine | `SQLiteStore("is-agent-mine.db")` |
| `RedisStore` | Several machines, Redis 6+ | `RedisStore.from_url(url)` from `is_agent_mine.redis_store` |
| `PostgresStore` | Several machines, PostgreSQL | `PostgresStore(url)` from `is_agent_mine.postgres_store` |

All servers of one API must share one store. With separate stores, a request can be repeated once on each machine, and a
revocation works on one machine only. Read [docs/deployment.md](docs/deployment.md) before you use Redis or PostgreSQL.

## Observe, then enforce

| Request | `enforce=False` (observe) | `enforce=True` |
|---|---|---|
| Valid | Continues | Continues |
| Not signed, or not valid | Continues as `unknown` | 401 |
| Signature header present, body over `max_body` (10 MB) | Continues as `unknown` | 413 |
| Store not available | Continues as `unknown` | 503 |

In both modes, the reason goes to the Python logger `is_agent_mine`, not to the client. In enforce mode a WebSocket is
closed, and browser preflight (`OPTIONS`) requests are rejected too. Turn enforce on when the log shows no valid client as
unknown. The example server does this with `IS_AGENT_MINE_ENFORCE=1`.

## Revoke a credential

```sh
is-agent-mine revoke --db is-agent-mine.db --kind user --id alice --generation 1
is-agent-mine issue --kind user --id alice --generation 2 --out alice2.credential.json
```

**A revocation applies to every owner of that kind and id**, for that generation and earlier ones. If Alice and Bob both have
an agent `helper-bot`, both agents stop. Give each agent a unique id. For an agent, give the same `--owner` again to `issue`.

For Redis or PostgreSQL, put the `redis://` or `postgresql://` URL in `IS_AGENT_MINE_STORE` and leave out `--db`, so that the
password is not on the command line. Add `--prefix` if your server does not use the default prefix.

## Change the master key

**Planned rotation.** Run `is-agent-mine keygen --key-id k2`. Add the result after the old key: `IS_AGENT_MINE_KEYS=k1:...,k2:...`.
Restart every server. The last key issues, and all listed keys are accepted. Issue new credentials, and remove `k1` when all
clients have one.

**Leaked key. Do not rotate slowly.** Anyone with the key can create any credential. Replace `k1` with `k2` **at once**, do not
keep both, restart every server, and issue every credential again. Old clients stop working until they have a new one.

## Limits

- `SQLiteStore` handled roughly 500 to 1,000 accepted requests per second on our test computer, for the whole machine.
- Bodies of requests with a well-formed signature header are read into memory. There is no time limit for slow bodies.
- A proxy that changes the path, query, body or a signed header makes valid requests fail. See [deployment](docs/deployment.md).
- WebSocket messages after the handshake are not signed, and a token for `GET` also opens a WebSocket on the same path.
- Credentials do not expire by themselves, and there is no rate limit.

## When to use something else

If you only need the label, a `kind` and an `owner` column on your API keys may be enough. If you have an identity provider or
an API gateway, look at its features first. [docs/market.md](docs/market.md) compares the alternatives.

## More

[Security and signature format](SECURITY.md) · [Security review](docs/security-review.md) ·
[Deployment](docs/deployment.md) · [Goals](docs/prd.md) · [Contributing](CONTRIBUTING.md) · [Changes](CHANGELOG.md)

License: [MIT](LICENSE)
