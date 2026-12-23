# Deployment

Start in observe mode behind your real proxy. Turn enforce on when the log shows no valid client as unknown.

## Proxies

The proxy must pass the method, path, query, body and signed headers **unchanged**.

This nginx configuration passed our tests. Put it inside the `http` block:

```nginx
upstream app { server 127.0.0.1:8000; }

map $http_upgrade $ws_upgrade    { ~*^websocket$ websocket; default ''; }
map $http_upgrade $ws_connection { ~*^websocket$ upgrade;   default close; }

server {
  listen 80;                            # add your TLS settings: clients must use HTTPS
  client_max_body_size 10m;             # same as max_body. The nginx default is 1m
  proxy_http_version 1.1;
  proxy_set_header Host $http_host;
  proxy_set_header Upgrade $ws_upgrade;
  proxy_set_header Connection $ws_connection;
  proxy_next_upstream off;              # do not repeat requests

  location / { proxy_pass http://app; } # no "/" after the name
}
```

| Topic | What to do |
|---|---|
| **Path changes** | In nginx, a `/` at the end of `proxy_pass` changes encoded characters. Traefik changes `//` and some encoded characters. In HAProxy, do not use `normalize-uri` |
| **Caching** | Do not cache verified routes. In our test, the nginx cache gave the answer of a signed request to a request without a signature. The server never saw it |
| **Repeats** | Do not let the proxy send a request again or mirror it. The copy is `replayed`, and the client gets 401. nginx repeats GET by default if there are several backends |
| **Body limits** | The proxy limit and `max_body` should be equal. Do not compress request bodies in the proxy. Set a time limit for slow bodies |
| **Signed headers** | Do not sign headers that proxies write, such as `X-Forwarded-For` or `Connection`. nginx removes names with `_`. If you sign `Host`, use `$http_host` |

**Prefixes.** The client signs the path that it sends.

- If the proxy keeps the prefix, do nothing. Do not set `--root-path`.
- If the proxy removes `/api`, start uvicorn with `--root-path /api`. In nginx, remove it without changing the rest:

  ```nginx
  map $request_uri $without_api { ~^/api(?<rest>/.*)$ $rest; default $request_uri; }
  # in the server block:
  location /api/ { proxy_pass http://app$without_api; }
  ```

- With `--root-path /api`, list exempt paths in full: `exempt=["/api/health"]`.
- In WSGI, the option `script_name="/api"` accepts only this prefix. Exempt paths are written without it.

We tested nginx 1.28, Caddy 2.11, HAProxy 3.2 and Traefik 3.8 on one computer, not real CDNs. Turn off URL normalization in a CDN.

## WSGI servers

Tests passed on Werkzeug, Django's `runserver`, waitress, gunicorn, uWSGI and cheroot, with these exceptions:

- `%2F` in a path is refused on `runserver` and cheroot. `/../` is refused on uWSGI, and `//` at the start on waitress.
- `runserver` adds `Content-Type: text/plain` to requests without one. A signed request without this header then fails.
- On uWSGI, chunked bodies are always unknown. Clients must send a length.
- A signed header must be sent once, and its name cannot contain `_`.

## Stores

All servers of one API use the same store and the same prefix. Use another prefix for test, production and other APIs.
Create the store in each worker process. Do not create a `SQLiteStore` before a fork, for example with `gunicorn --preload`.

### SQLite

- It works for processes on one machine. Do not put the file on a network drive.
- Use an absolute path. A relative path makes a new, empty database if the server starts in another folder. The log then has
  the warning `new database`.

### Redis

```python
import logging
import os
from is_agent_mine.redis_store import RedisStore

store = RedisStore.from_url(os.environ["IS_AGENT_MINE_STORE"], prefix="acme-prod:")
for problem in store.check():     # eviction policy and clock
    logging.error(problem)
```

- Set `maxmemory-policy noeviction`, and do not share this Redis with a cache. With eviction, Redis can delete revocations.
- Turn on `appendonly yes`. `appendfsync everysec` can lose about the last second. `always` is safer and slower.
- Read from the primary only. With replicas, `wait_replicas=1` makes each write fail unless a replica has it. This makes data
  loss in a failover less likely, not impossible.
- Use a password, TLS and a private network. Anyone who can write to this Redis can delete revocations.
- If Redis does not answer, the default time limit is 2 seconds, with one retry.

### PostgreSQL

```python
import os
from is_agent_mine.postgres_store import PostgresStore

store = PostgresStore(os.environ["IS_AGENT_MINE_STORE"], table_prefix="acme_prod_")
```

- The store creates its two tables. To give the server fewer rights, create the store once with an administrator role. The
  server role then needs, with the default prefix:

  ```sql
  GRANT SELECT, INSERT, UPDATE, DELETE ON is_agent_mine_nonces TO app;
  GRANT SELECT ON is_agent_mine_revoked TO app;
  ```

- Each server process opens up to `max_connections` (default 10) connections. The total must stay below the database limit.
- Connect to the primary, never to a replica. Use `sslmode=verify-full` over a network.
- Set a limit for slow queries: `ALTER ROLE app SET statement_timeout = '5s';`. This does not help if the whole database freezes,
  so set a time limit in the proxy too.
- Failover to an asynchronous replica can lose the last revocations.

### Revoke

```sh
is-agent-mine revoke --prefix acme-prod: --kind user --id alice --generation 1
```

The command reads the URL from `IS_AGENT_MINE_STORE`. Use `--prefix` only for Redis (`prefix`) and PostgreSQL (`table_prefix`).

## Clocks

- Synchronize all clocks with NTP. The clocks of client and server may differ by at most `max_age`.
- The verifier keeps used one-time numbers for 600 seconds longer than a request is valid. The Redis and PostgreSQL stores add
  `clock_skew`, 60 seconds by default. Raise it if the clocks of your servers can differ by more than that total.
- Do not raise `max_age` by more than 600 seconds in one step: a recent request could be repeated for a short time.

## Backups

- SQLite: `sqlite3 is-agent-mine.db ".backup copy.db"`. Do not copy only the `.db` file: new revocations can be in the `-wal` file.
- An old backup does not have the latest revocations, so those credentials work again. An empty store gives no error.
- Keep your own list of revocations. After a restore or failover, run them again. Repeating a revocation is safe.
- Back up the master key in your secret manager, not with the database.

## Measured numbers

**These are rough.** All are from one Windows 11 desktop with 20 logical CPUs, with other programs running. Measure on your own
server. The first group is from 23 December 2026, version 0.1.0, Python 3.14, scripts in [benchmarks](../benchmarks/README.md):

| Measurement | Median |
|---|---|
| Sign or verify without a store, 1 KiB body | 0.014 ms, 0.022 ms |
| Sign or verify without a store, 10 MiB body | 2.7 ms each |
| New one-time number, `MemoryStore` / `SQLiteStore`, 100,000 stored | 0.003 ms / 0.93 ms |
| Added to a 1 KiB request, one request at a time, `MemoryStore` / `SQLiteStore` | 0.13 ms / 1.2 ms |
| Added to a 1 MiB request, same conditions | 1.8 ms / 2.8 ms |
| 16 copies of one request at once, 4 processes, one SQLite file, 100 requests | One copy accepted each time |

These are from tests on 22 December 2026, before the last changes to the code:

| Measurement | Result |
|---|---|
| Accepted requests with `SQLiteStore` | About 540 per second in one test, 800 in another, for the whole server |
| Redis 7 in local Docker, one new number | 0.87 ms, 83 bytes each |
| PostgreSQL 14 in local Docker, both queries of one request | Median 2.6 ms, p99 7.0 ms |

`SQLiteStore` is slow because it waits for the disk once for each accepted request. This keeps revocations after a power failure.

**Space, calculated and not measured.** A number is kept for up to two times `max_age` plus 600 seconds, and `clock_skew` in the
shared stores. With `max_age` 60:

- SQLite at 540 requests per second: up to about 390,000 rows, 70 MB
- Redis at 100 requests per second: about 6 MB
- PostgreSQL at 1,000 requests per second: about 720,000 rows

We did not measure a server under long or heavy load.
