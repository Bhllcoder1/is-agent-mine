"""Set IS_AGENT_MINE_TEST_POSTGRES_URL to a throwaway database to run all of these tests.

Every test makes its own tables and drops them at the end.
"""

import os
import socket
import subprocess
import sys
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from is_agent_mine import HEADER, KeyRing, Policy, Reason, Verifier, sign
from is_agent_mine.postgres_store import PostgresStore

psycopg = pytest.importorskip("psycopg", reason="psycopg is not installed")

URL = os.environ.get("IS_AGENT_MINE_TEST_POSTGRES_URL", "")
needs_postgres = pytest.mark.skipif(not URL, reason="IS_AGENT_MINE_TEST_POSTGRES_URL is not set")
RING = KeyRing({"k1": bytes(range(32))})
POLICY = Policy(audience="test-api", fields={})
ROOT = Path(__file__).resolve().parent.parent


def make_app():
    """Used by test_two_servers, in separate uvicorn processes."""
    from fastapi import FastAPI, Request

    from is_agent_mine.asgi import AgentMineMiddleware
    app = FastAPI()
    store = PostgresStore(URL, table_prefix=os.environ["TEST_TABLE_PREFIX"])
    app.add_middleware(AgentMineMiddleware, verifier=Verifier(RING, POLICY, store), enforce=True, exempt=["/health"])

    @app.get("/health")
    def health():
        return "ok"

    @app.get("/who")
    def who(request: Request):
        return request.state.is_agent_mine.id
    return app


@pytest.fixture
def db():
    with psycopg.connect(URL, autocommit=True) as conn:
        yield conn


@pytest.fixture
def prefix(db):
    name = f"t_{uuid.uuid4().hex[:12]}_"
    yield name
    db.execute(f"DROP TABLE IF EXISTS {name}nonces, {name}revoked")


@pytest.fixture
def make(prefix):
    """Make stores that share the same tables but not their connections."""
    stores = []

    def new(connect=URL, **options):
        stores.append(PostgresStore(connect, table_prefix=prefix, **options))
        return stores[-1]
    yield new
    for store in stores:
        store.close()


def race(functions):
    """Start every function at the same moment, each in its own thread."""
    barrier = threading.Barrier(len(functions))

    def run(f):
        barrier.wait(20)
        return f()
    with ThreadPoolExecutor(len(functions)) as pool:
        return [f.result(30) for f in [pool.submit(run, f) for f in functions]]


def kill_connections(db, name):
    db.execute("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name = %s", (name,))
    deadline = time.time() + 10
    while db.execute("SELECT count(*) FROM pg_stat_activity WHERE application_name = %s", (name,)).fetchone()[0]:
        assert time.time() < deadline
        time.sleep(0.02)


# Without a database

def test_psycopg_is_imported_only_when_used():
    code = "import sys, is_agent_mine, is_agent_mine.postgres_store; sys.exit('psycopg' in sys.modules)"
    assert subprocess.run([sys.executable, "-c", code], env={**os.environ, "PYTHONPATH": str(ROOT / "src")}).returncode == 0


def test_missing_psycopg_is_explained(monkeypatch):
    monkeypatch.setitem(sys.modules, "psycopg", None)
    with pytest.raises(ImportError, match="pip install"):
        PostgresStore("")


def test_unreachable_database_raises():
    with socket.socket() as s:  # bound but not listening, so connections are refused
        s.bind(("127.0.0.1", 0))
        with pytest.raises(psycopg.OperationalError):
            PostgresStore(f"postgresql://x@127.0.0.1:{s.getsockname()[1]}/x")


@pytest.mark.parametrize("options", [
    {"table_prefix": "a; DROP TABLE x"}, {"table_prefix": ""}, {"table_prefix": "A"}, {"max_connections": 0},
    {"clock_skew": -1}, {"clock_skew": float("nan")}, {"cleanup_interval": -1}])
def test_bad_options(options):
    with pytest.raises(ValueError):
        PostgresStore("", **options)


# With a database

@needs_postgres
def test_shared_state(make):
    a, b = make(), make()
    now = time.time()
    assert a.use_nonce("n", now + 60, now) and not a.use_nonce("n", now + 60, now)
    assert not b.use_nonce("n", now + 60, now)
    assert not make().use_nonce("n", now + 60, now)  # a server that starts later

    assert b.min_generation("user", "ş") == 1
    a.revoke("user", "ş", 3)
    assert b.min_generation("user", "ş") == 4
    b.revoke("user", "ş", 1)
    assert a.min_generation("user", "ş") == 4
    assert a.min_generation("agent", "ş") == a.min_generation("user", "s") == 1
    a.revoke("user", "big", 2**31)
    assert b.min_generation("user", "big") == 2**31 + 1


@needs_postgres
def test_replay_race_between_two_stores(make):
    a, b = make(), make()
    now = time.time()
    for i in range(20):
        results = race([lambda s=s: s.use_nonce(f"n{i}", now + 60, now) for s in [a, b] * 16])
        assert sorted(results) == [False] * 31 + [True]


@needs_postgres
def test_verifier_race_between_two_stores(make):
    verifiers = [Verifier(RING, POLICY, make()) for _ in range(2)]
    headers = {HEADER: sign(RING.issue("user", "x"), POLICY, "GET", "/")}
    results = race([lambda v=v: v.verify("GET", "/", headers).reason for v in verifiers * 16])
    assert sorted(results) == [Reason.OK] + [Reason.REPLAYED] * 31


@needs_postgres
def test_revoke_race_keeps_the_highest(make):
    a, b = make(), make()
    race([lambda g=g: (a, b)[g % 2].revoke("user", "x", g) for g in range(1, 33)])
    assert a.min_generation("user", "x") == b.min_generation("user", "x") == 33


@needs_postgres
def test_servers_that_start_together(make, prefix, db):
    for _ in range(5):
        db.execute(f"DROP TABLE IF EXISTS {prefix}nonces, {prefix}revoked")
        stores = race([lambda: make(max_connections=1)] * 12)
        now = time.time()
        assert sum(s.use_nonce("n", now + 60, now) for s in stores) == 1


@needs_postgres
def test_cleanup(make, prefix, db):
    now = time.time()

    def left():
        return db.execute(f"SELECT count(*) FROM {prefix}nonces WHERE nonce LIKE 'old%'").fetchone()[0]

    store = make(clock_skew=100, cleanup_interval=3600)
    store.use_nonce("first", now + 60, now)  # the first call cleans up, then not for an hour
    db.execute(f"INSERT INTO {prefix}nonces SELECT 'old' || i, %s FROM generate_series(1, 2500) i", (now - 101,))
    db.execute(f"INSERT INTO {prefix}nonces VALUES ('recent', %s)", (now - 50,))
    store.use_nonce("second", now + 60, now)
    assert left() == 2500

    other = make(clock_skew=100, cleanup_interval=3600)
    for i, expected in enumerate([1500, 500, 0]):  # limited work per request, until all are gone
        assert other.use_nonce(f"x{i}", now + 60, now)
        assert left() == expected
    # Expired, but a server with a slow clock could still accept it
    assert not other.use_nonce("recent", now + 60, now)


@needs_postgres
def test_fast_clock_does_not_delete_live_nonces(make):
    now = time.time()
    good, fast = make(), make(cleanup_interval=0)
    assert good.use_nonce("n", now + 60, now)
    assert fast.use_nonce("m", now + 90_000, now + 86_400)
    assert not good.use_nonce("n", now + 60, now)


@needs_postgres
def test_reconnects_after_lost_connections(make, prefix, db):
    store = make(psycopg.conninfo.make_conninfo(URL, application_name=prefix))
    now = time.time()
    race([lambda i=i: store.use_nonce(f"n{i}", now + 60, now) for i in range(8)])
    store.revoke("user", "x", 1)

    kill_connections(db, prefix)
    assert store.min_generation("user", "x") == 2
    kill_connections(db, prefix)
    assert not store.use_nonce("n0", now + 60, now)
    kill_connections(db, prefix)
    assert store.use_nonce("new", now + 60, now)
    kill_connections(db, prefix)
    store.revoke("user", "x", 2)
    assert store.min_generation("user", "x") == 3


@needs_postgres
def test_lost_answer_is_never_accepted_twice(make):
    """The INSERT is saved, but the connection dies before the answer arrives."""
    store = make(max_connections=1)
    now = time.time()
    assert store.use_nonce("warm", now + 60, now)
    execute, calls = store._execute, []

    def lose_first_answer(conn, work):
        result = execute(conn, work)
        calls.append(result)
        if len(calls) == 1:
            conn.close()
            raise psycopg.OperationalError("connection lost")
        return result
    store._execute = lose_first_answer
    assert not store.use_nonce("n", now + 60, now)
    assert calls == [True, False]


@needs_postgres
def test_outage_raises_and_then_recovers(make, prefix, db):
    down = False

    def connect():
        if down:
            raise psycopg.OperationalError("database is down")
        return psycopg.connect(URL, application_name=prefix)  # not autocommit: the store must set it

    store = make(connect, max_connections=2)
    verifier = Verifier(RING, POLICY, store)
    headers = {HEADER: sign(RING.issue("user", "x"), POLICY, "GET", "/")}
    down = True
    kill_connections(db, prefix)
    for _ in range(5):  # more than max_connections: a failure must give its slot back
        with pytest.raises(psycopg.OperationalError):
            store.min_generation("user", "x")
        assert verifier.verify("GET", "/", headers).reason is Reason.STORE_ERROR
    down = False
    assert verifier.verify("GET", "/", headers).verified
    assert verifier.verify("GET", "/", headers).reason is Reason.REPLAYED


@needs_postgres
def test_factory_with_other_rows(make):
    from psycopg.rows import dict_row
    store = make(lambda: psycopg.connect(URL, row_factory=dict_row))
    store.revoke("user", "x", 1)
    assert store.min_generation("user", "x") == 2


@needs_postgres
def test_wrong_or_missing_table_raises(make, prefix, db):
    db.execute(f"CREATE TABLE {prefix}nonces (nonce TEXT, expires FLOAT8)")  # nothing makes nonce unique
    store = make()
    now = time.time()
    with pytest.raises(psycopg.Error):
        store.use_nonce("n", now + 60, now)
    db.execute(f"DROP TABLE {prefix}nonces, {prefix}revoked")
    with pytest.raises(psycopg.Error):
        store.use_nonce("n", now + 60, now)
    with pytest.raises(psycopg.Error):
        store.min_generation("user", "x")


@needs_postgres
def test_busy_and_closed_raise(make):
    store = make(max_connections=1, timeout=0.1)
    slot = store._slots.get()
    with pytest.raises(TimeoutError):
        store.min_generation("user", "x")
    store._slots.put(slot)
    assert store.min_generation("user", "x") == 1
    store.close()
    assert slot.closed
    with pytest.raises(RuntimeError):
        store.min_generation("user", "x")


@needs_postgres
def test_two_servers(make, prefix):
    httpx = pytest.importorskip("httpx")
    pytest.importorskip("fastapi")
    pytest.importorskip("uvicorn")
    env = {**os.environ, "TEST_TABLE_PREFIX": prefix, "PYTHONPATH": str(ROOT / "src")}
    ports, servers = [], []
    try:
        for _ in range(2):
            with socket.socket() as s:
                s.bind(("127.0.0.1", 0))
                ports.append(s.getsockname()[1])
        # Both start together, and the tables do not exist yet
        servers = [subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "--factory", "test_postgres_store:make_app", "--app-dir",
             str(ROOT / "tests"), "--host", "127.0.0.1", "--port", str(port), "--log-level", "critical"],
            env=env) for port in ports]
        urls = [f"http://127.0.0.1:{port}" for port in ports]
        with httpx.Client(timeout=20) as c:
            for url, server in zip(urls, servers):
                deadline = time.time() + 30
                while True:
                    try:
                        assert c.get(url + "/health").status_code == 200
                        break
                    except httpx.TransportError:
                        assert server.poll() is None and time.time() < deadline, "the server did not start"
                        time.sleep(0.1)

            def signed():
                return {HEADER: sign(RING.issue("user", "x"), POLICY, "GET", "/who")}

            for _ in range(5):
                headers = signed()
                codes = race([lambda u=u: c.get(u + "/who", headers=headers).status_code for u in urls * 8])
                assert sorted(codes) == [200] + [401] * 15

            assert [c.get(u + "/who", headers=signed()).status_code for u in urls] == [200, 200]
            make().revoke("user", "x", 1)
            assert [c.get(u + "/who", headers=signed()).status_code for u in urls] == [401, 401]
    finally:
        for server in servers:
            server.kill()
        for server in servers:
            server.wait(10)
