"""Tests with a real Redis need IS_AGENT_MINE_TEST_REDIS_URL, for example redis://127.0.0.1:6379/0.

They only touch keys below a random prefix, and delete them afterwards.
"""

import os
import subprocess
import sys
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor

import pytest

from is_agent_mine import HEADER, KeyRing, Policy, Reason, Verifier, sign
from is_agent_mine.redis_store import RedisStore

URL = os.environ.get("IS_AGENT_MINE_TEST_REDIS_URL")
RING = KeyRing({"k1": bytes(range(32))})
POLICY = Policy(audience="test-api", max_age=1, fields={})
needs_redis = pytest.mark.skipif(not URL, reason="IS_AGENT_MINE_TEST_REDIS_URL is not set")


# Without a Redis server

class FakeClient:
    def __init__(self, answer):
        self.answer, self.calls = answer, []

    def set(self, *args, **kwargs):
        self.calls.append(kwargs)
        return self.answer

    get = eval = set


def test_redis_is_not_imported():
    code = "import sys, is_agent_mine, is_agent_mine.redis_store as r; r.RedisStore(None); sys.exit('redis' in sys.modules)"
    env = {**os.environ, "PYTHONPATH": os.pathsep.join(p for p in sys.path if p)}
    assert subprocess.run([sys.executable, "-c", code], env=env).returncode == 0


@pytest.mark.parametrize("expires, now, ttl", [(160, 100, 90_000), (100, 160, 30_000), (100.0004, 100, 30_001)])
def test_ttl_includes_clock_skew(expires, now, ttl):
    client = FakeClient(True)
    assert RedisStore(client, clock_skew=30).use_nonce("n", expires, now) is True
    assert client.calls == [{"nx": True, "px": ttl}]


@pytest.mark.parametrize("answer", ["OK", b"OK", 1, 0, False, object()])
def test_unexpected_answer_is_an_error(answer):
    with pytest.raises(TypeError):
        RedisStore(FakeClient(answer)).use_nonce("n", 2, 1)


@pytest.mark.filterwarnings("ignore:coroutine")
def test_asyncio_client_is_an_error():
    aio = pytest.importorskip("redis.asyncio")
    store = RedisStore(aio.Redis(host="127.0.0.1", port=1))
    for call in (lambda: store.use_nonce("n", 2, 1), lambda: store.min_generation("user", "a"),
                 lambda: store.revoke("user", "a", 1)):
        with pytest.raises(TypeError):
            call()


@pytest.mark.parametrize("options", [
    {"clock_skew": 0}, {"clock_skew": float("nan")}, {"clock_skew": float("inf")},
    {"wait_replicas": -1}, {"wait_ms": 0}])
def test_invalid_options(options):
    with pytest.raises(ValueError):
        RedisStore(None, **options)


def test_unreachable_redis_raises():
    redis = pytest.importorskip("redis")
    store = RedisStore.from_url("redis://127.0.0.1:1/0", socket_connect_timeout=0.2)
    for call in (lambda: store.use_nonce("n", 2, 1), lambda: store.min_generation("user", "a"),
                 lambda: store.revoke("user", "a", 1), store.check):
        with pytest.raises((redis.ConnectionError, redis.TimeoutError)):
            call()
    assert Verifier(RING, POLICY, store).verify("GET", "/", signed()).reason is Reason.STORE_ERROR


# With a real Redis server

def signed(now=None, id="alice"):
    return {HEADER: sign(RING.issue("user", id), POLICY, "GET", "/", now=now)}


@pytest.fixture
def prefix():
    redis = pytest.importorskip("redis")
    value = f"test-{uuid.uuid4().hex}:"
    yield value
    with redis.Redis.from_url(URL) as client:
        for key in client.scan_iter(value + "*", count=1000):
            client.delete(key)


@pytest.fixture
def two(prefix):
    """Two stores with separate connection pools, as on two servers."""
    stores = [RedisStore.from_url(URL, prefix=prefix) for _ in range(2)]
    yield stores
    for store in stores:
        store.close()


@needs_redis
def test_nonce_and_revocation_are_shared(two):
    a, b = two
    assert a.use_nonce("n", 2, 1) is True
    assert b.use_nonce("n", 2, 1) is False
    assert b.min_generation("user", "ü:1") == 1
    a.revoke("user", "ü:1", 3)
    b.revoke("user", "ü:1", 1)
    assert a.min_generation("user", "ü:1") == b.min_generation("user", "ü:1") == 4
    assert a.min_generation("agent", "ü:1") == a.min_generation("user", "ü") == 1


@needs_redis
def test_keys(two, prefix):
    a, _ = two
    a.use_nonce("n", 61, 1)
    a.revoke("user", "x", 1)
    client = a._client
    assert set(client.scan_iter(prefix + "*")) == {f"{prefix}nonce:n".encode(), f"{prefix}min:user:x".encode()}
    assert 110_000 < client.pttl(prefix + "nonce:n") <= 120_000
    assert client.ttl(prefix + "min:user:x") == -1  # a revocation never expires
    other = RedisStore(client, prefix=prefix + "other:")
    assert other.use_nonce("n", 61, 1) and other.min_generation("user", "x") == 1


@needs_redis
def test_race_for_the_same_nonces(two):
    threads, nonces = 32, 100
    barrier = threading.Barrier(threads)

    def run(i):
        wins = 0
        for n in range(nonces):
            barrier.wait(30)
            wins += two[i % 2].use_nonce(f"n{n}", 2, 1)
        return wins

    with ThreadPoolExecutor(threads) as pool:
        assert sum(pool.map(run, range(threads))) == nonces


@needs_redis
def test_race_of_revocations(two):
    threads = 32
    barrier = threading.Barrier(threads)

    def run(i):
        store, last = two[i % 2], 0
        barrier.wait(30)
        for n in range(50):
            store.revoke("user", "a", (n * 37 + i * 11) % 500)
            seen = store.min_generation("user", "a")
            assert seen >= last
            last = seen

    with ThreadPoolExecutor(threads) as pool:
        list(pool.map(run, range(threads)))
    expected = max((n * 37 + i * 11) % 500 for n in range(50) for i in range(threads)) + 1
    assert two[0].min_generation("user", "a") == expected


@needs_redis
@pytest.mark.parametrize("skew", [10, 1])
def test_server_with_a_slow_clock(prefix, skew):
    """Server B is 3 s slow. The margin of the verifier covers this even if clock_skew is too small."""
    a, b = (RedisStore.from_url(URL, prefix=prefix, clock_skew=skew) for _ in range(2))
    now = time.time()
    headers = signed(now)
    assert Verifier(RING, POLICY, a).verify("GET", "/", headers).reason is Reason.OK
    time.sleep(3)
    slow = Verifier(RING, POLICY, b, clock=lambda: now)
    assert slow.verify("GET", "/", headers).reason is Reason.REPLAYED
    a.close(), b.close()


@needs_redis
def test_bad_stored_value_raises(two, prefix):
    a, _ = two
    a._client.set(prefix + "min:user:x", "broken")
    with pytest.raises(ValueError):
        a.min_generation("user", "x")
    with pytest.raises(Exception, match="(?i)nil|script|number"):
        a.revoke("user", "x", 1)


@needs_redis
def test_missing_replicas_raise(prefix):
    store = RedisStore.from_url(URL, prefix=prefix, wait_replicas=99, wait_ms=50)
    with pytest.raises(RuntimeError, match="of 99 Redis replicas"):
        store.use_nonce("n", 2, 1)
    with pytest.raises(RuntimeError, match="of 99 Redis replicas"):
        store.revoke("user", "x", 1)
    store.close()


@needs_redis
def test_check(two, monkeypatch):
    a, _ = two
    monkeypatch.setattr(a._client, "info", lambda section: {"maxmemory_policy": "noeviction"})
    assert a.check() == []
    monkeypatch.setattr(a._client, "info", lambda section: {"maxmemory_policy": "allkeys-lru"})
    monkeypatch.setattr("is_agent_mine.redis_store.time.time", lambda: 0)
    eviction, clock = a.check()
    assert "allkeys-lru" in eviction and "clock" in clock


SERVER = """
import os, socket, uvicorn
from fastapi import FastAPI, Request
from is_agent_mine import KeyRing, Policy, Verifier
from is_agent_mine.asgi import AgentMineMiddleware
from is_agent_mine.redis_store import RedisStore

store = RedisStore.from_url(os.environ["IS_AGENT_MINE_TEST_REDIS_URL"], prefix=os.environ["TEST_PREFIX"])
app = FastAPI()
app.add_middleware(AgentMineMiddleware, enforce=True, verifier=Verifier(
    KeyRing({"k1": bytes(range(32))}), Policy(audience="test-api", max_age=60, fields={}), store))

@app.get("/")
def index(request: Request):
    return request.state.is_agent_mine.id

sock = socket.create_server(("127.0.0.1", 0))
print(sock.getsockname()[1], flush=True)
uvicorn.Server(uvicorn.Config(app, log_level="error", access_log=False)).run(sockets=[sock])
"""


@pytest.fixture
def servers(prefix):
    """Two uvicorn processes that share only Redis."""
    pytest.importorskip("uvicorn")
    env = {**os.environ, "TEST_PREFIX": prefix, "PYTHONPATH": os.pathsep.join(p for p in sys.path if p)}
    processes, urls = [], []
    try:
        for _ in range(2):
            processes.append(subprocess.Popen([sys.executable, "-c", SERVER], env=env, text=True,
                                              stdout=subprocess.PIPE))
        for process in processes:
            port = process.stdout.readline().strip()
            assert port, "the server did not start"
            urls.append(f"http://127.0.0.1:{port}")
        yield urls
    finally:
        for process in processes:
            process.kill()
            process.wait(10)
            process.stdout.close()


@needs_redis
def test_two_uvicorn_servers(servers, prefix):
    httpx = pytest.importorskip("httpx")
    with httpx.Client(timeout=30) as client, ThreadPoolExecutor(16) as pool:
        for _ in range(20):
            headers = signed()
            codes = list(pool.map(lambda i: client.get(servers[i % 2], headers=headers).status_code, range(16)))
            assert sorted(codes) == [200] + [401] * 15
        admin = RedisStore.from_url(URL, prefix=prefix)
        admin.revoke("user", "alice", 1)
        admin.close()
        for url in servers:
            assert client.get(url, headers=signed()).status_code == 401
            assert client.get(url, headers=signed(id="bob")).status_code == 200
