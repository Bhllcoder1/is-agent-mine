"""Call the middleware directly, for cases that a real server does not produce."""

import asyncio
import time

import pytest

from is_agent_mine import HEADER, KeyRing, MemoryStore, Policy, Verifier, sign
from is_agent_mine.asgi import AgentMineMiddleware

RING = KeyRing({"k1": bytes(range(32))})
POLICY = Policy("test-api", fields={})


class BrokenStore(MemoryStore):
    def use_nonce(self, nonce, expires, now):
        raise RuntimeError("store is down")


def token(target="/x", body=b""):
    return sign(RING.issue("user", "u"), POLICY, "POST", target, body=body)


def forged():
    return token()[:-43] + "A" * 43


def call(headers, *, chunks=(b"",), enforce=False, store=None, read=True, max_body=10**7, **scope):
    """Return status, body messages the app got, Result, and the number of messages that were received."""
    out = {"status": None, "got": [], "result": None, "received": 0}

    async def receive():
        i = out["received"]
        out["received"] += 1
        if i >= len(chunks):
            return {"type": "http.disconnect"}
        return {"type": "http.request", "body": chunks[i], "more_body": i < len(chunks) - 1}

    async def send(message):
        out["status"] = out["status"] or message.get("status")

    async def app(scope, receive, send):
        out["result"], out["path"] = scope["state"]["is_agent_mine"], scope["path"]
        while read:
            message = await receive()
            out["got"].append(message)
            if not message.get("more_body"):
                break
        await send({"type": "http.response.start", "status": 200})

    scope = {"type": "http", "method": "POST", "path": "/x", "query_string": b"",
             "headers": [(HEADER.encode(), h.encode()) for h in headers], **scope}
    asyncio.run(AgentMineMiddleware(app, Verifier(RING, POLICY, store or MemoryStore()), enforce=enforce,
                                 max_body=max_body)(scope, receive, send))
    return out


@pytest.mark.parametrize("headers", [[], ["x"], [token(), token()]])
def test_enforce_rejects_a_bad_header_before_the_body(headers):
    out = call(headers, chunks=[b"a"] * 5, enforce=True)
    assert (out["status"], out["received"]) == (401, 0)


@pytest.mark.parametrize("headers", [[], ["x"]])
def test_observe_does_not_buffer_when_the_header_is_bad(headers):
    out = call(headers, chunks=[b"a"] * 5, read=False)
    assert (out["status"], out["received"], out["result"].verified) == (200, 0, False)


def test_body_is_replayed_as_one_message():
    out = call([token(body=b"abc")], chunks=[b"a", b"b", b"c"], enforce=True)
    assert out["result"].verified
    assert out["got"] == [{"type": "http.request", "body": b"abc", "more_body": False}]


def test_large_body_in_observe_mode_reaches_the_app_completely():
    out = call([forged()], chunks=[b"abc", b"def", b"g", b"h"], max_body=4)
    assert out["result"].reason.value == "body_too_large"
    assert [(m["body"], m["more_body"]) for m in out["got"]] == [(b"abcdef", True), (b"g", True), (b"h", False)]


def test_many_small_chunks_are_not_quadratic():
    start = time.perf_counter()
    out = call([forged()], chunks=[b"a"] * 400_000)
    assert len(out["got"]) == 1 and time.perf_counter() - start < 10  # the old code needed about a minute


@pytest.mark.parametrize("enforce,status", [(False, 200), (True, 503)])
def test_store_error(enforce, status):
    out = call([token()], enforce=enforce, store=BrokenStore())
    assert out["status"] == status
    assert enforce or out["result"].reason.value == "store_error"


@pytest.mark.parametrize("target,path,ok", [
    ("/files/", "/files/?secret", False),       # was cut at the question mark
    ("/files/%3Fsecret", "/files/?secret", True),
    ("/a%20b/%C3%BC", "/a b/\xfc", True),
    ("/a:@!$&'()*+,;=~b", "/a:@!$&'()*+,;=~b", True),
    ("/a", "/a\ud800", False), ("/%FF", "/\udcff", False),
])
@pytest.mark.parametrize("raw", [{}, {"raw_path": None}])
def test_without_raw_path(target, path, ok, raw):
    out = call([token(target)], path=path, **raw)
    assert out["result"].verified is ok and out["path"] == path


def test_logged_path_is_short_and_escaped(caplog):
    call([], path="/a\n\x1b[31m" + "x" * 60_000)
    message = caplog.records[-1].getMessage()
    assert len(message) < 400 and "\n" not in message and "\x1b" not in message and "/a\\n" in message
