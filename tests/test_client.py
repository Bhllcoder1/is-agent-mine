"""The signature must never reach another origin."""

import asyncio

import httpx
import pytest

from is_agent_mine import HEADER, KeyRing, MemoryStore, Policy, Verifier
from is_agent_mine import client as client_module
from is_agent_mine.client import AgentMineAuth

RING = KeyRing({"k1": bytes(range(32))})
POLICY = Policy("test-api", fields={})
API = "https://api.example"


def make(location=None, code=307, **kwargs):
    """A client with a fake network that redirects /go and records every request."""
    seen = []

    def handler(request):
        seen.append((str(request.url), dict(request.headers.raw).get(HEADER.encode())))
        redirect = location and request.url.path == "/go"
        return httpx.Response(code if redirect else 200, headers={"location": location} if redirect else {})

    auth = AgentMineAuth(RING.issue("user", "u"), POLICY, **kwargs)
    return {"auth": auth, "transport": httpx.MockTransport(handler), "follow_redirects": True}, seen


@pytest.mark.parametrize("code", [302, 307])
@pytest.mark.parametrize("location", [
    "https://evil.example/x", "http://api.example/x", "https://api.example:8443/x", "//evil.example/x"])
def test_redirect_to_another_origin_has_no_signature(location, code):
    options, seen = make(location, code)
    with httpx.Client(**options) as c:
        assert c.post(f"{API}/go", content=b"a").status_code == 200
    assert len(seen) == 2 and seen[0][1] and seen[1][1] is None


def test_redirect_with_the_async_client():
    async def go():
        options, seen = make("https://evil.example/x")
        async with httpx.AsyncClient(**options) as c:
            await c.get(f"{API}/go")
        return seen
    seen = asyncio.run(go())
    assert len(seen) == 2 and seen[0][1] and seen[1][1] is None


def test_signs_only_for_the_first_origin():
    options, seen = make()
    with httpx.Client(**options) as c:
        c.get(f"{API}/a"), c.get("https://API.example:443/b")
        for url in ("https://evil.example/", "http://api.example/", "https://api.example:8443/"):
            with pytest.raises(ValueError, match="only signs"):
                c.get(url)
    assert len(seen) == 2 and all(token for _, token in seen)


def test_signs_only_for_the_given_origin():
    options, seen = make(origin=f"{API}/v1")
    with httpx.Client(**options) as c:
        with pytest.raises(ValueError, match="only signs"):
            c.get("https://evil.example/")
        c.get(f"{API}/a")
    assert len(seen) == 1
    for bad in ("api.example", "", "/x"):
        with pytest.raises(ValueError):
            make(origin=bad)


def test_sent_header_verifies_and_can_be_read():
    options, seen = make()
    with httpx.Client(**options) as c:
        request = c.build_request("POST", f"{API}/a?b=1", json={"a": 1}, headers={HEADER: "old"})
        for _ in range(2):  # the same request object is signed again
            r = c.send(request)
            token = r.request.headers[HEADER]
            assert [v.decode() for k, v in r.request.headers.raw if k.lower() == HEADER.encode()] == [token]
            headers = [(k.decode(), v.decode()) for k, v in r.request.headers.raw]
            assert Verifier(RING, POLICY, MemoryStore()).verify("POST", "/a?b=1", headers, request.content).verified
    assert seen[0][1] != seen[1][1]


def test_unsupported_httpx_is_an_error(monkeypatch):
    """If a new httpx copies headers in another way, stop instead of leaking."""
    class Leaky(client_module._SignedHeaders):
        def __init__(self, headers, token):
            super().__init__(headers, token)
            self._list.append((HEADER.encode(), HEADER.encode(), token.encode()))

    monkeypatch.setattr(client_module, "_SignedHeaders", Leaky)
    options, seen = make()
    with httpx.Client(**options) as c, pytest.raises(RuntimeError, match="httpx"):
        c.get(API)
    assert not seen
