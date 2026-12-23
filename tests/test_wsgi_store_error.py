"""A broken store must stop requests in enforce mode only, also under WSGI."""

import io

import pytest

from is_agent_mine import KeyRing, MemoryStore, Origin, Policy, Reason, Verifier, sign
from is_agent_mine.wsgi import AgentMineMiddleware

RING = KeyRing.parse(KeyRing.generate("k1"))
POLICY = Policy("acme")


class BrokenStore(MemoryStore):
    def use_nonce(self, nonce, expires, now):
        raise OSError("down")


@pytest.mark.parametrize("enforce, status", [(True, "503 Service Unavailable"), (False, "200 OK")])
def test_store_error(enforce, status):
    seen = []

    def app(environ, start_response):
        seen.append(environ["is_agent_mine"])
        start_response("200 OK", [])
        return [b""]

    token = sign(RING.issue("user", "alice"), POLICY, "GET", "/a?", fields={"client": "web", "client_version": "1"})
    environ = {"REQUEST_METHOD": "GET", "PATH_INFO": "/a", "QUERY_STRING": "", "wsgi.input": io.BytesIO(),
               "HTTP_IS_AGENT_MINE_AUTH": token}
    answers = []
    AgentMineMiddleware(app, Verifier(RING, POLICY, BrokenStore()), enforce=enforce)(
        environ, lambda line, headers: answers.append(line))
    assert answers == [status]
    assert [(r.origin, r.reason) for r in seen] == ([] if enforce else [(Origin.UNKNOWN, Reason.STORE_ERROR)])
