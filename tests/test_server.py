import socket
import threading
import time

import httpx
import pytest
import uvicorn
from fastapi import FastAPI, Request, WebSocket

from is_agent_mine import HEADER, KeyRing, MemoryStore, Policy, Verifier, sign
from is_agent_mine.asgi import AgentMineMiddleware
from is_agent_mine.client import AgentMineAuth

RING = KeyRing({"k1": bytes(range(32))})
FIELDS = {"client": "sdk", "client_version": "1", "run_id": "r1", "trigger": "api"}
POLICY = Policy(audience="test-api", signed_headers=("x-client-version",))


@pytest.fixture(params=[False, True], ids=["observe", "enforce"])
def server(request):
    """A real uvicorn server, so paths and headers go through real HTTP."""
    app = FastAPI()
    app.add_middleware(AgentMineMiddleware, verifier=Verifier(RING, POLICY, MemoryStore()),
                       enforce=request.param, exempt=["/health"], max_body=1000)

    @app.get("/health")
    def health():
        return "ok"

    @app.api_route("/echo/{name:path}", methods=["GET", "POST"])
    async def echo(name: str, request: Request):
        r = request.state.is_agent_mine
        return {"origin": r.origin, "id": r.id, "reason": r.reason, "size": len(await request.body())}

    @app.websocket("/ws")
    async def ws(sock: WebSocket):
        await sock.accept()
        await sock.send_text(sock.state.is_agent_mine.origin.value)
        await sock.close()

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    srv = uvicorn.Server(uvicorn.Config(app, port=port, log_level="error"))
    thread = threading.Thread(target=srv.run)
    thread.start()
    deadline = time.time() + 10
    while not srv.started and time.time() < deadline:
        time.sleep(0.02)
    yield f"127.0.0.1:{port}", request.param
    srv.should_exit = True
    thread.join(10)


def client(host, kind=None):
    auth = AgentMineAuth(RING.issue(kind, "x"), POLICY, lambda: FIELDS) if kind else None
    return httpx.Client(base_url=f"http://{host}", auth=auth, headers={"X-Client-Version": "1"})


# Turkish letters check percent-encoding and UTF-8 handling
@pytest.mark.parametrize("kind", ["user", "agent"])
@pytest.mark.parametrize("path", ["/echo/a", "/echo/a?", "/echo/a?x=1&x=2&y=%20", "/echo/%C3%BC%20b%2Fc?q=ş"])
def test_signed(server, kind, path):
    with client(server[0], kind) as c:
        for r in (c.get(path), c.post(path, json={"a": "ğ"}), c.post(path, files={"f": b"data"})):
            assert r.status_code == 200 and r.json()["origin"] == kind, r.text


def test_unsigned_and_exempt(server):
    host, enforce = server
    with client(host) as c:
        assert c.get("/health").status_code == 200
        r = c.post("/echo/a", content=b"12345")
        if enforce:
            assert (r.status_code, r.json()) == (401, {"error": "request_not_verified"})
        else:
            assert r.json() == {"origin": "unknown", "id": "", "reason": "missing", "size": 5}


def test_replay(server):
    host, enforce = server
    headers = {HEADER: sign(RING.issue("user", "x"), POLICY, "GET", "/echo/a", {"x-client-version": "1"}, fields=FIELDS)}
    with client(host) as c:
        assert c.get("/echo/a", headers=headers).json()["origin"] == "user"
        r = c.get("/echo/a", headers=headers)
        assert r.status_code == 401 if enforce else r.json()["reason"] == "replayed"


def test_large_body(server):
    host, enforce = server
    with client(host, "user") as c:
        r = c.post("/echo/a", content=b"x" * 500_000)
        if enforce:
            assert r.status_code == 413
        else:
            assert (r.json()["reason"], r.json()["size"]) == ("body_too_large", 500_000)


def test_websocket(server):
    from websockets.exceptions import InvalidStatus
    from websockets.sync.client import connect
    host, enforce = server
    headers = {"x-client-version": "1"}
    token = sign(RING.issue("agent", "x"), POLICY, "GET", "/ws", headers, fields=FIELDS)
    with connect(f"ws://{host}/ws", additional_headers={**headers, HEADER: token}) as ws:
        assert ws.recv() == "agent"
    if enforce:
        with pytest.raises(InvalidStatus):
            connect(f"ws://{host}/ws")
    else:
        with connect(f"ws://{host}/ws") as ws:
            assert ws.recv() == "unknown"
