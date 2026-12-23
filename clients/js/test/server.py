"""Test server: python server.py EMPTY_DIRECTORY. Creates the real settings and credential files there, prints its port,
and stops when stdin closes."""

import base64
import contextlib
import json
import os
import socket
import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "src"))

import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import RedirectResponse

from is_agent_mine import MemoryStore, Verifier, load_keys, load_policy
from is_agent_mine.asgi import AgentMineMiddleware
from is_agent_mine.cli import main

os.chdir(sys.argv[1])
os.environ.pop("IS_AGENT_MINE_KEYS", None)
with contextlib.redirect_stdout(sys.stderr):
    assert main(["init", "--audience", "test-api"]) == 0
    assert main(["issue", "--kind", "user", "--id", "ayşe-🤖", "--out", "user.json"]) == 0
    assert main(["issue", "--kind", "agent", "--id", "bot", "--owner", "ayşe-🤖", "--out", "agent.json"]) == 0
settings = json.loads(Path("is-agent-mine.json").read_text(encoding="utf-8"))
settings["signed_headers"] = ["X-Client-Version", "content-type", "host"]
settings["fields"]["note"] = {}
Path("is-agent-mine.json").write_text(json.dumps(settings), encoding="utf-8")
del settings["signed_headers"]
Path("default.json").write_text(json.dumps(settings), encoding="utf-8")

app = FastAPI()


@app.api_route("/redirect/{status}", methods=["GET", "POST", "PUT"])
def redirect(status: int, to: str):
    return RedirectResponse(to, status)


@app.api_route("/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
async def echo(request: Request):
    r = request.state.is_agent_mine
    return {"origin": r.origin, "reason": r.reason, "id": r.id, "owner": r.owner, "fields": r.fields,
            "method": request.method, "target": request.scope["raw_path"].decode(),
            "query": request.scope["query_string"].decode(), "headers": request.headers.items(),
            "body": base64.b64encode(await request.body()).decode()}


def wrap(enforce, policy="is-agent-mine.json"):
    return AgentMineMiddleware(app, Verifier(load_keys(), load_policy(policy), MemoryStore()), enforce=enforce)


observe, enforce, default = wrap(False), wrap(True), wrap(True, "default.json")


async def route(scope, receive, send):
    path = scope.get("path", "")
    chosen = enforce if path.startswith("/enforced") else default if path.startswith("/default") else observe
    await chosen(scope, receive, send)


sock = socket.socket()
sock.bind(("127.0.0.1", 0))
sock.listen(128)
server = uvicorn.Server(uvicorn.Config(route, log_level="error", http=os.environ.get("TEST_HTTP", "auto")))


def stop_with_parent():
    sys.stdin.read()
    server.should_exit = True


threading.Thread(target=stop_with_parent, daemon=True).start()
print(sock.getsockname()[1], flush=True)
server.run(sockets=[sock])
