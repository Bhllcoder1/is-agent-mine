"""Create settings and credentials with the real command line tool, then run the
real middleware in uvicorn. Usage: server.py SHARED_DIRECTORY h11|httptools"""

import hashlib
import json
import os
import sys

import uvicorn

from is_agent_mine import MemoryStore, Verifier, load_keys, load_policy
from is_agent_mine.asgi import AgentMineMiddleware
from is_agent_mine.cli import main

os.umask(0)
os.chdir(sys.argv[1])
assert main(["init", "--audience", "go-test-ş"]) == 0
assert main(["issue", "--kind", "user", "--id", "alice", "--out", "user.json"]) == 0
assert main(["issue", "--kind", "agent", "--id", "bot-ş", "--owner", "alice", "--out", "agent.json"]) == 0
with open("is-agent-mine.json", encoding="utf-8") as f:
    settings = json.load(f)
settings["signed_headers"] = ["X-Note", "host", "User-Agent", "accept-encoding", "x-absent"]
with open("is-agent-mine.json", "w", encoding="utf-8") as f:
    json.dump(settings, f)
del settings["signed_headers"]
with open("default.json", "w", encoding="utf-8") as f:
    json.dump(settings, f)
for name in ("user.json", "agent.json"):
    os.chmod(name, 0o644)  # the Go container can use another user


async def app(scope, receive, send):
    assert scope["type"] == "http"
    body, more = b"", True
    while more:
        message = await receive()
        body += message.get("body", b"")
        more = message.get("more_body", False)
    if scope["path"].startswith("/redirect/"):
        await send({"type": "http.response.start", "status": 307,
                    "headers": [(b"location", scope["path"][9:].encode()), (b"content-length", b"0")]})
        await send({"type": "http.response.body"})
        return
    r = scope["state"]["is_agent_mine"]
    payload = json.dumps({
        "origin": r.origin.value, "reason": r.reason.value, "id": r.id, "owner": r.owner, "fields": dict(r.fields),
        "target": scope["raw_path"].decode() + "?" + scope["query_string"].decode(),
        "sha256": hashlib.sha256(body).hexdigest(),
    }).encode()
    await send({"type": "http.response.start", "status": 200, "headers": [
        (b"content-type", b"application/json"), (b"content-length", str(len(payload)).encode())]})
    await send({"type": "http.response.body", "body": payload})


def wrap(policy):
    return AgentMineMiddleware(app, Verifier(load_keys(), load_policy(policy), MemoryStore()), enforce=True)


own, default = wrap("is-agent-mine.json"), wrap("default.json")


async def route(scope, receive, send):
    await (default if scope.get("path", "").startswith("/default") else own)(scope, receive, send)


uvicorn.run(route, host="0.0.0.0", port=8000, http=sys.argv[2], log_level="warning")
