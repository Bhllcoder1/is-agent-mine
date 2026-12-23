"""The server that bench_http.py and race_workers.py start. A bare ASGI app, so that
the measured difference is the middleware and not a framework.

BENCH_STORE: none (no middleware), memory, or the path of a SQLite file.
"""

import json
import os

from common import POLICY, RING

from is_agent_mine import MemoryStore, SQLiteStore, Verifier
from is_agent_mine.asgi import AgentMineMiddleware


async def endpoint(scope, receive, send):
    if scope["type"] == "lifespan":
        while True:
            message = await receive()
            await send({"type": message["type"] + ".complete"})
            if message["type"] == "lifespan.shutdown":
                return
    size, more = 0, True
    while more:
        message = await receive()
        size += len(message.get("body", b""))
        more = message.get("more_body", False)
    result = scope.get("state", {}).get("is_agent_mine")
    payload = json.dumps({"pid": os.getpid(), "size": size,
                          "reason": result.reason.value if result else None}).encode()
    await send({"type": "http.response.start", "status": 200, "headers": [
        (b"content-type", b"application/json"), (b"content-length", str(len(payload)).encode())]})
    await send({"type": "http.response.body", "body": payload})


_store = os.environ.get("BENCH_STORE", "none")
app = endpoint
if _store != "none":
    # Observe mode: a repeated request also reaches the endpoint, which reports the reason
    app = AgentMineMiddleware(endpoint, Verifier(RING, POLICY, MemoryStore() if _store == "memory" else SQLiteStore(_store)))
