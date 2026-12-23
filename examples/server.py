"""Run in the directory that has is-agent-mine.json and .env:

uvicorn server:app --app-dir examples
"""

import os

from fastapi import FastAPI, Request

from is_agent_mine import SQLiteStore, Verifier, load_keys, load_policy
from is_agent_mine.asgi import AgentMineMiddleware

verifier = Verifier(load_keys(), load_policy(), SQLiteStore("is-agent-mine.db"))

app = FastAPI()
app.add_middleware(
    AgentMineMiddleware, verifier=verifier, exempt=["/health"],
    enforce=os.environ.get("IS_AGENT_MINE_ENFORCE") == "1",
)


@app.get("/health")
def health():
    return {"ok": True}


@app.post("/v1/messages")
async def messages(request: Request):
    who = request.state.is_agent_mine
    return {"origin": who.origin, "reason": who.reason, "id": who.id,
            "owner": who.owner, "fields": who.fields}
