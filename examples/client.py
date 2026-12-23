"""Run: python examples/client.py <credential.json> [url]"""

import sys
import uuid
from pathlib import Path

import httpx

from is_agent_mine import Credential, Origin, load_policy
from is_agent_mine.client import AgentMineAuth

credential = Credential.from_json(Path(sys.argv[1]).read_text(encoding="utf-8"))
url = sys.argv[2] if len(sys.argv) > 2 else "http://127.0.0.1:8000"

fields = {"client": "cli", "client_version": "1.0.0"}
if credential.kind is Origin.AGENT:
    fields |= {"run_id": str(uuid.uuid4()), "trigger": "user"}

with httpx.Client(base_url=url, auth=AgentMineAuth(credential, load_policy(), fields, origin=url)) as client:
    response = client.post("/v1/messages", json={"model": "example", "message": "Hello"})
    print(response.status_code, response.json())
