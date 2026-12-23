"""Compile and test the Java client. Needs a JDK (17 or later) and the Python package with its dev extras.

python clients/java/test/run.py
"""

import base64
import json
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import contextmanager
from pathlib import Path

import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import RedirectResponse

from is_agent_mine import HEADER, Credential, MemoryStore, Origin, Policy, Verifier, load_keys, load_policy
from is_agent_mine.asgi import AgentMineMiddleware

ROOT = Path(__file__).resolve().parents[1]
VECTORS = ROOT.parents[1] / "spec" / "vectors.json"


@contextmanager
def serve(app):
    sock = socket.create_server(("127.0.0.1", 0))
    server = uvicorn.Server(uvicorn.Config(app, log_level="error"))
    thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    thread.start()
    try:
        deadline = time.time() + 10
        while not server.started:
            if time.time() > deadline:
                raise RuntimeError("the server did not start")
            time.sleep(0.02)
        yield f"http://127.0.0.1:{sock.getsockname()[1]}"
    finally:
        server.should_exit = True
        thread.join(10)


def api(folder, policy, enforce):
    app = FastAPI()
    app.add_middleware(AgentMineMiddleware, enforce=enforce, verifier=Verifier(
        load_keys(folder / ".env"), load_policy(folder / policy), MemoryStore()))

    @app.api_route("/echo/{name:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
    async def echo(request: Request):
        r, scope = request.state.is_agent_mine, request.scope
        return {"origin": r.origin, "reason": r.reason, "id": r.id, "owner": r.owner, "fields": r.fields,
                "target": f"{scope['raw_path'].decode()}?{scope['query_string'].decode()}",
                "type": request.headers.get("content-type"), "body": (await request.body()).hex()}

    @app.get("/redirect/{status}")
    def redirect(status: int, to: str):
        return RedirectResponse(to, status)

    return app


def other_host():
    app, seen = FastAPI(), []

    @app.get("/seen")
    def see(request: Request):
        seen.append(HEADER in request.headers)

    @app.get("/log")
    def log():
        return seen

    return app


def cases(folder):
    """Ask the Python package which inputs are valid. The Java client must agree."""
    out = []

    def add(kind, text, check, **more):
        try:
            check()
            accepted = True
        except (ValueError, KeyError, TypeError):
            accepted = False
        out.append({"type": kind, "text": text, "accepted": accepted, **more})

    for extra in (
        {}, {"max_age": 1}, {"max_age": 3600}, {"max_age": 0}, {"max_age": 3601}, {"max_age": 60.0}, {"max_age": "60"},
        {"max_age": True}, {"max_age": None}, {"audience": ""}, {"audience": 1}, {"audience": "a" * 200},
        {"audience": "🤖" * 200}, {"audience": "🤖" * 201}, {"audience": "\ud800"}, {"typo": 1}, {"signed_headers": "x"},
        {"signed_headers": ["X-A", "x-a"]}, {"signed_headers": [1]}, {"signed_headers": None},
        {"signed_headers": ["Is-Agent-Mine-Auth"]}, {"signed_headers": []}, {"signed_headers": ["!#$%&'*+-.^_`|~09azAZ"]},
        *({"signed_headers": [name]} for name in ("", " x", "x ", "x y", "x:", "x\n", "x\0", "x,y", "ü", "\u212a", "x" * 300)),
        {"fields": {}}, {"fields": None}, {"fields": []}, {"fields": {"": {}}},
        {"fields": {"a": {}}}, {"fields": {"a": None}}, {"fields": {"a": {"typo": 1}}}, {"fields": {"a": {"allowed": []}}},
        {"fields": {"a": {"allowed": None}}}, {"fields": {"a": {"allowed": "x"}}}, {"fields": {"a": {"allowed": [""]}}},
        {"fields": {"a": {"required": None}}}, {"fields": {"a": {"required": ["user", "agent"]}}},
        {"fields": {"a": {"required": ["unknown"]}}}, {"fields": {"a": {"required": "user"}}},
    ):
        data = {"audience": "a", **extra}
        add("policy", json.dumps(data), lambda: Policy.from_dict(data))
    add("policy", "{}", lambda: Policy.from_dict({}))
    for text in ('{"audience": "a", "audience": "a"}', '{"audience": "a", "\\u0061udience": "a"}',
                 '{"audience": "a", "fields": {"x": {}, "x": {}}}', '{"audience": "a", "fields": {"audience": {}, "fields": {}}}',
                 '{"audience": "a", "fields": {"x": {"required": [], "required": []}}}'):
        (folder / "repeated.json").write_text(text, encoding="utf-8")
        add("policy", text, lambda: load_policy(folder / "repeated.json"))

    good = {"kind": "agent", "id": "ü", "owner": "o", "key_id": "k1", "generation": 1, "key": "A" * 43}
    for extra in ({}, {"kind": "user"}, {"kind": "unknown"}, {"kind": "User"}, {"id": ""}, {"id": 1}, {"id": "a" * 201},
                  {"owner": ""}, {"owner": None}, {"key_id": ""}, {"generation": 0}, {"generation": 2**31},
                  {"generation": 2**31 + 1}, {"generation": 1.0}, {"generation": True}, {"key": "*"}, {"more": 1},
                  *({"key": base64.urlsafe_b64encode(bytes(n)).decode().rstrip("=")} for n in (0, 16, 31, 32, 33, 64))):
        text = json.dumps(good | extra)
        add("credential", text, lambda: Credential.from_json(text))
    for name in good:
        text = json.dumps({k: v for k, v in good.items() if k != name})
        add("credential", text, lambda: Credential.from_json(text))

    own = {"audience": "a", "fields": {"region": {"required": ["user"], "allowed": ["eu", "ü"]}, "none": {"allowed": []},
                                       "any": {}}}
    user = {"client": "cli", "client_version": "1"}
    agent = user | {"run_id": "r", "trigger": "api"}
    for data, values in (
        *(({"audience": "a"}, v) for v in (
            {}, user, agent, user | {"client": "CLI"}, user | {"client_version": ""}, user | {"typo": "1"},
            agent | {"trigger": "x"}, agent | {"organization": "🤖" * 200}, agent | {"organization": "🤖" * 201},
            agent | {"session_id": "\ud800"}, {"client": "cli"}, agent | {"parent_run_id": "p", "session_id": "s"})),
        *((own, v) for v in ({}, {"region": "eu"}, {"region": "ü"}, {"region": "us"}, {"region": "eu", "none": "x"},
                             {"any": "x"}, {"region": "eu", "any": "x"}, {"client": "cli"})),
    ):
        for kind in ("user", "agent"):
            add(kind, json.dumps(values), lambda: Policy.from_dict(data).check_fields(Origin(kind), values),
                policy=json.dumps(data))
    return out


def main():
    java, javac = shutil.which("java"), shutil.which("javac")
    if not java or not javac:
        sys.exit("java and javac must be on the PATH")
    with tempfile.TemporaryDirectory() as name:
        folder = Path(name)
        classes = folder / "classes"
        sources = [str(p) for part in ("src", "test") for p in (ROOT / part).rglob("*.java")]
        subprocess.run([javac, "--release", "17", "-encoding", "UTF-8", "-Xlint:all", "-Werror", "-d", str(classes),
                        *sources], check=True)

        def cli(*args):
            subprocess.run([sys.executable, "-m", "is_agent_mine.cli", *args], cwd=folder, check=True, capture_output=True)

        # The real command line tool creates the files that the client reads
        cli("init", "--audience", "java-test-ü")
        settings = json.loads((folder / "is-agent-mine.json").read_text(encoding="utf-8"))
        settings["signed_headers"] = ["X-Client-Version", "x-tag", "x-absent", "Host"]
        (folder / "is-agent-mine.json").write_text(json.dumps(settings, ensure_ascii=False), encoding="utf-8")
        del settings["signed_headers"]
        (folder / "default.json").write_text(json.dumps(settings, ensure_ascii=False), encoding="utf-8")
        cli("issue", "--kind", "user", "--id", "ayşe-🤖", "--out", "user.json")
        cli("issue", "--kind", "agent", "--id", "bot-ğ", "--owner", "ayşe-🤖", "--generation", "3", "--out", "agent.json")
        (folder / "cases.json").write_text(json.dumps(cases(folder)), encoding="utf-8")

        with (serve(api(folder, "is-agent-mine.json", False)) as first, serve(other_host()) as second,
              serve(api(folder, "default.json", True)) as third):
            return subprocess.run([java, "-Dstdout.encoding=UTF-8", "-cp", str(classes), "agentmine.ClientTest",
                                   str(VECTORS), str(folder), first, second, third], timeout=60).returncode


if __name__ == "__main__":
    sys.exit(main())
