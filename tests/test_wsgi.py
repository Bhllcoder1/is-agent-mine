import io
import json
import logging
import socket
import threading
from http.client import HTTPResponse
from urllib.parse import quote, unquote

import httpx
import pytest

from is_agent_mine import HEADER, KeyRing, MemoryStore, Policy, Verifier, sign
from is_agent_mine.client import AgentMineAuth
from is_agent_mine.wsgi import AgentMineMiddleware

flask = pytest.importorskip("flask")
django = pytest.importorskip("django")

RING = KeyRing({"k1": bytes(range(32))})
FIELDS = {"client": "sdk", "client_version": "1", "run_id": "r1", "trigger": "api"}
POLICY = Policy(audience="test-api", signed_headers=("x-client-version",))


def describe(environ, name, body):
    r = environ.get("is_agent_mine")
    return {"origin": r and r.origin.value, "reason": r and r.reason.value, "name": name, "size": len(body)}


def flask_app():
    app = flask.Flask(__name__)
    app.add_url_rule("/health", view_func=lambda: "ok", endpoint="health")

    @app.route("/echo/<path:name>", methods=["GET", "POST"])
    def echo(name):
        return describe(flask.request.environ, name, flask.request.get_data())
    return app.wsgi_app


def django_echo(request, name):
    from django.http import JsonResponse
    return JsonResponse(describe(request.META, name, request.body))


def django_app():
    from django.core.wsgi import get_wsgi_application
    return get_wsgi_application()


def configure_django():
    from django.conf import settings
    from django.http import HttpResponse
    from django.urls import path
    if not settings.configured:  # runserver needs settings too, even for a Flask app
        settings.configure(ALLOWED_HOSTS=["*"], SECRET_KEY="test", LOGGING_CONFIG=None,
                           ROOT_URLCONF=(path("health", lambda request: HttpResponse("ok")),
                                         path("echo/<path:name>", django_echo)))


configure_django()


def werkzeug_server(app):
    from werkzeug.serving import make_server
    return make_server("127.0.0.1", 0, app, threaded=True)


def runserver(app):
    """The server of `manage.py runserver`. It gives no raw path and does not decode chunked bodies."""
    from django.core.servers.basehttp import ThreadedWSGIServer, WSGIRequestHandler
    server = ThreadedWSGIServer(("127.0.0.1", 0), WSGIRequestHandler)
    server.set_app(app)
    return server


def waitress_server(app):
    create_server = pytest.importorskip("waitress").create_server
    return create_server(app, host="127.0.0.1", port=0)


class Server:
    def __init__(self, make, app):
        self.name, self.server = make.__name__, make(app)
        self.port = getattr(self.server, "effective_port", None) or self.server.server_address[1]
        self.thread = threading.Thread(target=self._run)
        self.thread.start()

    def _run(self):
        if hasattr(self.server, "serve_forever"):
            return self.server.serve_forever(0.02)
        try:
            self.server.run()
        except OSError:
            pass  # close() below ends the select loop

    def stop(self):
        if hasattr(self.server, "shutdown"):
            self.server.shutdown()
            self.server.server_close()
        else:
            self.server.close()
            self.server.task_dispatcher.shutdown()
        self.thread.join(10)

    def client(self, kind=None):
        auth = AgentMineAuth(RING.issue(kind, "x"), POLICY, FIELDS) if kind else None
        return httpx.Client(base_url=f"http://127.0.0.1:{self.port}", auth=auth, headers={"X-Client-Version": "1"},
                            verify=False)  # plain HTTP: do not load certificates

    def raw(self, target, *headers, method="GET", body=b"", signed=None):
        """Send bytes that httpx would refuse or change. Return (status, JSON body)."""
        lines = [f"{method} {target} HTTP/1.1", "Host: x", "Connection: close", *headers]
        if signed is not None:
            lines.append(f"{HEADER}: {token(signed, method)}")
        with socket.create_connection(("127.0.0.1", self.port), 5) as s:
            s.sendall("\r\n".join([*lines, "", ""]).encode("latin-1") + body)
            response = HTTPResponse(s, method=method)
            response.begin()
            payload = response.read()
        is_json = response.getheader("Content-Type") == "application/json"
        return response.status, json.loads(payload) if is_json else {}


def token(target, method="GET", version="1"):
    headers = {} if version is None else {"x-client-version": version}
    return sign(RING.issue("user", "x"), POLICY, method, target, headers, fields=FIELDS)


V1 = "X-Client-Version: 1"


@pytest.fixture(params=[werkzeug_server, runserver, waitress_server], ids=lambda f: f.__name__)
def make(request):
    return request.param


@pytest.fixture(params=[flask_app, django_app], ids=lambda f: f.__name__)
def app(request):
    return request.param()


@pytest.fixture(params=[False, True], ids=["observe", "enforce"])
def server(request, make, app):
    s = Server(make, AgentMineMiddleware(app, Verifier(RING, POLICY, MemoryStore()), enforce=request.param,
                                      exempt=["/health"], max_body=1000))
    s.enforce = request.param
    yield s
    s.stop()


def check_refused(server, answer, reason="bad_signature"):
    status, data = answer
    if server.enforce:
        assert (status, data) == (401, {"error": "request_not_verified"})
    else:
        assert status == 404 or data["reason"] == reason


@pytest.mark.parametrize("kind", ["user", "agent"])
@pytest.mark.parametrize("path", ["/echo/a", "/echo/a?", "/echo/a?x=1&x=2&y=%20", "/echo/%C3%BC%20b?q=ş",
                                  "/echo/a:b@c;d=e,f|g^h[i]~'%25", "/echo/ü/b"])
def test_signed(server, kind, path):
    with server.client(kind) as c:
        for r in (c.get(path), c.post(path, json={"a": "ğ"}), c.post(path, files={"f": b"data"})):
            assert r.status_code == 200 and r.json()["origin"] == kind, r.text
            assert r.json()["size"] == len(r.request.content)
        assert c.head(path).status_code == 200


def test_escaped_slash(server):
    with server.client("user") as c:
        r = c.get("/echo/b%2Fc")
    if server.name == "runserver":  # the raw path is lost: refuse, never guess
        check_refused(server, (r.status_code, r.json()))
    else:
        assert r.json()["origin"] == "user" and r.json()["name"] == "b/c"


def test_unsigned_and_exempt(server, caplog):
    with server.client() as c:
        assert c.get("/health").text == "ok"
        assert not caplog.records or all(r.name != "is_agent_mine" for r in caplog.records)
        r = c.post("/echo/a", content=b"12345")
        if server.enforce:
            assert (r.status_code, r.json()) == (401, {"error": "request_not_verified"})
            assert c.head("/echo/a").status_code == 401
            assert c.get("/health/").status_code == 401
        else:
            assert r.json() == {"origin": "unknown", "reason": "missing", "name": "a", "size": 5}
    assert "reason=missing" in caplog.text


def test_replay_and_edits(server):
    signed = token("/echo/a?x=1")
    assert server.raw("/echo/a?x=1", V1, f"{HEADER}: {signed}")[1]["origin"] == "user"
    check_refused(server, server.raw("/echo/a?x=1", V1, f"{HEADER}: {signed}"), "replayed")
    check_refused(server, server.raw("/echo/a?x=2", V1, signed="/echo/a?x=1"))
    check_refused(server, server.raw("/echo/b", V1, signed="/echo/a"))
    check_refused(server, server.raw("/echo/a", "Content-Length: 1", V1, body=b"x", method="POST", signed="/echo/a"))


@pytest.mark.parametrize("chunked", [False, True])
@pytest.mark.parametrize("size", [1001, 300_000])
def test_large_body(server, size, chunked):
    if chunked and server.name == "runserver":
        pytest.skip("runserver does not decode chunked bodies")
    content = (b"x" * n for n in (1000, size - 1000)) if chunked else b"x" * size
    with server.client() as c:
        assert (c.post("/echo/a", content=b"x" * size).status_code == 401) is server.enforce  # unsigned
        r = c.post("/echo/a", content=content, headers={HEADER: token("/echo/a", "POST")})
    if server.enforce:
        assert (r.status_code, r.json()) == (413, {"error": "request_too_large"})
    else:
        assert r.json()["reason"] == "body_too_large"
        # Django ignores chunked bodies when the server gives no length
        if not (chunked and server.name == "werkzeug_server" and r.json()["size"] == 0):
            assert r.json()["size"] == size


def test_chunked_body(server):
    headers = {"X-Client-Version": "1", HEADER: sign(
        RING.issue("user", "x"), POLICY, "POST", "/echo/a", {"x-client-version": "1"}, b"12345", fields=FIELDS)}
    if server.name == "runserver":  # the server leaves the body in the socket, so use one connection
        lines = [f"{k}: {v}" for k, v in headers.items()]
        check_refused(server, server.raw("/echo/a", "Transfer-Encoding: chunked", *lines, method="POST",
                                         body=b"5\r\n12345\r\n0\r\n\r\n"))
        return
    with server.client() as c:
        r = c.post("/echo/a", content=iter([b"123", b"45"]), headers=headers)
    assert (r.json()["origin"], r.json()["size"]) == ("user", 5)


@pytest.mark.parametrize("length, size", [("abc", 0), ("-1", 0), ("+5", 5), ("1_0", 10), ("5, 5", 0)])
def test_invalid_content_length(server, length, size):
    status, data = server.raw("/echo/a", V1, f"Content-Length: {length}", method="POST",
                              body=b"x" * size, signed="/echo/a")
    assert status in (400, 401) if server.enforce else data.get("origin") != "user"


def test_duplicate_and_underscore_headers(server):
    # Two tokens, or a second value for a signed header
    check_refused(server, server.raw("/echo/a", V1, f"{HEADER}: {token('/echo/a')}", signed="/echo/a"), "malformed")
    check_refused(server, server.raw("/echo/a", V1, "X-Client-Version: 2", signed="/echo/a"))
    # Values joined by the server are what the app sees, so one joined value stays valid
    joined = token("/echo/a", version="1, 2")
    assert server.raw("/echo/a", "X-Client-Version: 1, 2", f"{HEADER}: {joined}")[1]["origin"] == "user"
    # These servers drop names with underscores. A dropped token is a missing token
    name = HEADER.replace("-", "_")
    check_refused(server, server.raw("/echo/a", V1, f"{name}: {token('/echo/a')}"), "missing")


# The rest needs environs that the servers above do not produce

def call(environ, *, app=None, policy=POLICY, **options):
    seen = {}

    def inner(environ, start_response):
        seen.update(environ, body=environ["wsgi.input"].read())
        return []
    result = {"REQUEST_METHOD": "GET", "SCRIPT_NAME": "", "QUERY_STRING": "", "HTTP_X_CLIENT_VERSION": "1",
              "wsgi.input": io.BytesIO(), **environ}
    AgentMineMiddleware(app or inner, Verifier(RING, policy, MemoryStore()), **options)(result, lambda *a: None)
    return result["is_agent_mine"], seen


def signed_environ(target, **environ):
    return {"HTTP_IS_AGENT_MINE_AUTH": token(target), **environ}


@pytest.mark.parametrize("key", ["REQUEST_URI", "RAW_URI"])
def test_raw_target_must_match_the_app_path(key):
    def origin(raw, path, query="", **more):
        return call(signed_environ(raw, PATH_INFO=path, QUERY_STRING=query, **{key: raw}, **more))[0].origin.value
    assert origin("/a%2Fb?x", "/a/b", "x") == "user"
    assert origin("/api/a", "/a", SCRIPT_NAME="/api") == "user"
    assert origin("/api/a", "/api/a") == "user"
    # Rewritten, normalized, decoded twice, absolute, or with another query
    for raw, path, query in [("/public", "/admin", ""), ("/public/../admin", "/admin", ""), ("//a", "/a", ""),
                             ("/%2561", "/a", ""), ("http://h/a", "/a", ""), ("/a?x=1", "/a", "x=2"),
                             ("/a?x=1#f", "/a", "x=1"), ("/a", "/a", "x")]:
        assert origin(raw, path, query) == "unknown", raw


def test_missing_raw_target():
    for sent, ok in [("/a%20b/%C3%BC%25", True), ("/a%3Fb", True), ("/a%2Fb", False), ("/%61", False)]:
        result, _ = call(signed_environ(sent, PATH_INFO=unquote(sent, "latin-1")))
        assert result.verified is ok, sent
    assert call(signed_environ("/api/a", SCRIPT_NAME="/api", PATH_INFO="/a"))[0].verified
    assert not call(signed_environ("/a", SCRIPT_NAME="/api", PATH_INFO="/a"))[0].verified


def test_text_that_is_not_latin_1_is_refused():
    base = signed_environ("/a", PATH_INFO="/a")
    for more in ({"PATH_INFO": "/\udcff"}, {"RAW_URI": "/\udcff"}, {"HTTP_X_CLIENT_VERSION": "\udcff"}):
        assert call({**base, **more})[0].reason.value in ("bad_signature", "malformed")


def test_script_name_cannot_be_chosen_by_the_sender(caplog):
    environ = signed_environ("/public/admin", RAW_URI="/public/admin", SCRIPT_NAME="/public", PATH_INFO="/admin")
    assert call(environ)[0].verified
    assert not call({**environ, "HTTP_SCRIPT_NAME": "/public"})[0].verified
    assert "request header" in caplog.text
    assert call({**environ, "HTTP_SCRIPT_NAME": "/public"}, script_name="/public")[0].verified
    assert not call(environ, script_name="")[0].verified


def test_body_is_not_read_without_an_end():
    class Blocks:
        def read(self, *args):
            raise AssertionError("this would block")

    def refuse(environ, start_response):
        return []
    base = signed_environ("/a", PATH_INFO="/a")
    assert call({**base, "wsgi.input": Blocks()}, app=refuse)[0].verified
    for more in ({"CONTENT_LENGTH": "x"}, {"CONTENT_LENGTH": "²"}, {"CONTENT_LENGTH": "9" * 5000},
                 {"HTTP_TRANSFER_ENCODING": "chunked"}, {"CONTENT_LENGTH": "3", "HTTP_TRANSFER_ENCODING": "chunked"}):
        assert call({**base, **more, "wsgi.input": Blocks()}, app=refuse)[0].reason.value == "bad_signature"
    # An incomplete body is refused, and the app does not get bytes after a missing length
    assert not call({**base, "CONTENT_LENGTH": "9", "wsgi.input": io.BytesIO(b"123")})[0].verified
    assert call({"PATH_INFO": "/a", "CONTENT_LENGTH": "3", "wsgi.input": Blocks()}, app=refuse)[0].reason.value == "missing"
    result, seen = call({**base, "wsgi.input": io.BytesIO(b"hidden")})
    assert result.verified and seen["body"] == b""


def test_signed_header_with_underscore_is_refused():
    with pytest.raises(ValueError):
        call({}, policy=Policy(audience="a", signed_headers=("x_name",)))


def test_exempt_uses_the_path_that_the_app_routes():
    seen = []
    middleware = AgentMineMiddleware(lambda e, s: seen.append(e["PATH_INFO"]) or [], Verifier(RING, POLICY, MemoryStore()),
                                  enforce=True, exempt=["/ü"])
    for script, path in [("", "/ü"), ("/x", "/ü"), ("/ü", "/a"), ("", "/ü/"), ("", "//ü")]:
        middleware({"REQUEST_METHOD": "GET", "SCRIPT_NAME": quote(script), "PATH_INFO": path.encode().decode("latin-1"),
                    "wsgi.input": io.BytesIO()}, lambda *a: None)
    assert seen == ["/ü".encode().decode("latin-1")] * 2


def test_token_is_not_logged(caplog):
    with caplog.at_level(logging.DEBUG):
        environ = signed_environ("/a", PATH_INFO="/b")
        call(environ)
    assert environ["HTTP_IS_AGENT_MINE_AUTH"] not in caplog.text
