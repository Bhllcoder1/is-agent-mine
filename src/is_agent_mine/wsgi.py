"""WSGI middleware for Flask, Django and other WSGI applications."""

from __future__ import annotations

import io
import json
import logging
from collections.abc import Iterable
from typing import Any
from urllib.parse import quote, unquote_to_bytes

from .core import HEADER, Origin, Reason, Result, Verifier

log = logging.getLogger("is_agent_mine")

_TOKEN_KEY = "HTTP_" + HEADER.upper().replace("-", "_")
# The characters that httpx and browsers leave unescaped in a path
_PATH_SAFE = "".join(chr(c) for c in range(0x21, 0x7F) if chr(c) not in '"#%<>?`{}')


_STATUS = {Reason.BODY_TOO_LARGE: 413, Reason.STORE_ERROR: 503}
_ERRORS = {401: ("401 Unauthorized", "request_not_verified"),
           413: ("413 Content Too Large", "request_too_large"),
           503: ("503 Service Unavailable", "verification_unavailable")}


class _Unverifiable(Exception):
    """The server did not say clearly what was sent or what the app will use."""


class _Prefixed(io.RawIOBase):
    """The bytes that were already read, then the rest of the stream."""

    def __init__(self, prefix: bytes, stream: Any) -> None:
        self._prefix, self._stream = io.BytesIO(prefix), stream

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: Any) -> int:
        data = self._prefix.read(len(buffer)) or self._stream.read(len(buffer))
        buffer[:len(data)] = data
        return len(data)


class AgentMineMiddleware:
    """Put a Result in environ["is_agent_mine"].

    enforce=False only logs unverified requests; enforce=True rejects them.
    Exempt paths are compared with PATH_INFO: decoded, and without SCRIPT_NAME.
    Set script_name if the app has a fixed prefix; any other prefix is then refused.
    """

    def __init__(self, app: Any, verifier: Verifier, *, enforce: bool = False,
                 exempt: Iterable[str] = (), max_body: int = 10 * 1024 * 1024,
                 script_name: str | None = None) -> None:
        if any("_" in name for name in verifier.policy.signed_headers):
            # WSGI gives X_Name and X-Name the same key, so the app could read an unsigned value
            raise ValueError("signed header names cannot contain '_' in a WSGI application")
        self.app, self.verifier, self.enforce = app, verifier, enforce
        self.exempt = frozenset(path.encode().decode("latin-1") for path in exempt)
        self.max_body, self.script_name = max_body, script_name

    def __call__(self, environ: dict[str, Any], start_response: Any) -> Iterable[bytes]:
        path = environ.get("PATH_INFO", "")
        if path in self.exempt:
            return self.app(environ, start_response)

        problem = ""
        # Do not spend memory on the body of a request without a usable header
        unusable = self.verifier.check_header([(HEADER, environ[_TOKEN_KEY])] if _TOKEN_KEY in environ else [])
        if unusable is not None:
            result = Result(Origin.UNKNOWN, unusable)
        else:
            try:
                target, headers = self._target(environ), _headers(environ)
                body = self._read_body(environ)
                if body is None:
                    result = Result(Origin.UNKNOWN, Reason.BODY_TOO_LARGE)
                else:
                    result = self.verifier.verify(environ["REQUEST_METHOD"], target, headers, body)
            except (_Unverifiable, UnicodeError) as e:
                problem, result = f" problem={str(e)!r}", Result(Origin.UNKNOWN, Reason.BAD_SIGNATURE)

        environ["is_agent_mine"] = result
        if not result.verified:
            log.warning("unverified request path=%r reason=%s enforced=%s%s",
                        path[:200], result.reason.value, self.enforce, problem)
            if self.enforce:
                return _reject(environ, start_response, _STATUS.get(result.reason, 401))
        return self.app(environ, start_response)

    def _target(self, environ: dict[str, Any]) -> str:
        """Return the path and query as sent, if they agree with what the app will use."""
        script_name = environ.get("SCRIPT_NAME", "")
        if self.script_name is not None:
            if script_name != self.script_name:
                raise _Unverifiable("unexpected SCRIPT_NAME")
        elif script_name and "HTTP_SCRIPT_NAME" in environ:
            # gunicorn takes the prefix from this header, so a sender could move the start of PATH_INFO
            raise _Unverifiable("SCRIPT_NAME comes from a request header")

        decoded = script_name + environ.get("PATH_INFO", "")
        query = environ.get("QUERY_STRING", "")
        raw = environ.get("REQUEST_URI") or environ.get("RAW_URI")  # uWSGI and others; gunicorn
        if not raw:
            # Safe: this encodes the same decoded path that the app gets. A path that
            # was sent with other escapes, for example %2F, fails verification.
            return quote(decoded.encode("latin-1"), safe=_PATH_SAFE) + "?" + query
        raw_path, _, raw_query = raw.partition("?")
        if (not raw_path.startswith("/") or raw_query != query
                or unquote_to_bytes(raw_path.encode("latin-1")) != decoded.encode("latin-1")):
            raise _Unverifiable("the request target and PATH_INFO or QUERY_STRING differ")
        return raw

    def _read_body(self, environ: dict[str, Any]) -> bytes | None:
        """Read the body and put it back. Return None if it is too large."""
        stream, terminated = environ["wsgi.input"], environ.get("wsgi.input_terminated")
        declared = environ.get("CONTENT_LENGTH") or ""
        # int() alone also accepts "+5", "-5" and "1_0"
        valid = declared.isascii() and declared.isdigit() and len(declared) < 20
        if declared and not valid:
            raise _Unverifiable("invalid Content-Length")
        if environ.get("HTTP_TRANSFER_ENCODING"):
            if not terminated:
                raise _Unverifiable("the server does not decode chunked bodies")
            valid = False
        if valid and int(declared) > self.max_body:
            return None  # nothing was read, so the app still has the whole stream

        # Without a length or an end marker there is no body, and reading could block for ever
        limit = int(declared) if valid else self.max_body + 1 if terminated else 0
        data = bytearray()
        while len(data) < limit and (part := stream.read(min(65536, limit - len(data)))):
            data += part
        body = bytes(data)
        if len(body) > self.max_body:
            environ["wsgi.input"] = io.BufferedReader(_Prefixed(body, stream))
            return None
        environ["wsgi.input"] = io.BytesIO(body)
        if valid and len(body) < limit:
            raise _Unverifiable("the body is shorter than Content-Length")
        # The body is now complete. Django reads only Content-Length bytes, so chunked bodies need one.
        environ["wsgi.input_terminated"] = True
        environ["CONTENT_LENGTH"] = str(len(body))
        environ.pop("HTTP_TRANSFER_ENCODING", None)
        return body


def _headers(environ: dict[str, Any]) -> list[tuple[str, str]]:
    headers = [(key[5:].replace("_", "-").lower(), value)
               for key, value in environ.items() if key.startswith("HTTP_")]
    # Servers use an empty text when these two were not sent
    return headers + [(key.replace("_", "-").lower(), environ[key])
                      for key in ("CONTENT_TYPE", "CONTENT_LENGTH") if environ.get(key)]


def _reject(environ: dict[str, Any], start_response: Any, status: int) -> list[bytes]:
    # The reason stays in the server log: it would help an attacker
    line, error = _ERRORS[status]
    payload = json.dumps({"error": error}).encode()
    start_response(line, [("Content-Type", "application/json"), ("Content-Length", str(len(payload)))])
    return [] if environ["REQUEST_METHOD"] == "HEAD" else [payload]
