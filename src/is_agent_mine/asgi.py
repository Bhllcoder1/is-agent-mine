"""ASGI middleware for FastAPI, Starlette and other ASGI servers."""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import Iterable
from typing import Any
from urllib.parse import quote

from .core import Origin, Reason, Result, Verifier

log = logging.getLogger("is_agent_mine")

_STATUS = {Reason.BODY_TOO_LARGE: 413, Reason.STORE_ERROR: 503}
_ERRORS = {401: "request_not_verified", 413: "request_too_large", 503: "verification_unavailable"}


def _path(scope: Any) -> str:
    if scope.get("raw_path"):
        return scope["raw_path"].split(b"?")[0].decode("latin-1")
    # raw_path is optional. Encode the decoded path again: a "?" in it is part
    # of the path, and text that is not valid must not match a signature.
    return quote(scope["path"], safe="/:@!$&'()*+,;=~", errors="surrogatepass")


class AgentMineMiddleware:
    """Put a Result in request.state.is_agent_mine.

    enforce=False only logs unverified requests; enforce=True rejects them.
    """

    def __init__(self, app: Any, verifier: Verifier, *, enforce: bool = False,
                 exempt: Iterable[str] = (), max_body: int = 10 * 1024 * 1024) -> None:
        self.app, self.verifier, self.enforce = app, verifier, enforce
        self.exempt, self.max_body = frozenset(exempt), max_body

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] not in ("http", "websocket") or scope["path"] in self.exempt:
            await self.app(scope, receive, send)
            return

        headers = [(k.decode("latin-1"), v.decode("latin-1")) for k, v in scope["headers"]]
        # Without a usable header the body changes nothing, so do not read it here
        reason = self.verifier.check_header(headers)
        first = None
        if reason is None:
            body, more = bytearray(), scope["type"] == "http"
            while more and len(body) <= self.max_body:
                message = await receive()
                if message["type"] != "http.request":
                    return  # the client disconnected before the body was complete
                body += message.get("body", b"")
                more = message.get("more_body", False)
            if scope["type"] == "http":
                # One message, because an attacker can send a body in very many small ones
                first = {"type": "http.request", "body": bytes(body), "more_body": more}
            if len(body) > self.max_body:
                reason = Reason.BODY_TOO_LARGE
            del body

        if reason is not None:
            result = Result(Origin.UNKNOWN, reason)
        else:
            query = scope.get("query_string", b"").decode("latin-1")
            # Stores can block, so keep them off the event loop
            result = await asyncio.to_thread(
                self.verifier.verify, scope.get("method", "GET"), f"{_path(scope)}?{query}", headers,
                first["body"] if first else b"")

        scope.setdefault("state", {})["is_agent_mine"] = result
        if not result.verified:
            log.warning("unverified request path=%.200r reason=%s enforced=%s",
                        scope["path"], result.reason.value, self.enforce)
            if self.enforce:
                await self._reject(scope, send, _STATUS.get(result.reason, 401))
                return

        async def replay() -> Any:
            nonlocal first
            message, first = first, None
            return message or await receive()

        await self.app(scope, replay, send)

    @staticmethod
    async def _reject(scope: Any, send: Any, status: int) -> None:
        if scope["type"] == "websocket":
            await send({"type": "websocket.close", "code": 1008})
            return
        # The reason stays in the server log: it would help an attacker
        payload = json.dumps({"error": _ERRORS[status]}).encode()
        await send({"type": "http.response.start", "status": status, "headers": [
            (b"content-type", b"application/json"), (b"content-length", str(len(payload)).encode())]})
        await send({"type": "http.response.body", "body": payload})
