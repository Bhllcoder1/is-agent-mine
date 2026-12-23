"""httpx integration: httpx.Client(auth=AgentMineAuth(credential, policy, fields))."""

from __future__ import annotations

import threading
from collections.abc import Callable, Generator, Mapping

import httpx

from .core import HEADER, Credential, Policy, sign


class _SignedHeaders(httpx.Headers):
    """Headers of one signed request.

    For a redirect, httpx copies the headers and can send them to another host.
    The signature is kept outside the list that is copied, so a copy never has it.
    """

    def __init__(self, headers: httpx.Headers, token: str) -> None:
        self._token = token
        super().__init__(headers)
        if HEADER in self:
            del self[HEADER]

    @property
    def raw(self) -> list[tuple[bytes, bytes]]:  # what httpx sends
        return [*super().raw, (HEADER.encode(), self._token.encode())]

    def __getitem__(self, key: str) -> str:
        return self._token if key.lower() == HEADER else super().__getitem__(key)


def _origin(url: httpx.URL) -> tuple[str, str, int | None]:
    return url.scheme, url.host, url.port  # httpx gives None for the default port


class AgentMineAuth(httpx.Auth):
    requires_request_body = True

    def __init__(self, credential: Credential, policy: Policy,
                 fields: Mapping[str, str] | Callable[[], Mapping[str, str]] = {},
                 *, origin: str | None = None) -> None:
        """Pass a function as `fields` when values change between requests.

        Requests are signed for one origin only: `origin`, for example
        "https://api.example.com", or else the origin of the first request.
        """
        self._credential, self._policy, self._fields = credential, policy, fields
        self._lock = threading.Lock()
        self._origin = None if origin is None else _origin(httpx.URL(origin))
        if self._origin and not all(self._origin[:2]):
            raise ValueError("origin must be a URL such as https://api.example.com")

    def auth_flow(self, request: httpx.Request) -> Generator[httpx.Request, httpx.Response, None]:
        with self._lock:
            self._origin = self._origin or _origin(request.url)
        if _origin(request.url) != self._origin:
            raise ValueError(f"this AgentMineAuth only signs requests for {self._origin[0]}://{self._origin[1]}"
                             ", use auth=None for other hosts")
        headers = [(k.decode("latin-1"), v.decode("latin-1")) for k, v in request.headers.raw]
        token = sign(
            self._credential, self._policy, request.method,
            request.url.raw_path.decode("ascii"), headers, request.content,
            fields=self._fields() if callable(self._fields) else self._fields)
        request.headers = _SignedHeaders(request.headers, token)
        if HEADER in httpx.Headers(request.headers):
            raise RuntimeError("this httpx version is not supported: a redirect could leak the signature")
        yield request
