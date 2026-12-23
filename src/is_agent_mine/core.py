"""Signing and verification. Standard library only."""

from __future__ import annotations

import base64
import binascii
import enum
import hashlib
import hmac
import json
import logging
import re
import secrets
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from .stores import Store

log = logging.getLogger("is_agent_mine")

HEADER = "is-agent-mine-auth"
_VERSION = "v1"
_MAX_TOKEN = 4096
_MAX_ID = 200
_MIN_MASTER = 32
# Nonces are kept this many seconds longer than requests are valid. Clocks can
# differ and checks can be late, and neither may open the replay window again.
_NONCE_MARGIN = 600
_TOKEN = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")  # HTTP header names

Headers = Mapping[str, str] | Iterable[tuple[str, str]]


class Origin(str, enum.Enum):
    USER = "user"
    AGENT = "agent"
    UNKNOWN = "unknown"


class Reason(str, enum.Enum):
    OK = "ok"
    MISSING = "missing"
    MALFORMED = "malformed"
    EXPIRED = "expired"
    UNKNOWN_KEY = "unknown_key"
    REVOKED = "revoked"
    BAD_SIGNATURE = "bad_signature"
    INVALID_FIELDS = "invalid_fields"
    REPLAYED = "replayed"
    BODY_TOO_LARGE = "body_too_large"
    STORE_ERROR = "store_error"


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _unb64(text: str) -> bytes:
    raw = text.encode("ascii")
    return base64.b64decode(raw + b"=" * (-len(raw) % 4), altchars=b"-_", validate=True)


def _pack(*parts: bytes) -> bytes:
    """Length-prefix every part so that two different inputs never collide."""
    return b"".join(len(p).to_bytes(8, "big") + p for p in parts)


def _mac(key: bytes, *parts: bytes) -> bytes:
    return hmac.new(key, _pack(*parts), hashlib.sha256).digest()


def _check_id(value: object, name: str, *, empty: bool = False) -> str:
    if not isinstance(value, str) or len(value) > _MAX_ID or not (value or empty):
        raise ValueError(f"invalid {name}")
    value.encode("utf-8")  # rejects lone surrogates
    return value


def _check_int(value: object, name: str, low: int, high: int) -> int:
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f"invalid {name}")
    return value


@dataclass(frozen=True)
class Credential:
    """What a single client or agent holds. The master key is never in here."""

    kind: Origin
    id: str
    key_id: str
    generation: int
    key: bytes = field(repr=False)
    owner: str = ""

    def __post_init__(self) -> None:
        if self.kind not in (Origin.USER, Origin.AGENT):
            raise ValueError("kind must be user or agent")
        _check_id(self.id, "id")
        _check_id(self.key_id, "key_id")
        _check_id(self.owner, "owner", empty=True)
        _check_int(self.generation, "generation", 1, 2**31)
        if len(self.key) != 32:
            raise ValueError("key must have 32 bytes")

    def to_json(self) -> str:
        return json.dumps({
            "kind": self.kind.value, "id": self.id, "owner": self.owner,
            "key_id": self.key_id, "generation": self.generation, "key": _b64(self.key),
        }, ensure_ascii=False)

    @classmethod
    def from_json(cls, text: str) -> Credential:
        try:
            d = json.loads(text)
            return cls(kind=Origin(d["kind"]), id=d["id"], owner=d.get("owner", ""),
                       key_id=d["key_id"], generation=d["generation"], key=_unb64(d["key"]))
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
            # No details: they could contain the key
            raise ValueError("invalid credential") from None


class KeyRing:
    """Master keys, by key id. The last one issues; all of them verify."""

    def __init__(self, keys: Mapping[str, bytes]) -> None:
        if not keys:
            raise ValueError("at least one master key is required")
        # Errors give the position only: if id and key are swapped, the id is the secret
        for n, (key_id, key) in enumerate(keys.items(), 1):
            _check_id(key_id, "key_id")
            if len(key) < _MIN_MASTER:
                raise ValueError(f"master key entry {n} is shorter than {_MIN_MASTER} bytes (the format is id:key)")
            if len(set(key)) == 1:
                raise ValueError(f"master key entry {n} is not random")
        if len({bytes(key) for key in keys.values()}) < len(keys):
            raise ValueError("the same master key is listed under two ids")
        self._keys = dict(keys)
        self.current = list(self._keys)[-1]

    def __repr__(self) -> str:
        return f"KeyRing({list(self._keys)})"

    @staticmethod
    def generate(key_id: str) -> str:
        """Return a new entry in the format that parse() reads."""
        if not key_id or any(c in key_id for c in ":, \t\r\n"):
            raise ValueError("invalid key_id")
        return f"{key_id}:{_b64(secrets.token_bytes(32))}"

    @classmethod
    def parse(cls, text: str) -> KeyRing:
        """Read 'k1:<base64url>,k2:<base64url>', for example from an env variable."""
        keys: dict[str, bytes] = {}
        for n, item in enumerate(filter(None, (part.strip() for part in text.split(","))), 1):
            key_id, sep, value = item.partition(":")
            if not sep or key_id in keys:
                raise ValueError(f"master key entry {n} is invalid or repeats an id")
            try:
                keys[key_id] = _unb64(value)
            except ValueError:
                raise ValueError(f"master key entry {n} is not valid base64url") from None
        return cls(keys)

    def derive(self, key_id: str, kind: Origin, id: str, owner: str, generation: int) -> bytes | None:
        master = self._keys.get(key_id)
        if master is None:
            return None
        # kind and owner are inputs, so a user key can never sign as an agent
        return _mac(master, b"is-agent-mine/v1/key", kind.value.encode(), id.encode(),
                    owner.encode(), str(generation).encode())

    def issue(self, kind: Origin | str, id: str, *, owner: str = "", generation: int = 1) -> Credential:
        kind = Origin(kind)
        key = self.derive(self.current, kind, id, owner, generation)
        assert key is not None
        return Credential(kind=kind, id=id, owner=owner, key_id=self.current,
                          generation=generation, key=key)


@dataclass(frozen=True)
class FieldRule:
    """Who must send a field, and which values it accepts (None: any text)."""

    required: tuple[str, ...] = ()
    allowed: tuple[str, ...] | None = None

    def __post_init__(self) -> None:
        for name in ("required", "allowed"):
            value = getattr(self, name)
            if value is None and name == "allowed":
                continue
            if not isinstance(value, (list, tuple)):
                raise ValueError(f"{name} must be a list")
            object.__setattr__(self, name, tuple(_check_id(v, name) for v in value))
        if not set(self.required) <= {"user", "agent"}:
            raise ValueError("required can only contain 'user' and 'agent'")


BOTH = ("user", "agent")

# Useful defaults for AI products. Companies change them in is-agent-mine.json.
AI_FIELDS: Mapping[str, FieldRule] = {
    "client": FieldRule(BOTH, ("web", "cli", "ide", "mobile", "desktop", "sdk")),
    "client_version": FieldRule(BOTH),
    "organization": FieldRule(),
    "session_id": FieldRule(),
    "run_id": FieldRule(("agent",)),
    "parent_run_id": FieldRule(),
    "trigger": FieldRule(("agent",), ("user", "schedule", "agent", "api")),
}


@dataclass(frozen=True)
class Policy:
    """Settings that a company chooses. Client and server must agree on
    `audience`, `signed_headers` and `fields`."""

    audience: str
    signed_headers: tuple[str, ...] = ("content-encoding", "content-type")
    max_age: int = 60
    fields: Mapping[str, FieldRule] = field(default_factory=lambda: dict(AI_FIELDS))

    def __post_init__(self) -> None:
        for name in self.fields:
            _check_id(name, "field name")
        _check_id(self.audience, "audience")
        _check_int(self.max_age, "max_age", 1, 3600)
        if isinstance(self.signed_headers, str):
            raise ValueError("signed_headers must be a list of names")
        for name in self.signed_headers:
            if not isinstance(name, str) or not _TOKEN.fullmatch(name):
                raise ValueError(f"{name!r} is not a valid HTTP header name")
        names = tuple(sorted({h.lower() for h in self.signed_headers}))
        if HEADER in names:
            raise ValueError(f"{HEADER} cannot be a signed header")
        object.__setattr__(self, "signed_headers", names)

    def check_fields(self, kind: Origin, values: Mapping[str, str]) -> None:
        """Raise ValueError if the values do not follow the field rules."""
        for name, value in values.items():
            rule = self.fields.get(name)
            if rule is None:
                raise ValueError(f"unknown field {name!r}")
            _check_id(value, name)
            if rule.allowed is not None and value not in rule.allowed:
                raise ValueError(f"field {name!r} must be one of {list(rule.allowed)}")
        for name, rule in self.fields.items():
            if kind.value in rule.required and name not in values:
                raise ValueError(f"field {name!r} is required for {kind.value} requests")

    def to_dict(self) -> dict[str, Any]:
        return {
            "audience": self.audience, "max_age": self.max_age,
            "signed_headers": list(self.signed_headers),
            "fields": {
                name: {"required": list(rule.required),
                       "allowed": None if rule.allowed is None else list(rule.allowed)}
                for name, rule in self.fields.items()},
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Policy:
        """Unknown settings are errors, so that a typo is not silently ignored."""
        try:
            settings = dict(data)
            if "fields" in settings:
                settings["fields"] = {n: FieldRule(**r) for n, r in settings["fields"].items()}
            return cls(**settings)
        except (TypeError, AttributeError) as e:
            raise ValueError(f"invalid policy: {e}") from None


@dataclass(frozen=True)
class Result:
    origin: Origin
    reason: Reason
    id: str = ""
    owner: str = ""
    fields: Mapping[str, str] = field(default_factory=dict)

    @property
    def verified(self) -> bool:
        return self.reason is Reason.OK


def _values(headers: Headers, name: str) -> list[str]:
    items = headers.items() if isinstance(headers, Mapping) else headers
    # Only what HTTP calls whitespace: other clients must do exactly the same
    return [v.strip(" \t") for k, v in items if k.lower() == name]


def _signature(key: bytes, policy: Policy, meta: str, method: str, target: str,
               headers: list[tuple[str, str]], body: bytes) -> str:
    path, _, query = target.partition("?")
    signed: list[bytes] = []
    for name in policy.signed_headers:
        values = _values(headers, name)
        # The count separates an absent header from an empty one
        signed += [name.encode(), str(len(values)).encode(), *(v.encode() for v in values)]
    return _b64(_mac(
        key, b"is-agent-mine/v1/request", policy.audience.encode(), meta.encode(),
        method.upper().encode(), path.encode(), query.encode(),
        _pack(*signed), hashlib.sha256(body).digest(),
    ))


def _listed(headers: Headers) -> list[tuple[str, str]]:
    return list(headers.items() if isinstance(headers, Mapping) else headers)


def sign(credential: Credential, policy: Policy, method: str, target: str,
         headers: Headers = (), body: bytes = b"", *, fields: Mapping[str, str] | None = None,
         now: float | None = None, nonce: str | None = None) -> str:
    """Return the value of the Is-Agent-Mine-Auth header. `target` is path plus query."""
    values = dict(fields or {})
    policy.check_fields(credential.kind, values)
    meta = _b64(json.dumps({
        "kid": credential.key_id, "kind": credential.kind.value, "id": credential.id,
        "own": credential.owner, "gen": credential.generation,
        "ts": int(time.time() if now is None else now),
        "n": nonce or secrets.token_urlsafe(16), "f": values,
    }, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))
    sig = _signature(credential.key, policy, meta, method, target, _listed(headers), body)
    token = f"{_VERSION}.{meta}.{sig}"
    if len(token) > _MAX_TOKEN:
        raise ValueError("the field values are too long")
    return token


def _parse(headers: list[tuple[str, str]]) -> dict[str, Any] | Reason:
    """Read the Is-Agent-Mine-Auth header. Nothing in the result can be trusted yet."""
    tokens = _values(headers, HEADER)
    if not tokens:
        return Reason.MISSING
    if len(tokens) != 1 or len(tokens[0]) > _MAX_TOKEN:
        return Reason.MALFORMED
    try:
        version, meta, sig = tokens[0].split(".")
        if version != _VERSION:
            raise ValueError("unsupported version")
        d = json.loads(_unb64(meta))
        if not isinstance(d, dict):
            raise ValueError("not an object")
        kind = Origin(d["kind"])
        if kind is Origin.UNKNOWN:
            raise ValueError("invalid kind")
        _check_id(d["id"], "id")
        _check_id(d["kid"], "kid")
        _check_id(d["own"], "own", empty=True)
        _check_id(d["n"], "n")
        _check_int(d["gen"], "gen", 1, 2**31)
        _check_int(d["ts"], "ts", 0, 2**53)
        if not isinstance(d["f"], dict):
            raise ValueError("invalid fields")
    except (ValueError, KeyError, TypeError, RecursionError, binascii.Error):
        return Reason.MALFORMED
    return {**d, "kind": kind, "meta": meta, "sig": sig}


class Verifier:
    def __init__(self, keys: KeyRing, policy: Policy, store: Store,
                 *, clock: Callable[[], float] = time.time) -> None:
        self.keys, self.policy, self.store, self._clock = keys, policy, store, clock

    def check_header(self, headers: Headers) -> Reason | None:
        """Return why the header cannot be valid, or None. Needs no body, so call it before reading one."""
        parsed = _parse(_listed(headers))
        return parsed if isinstance(parsed, Reason) else None

    def verify(self, method: str, target: str, headers: Headers = (), body: bytes = b"") -> Result:
        """Never raises because of a request or a store."""
        def fail(reason: Reason) -> Result:
            # No id here: nothing in an unverified request can be trusted
            return Result(Origin.UNKNOWN, reason)

        listed = _listed(headers)
        d = _parse(listed)
        if isinstance(d, Reason):
            return fail(d)
        kind, id_, owner, generation, ts = d["kind"], d["id"], d["own"], d["gen"], d["ts"]
        now = self._clock()
        if abs(now - ts) > self.policy.max_age:
            return fail(Reason.EXPIRED)
        key = self.keys.derive(d["kid"], kind, id_, owner, generation)
        if key is None:
            return fail(Reason.UNKNOWN_KEY)
        try:
            expected = _signature(key, self.policy, d["meta"], method, target, listed, body)
        except UnicodeEncodeError:  # some frameworks turn invalid bytes into lone surrogates
            return fail(Reason.MALFORMED)
        if not hmac.compare_digest(expected.encode(), d["sig"].encode("utf-8", "replace")):
            return fail(Reason.BAD_SIGNATURE)
        # Store lookups come last, so forged requests cannot fill the store
        seen = hashlib.sha256(_pack(kind.value.encode(), id_.encode(), d["n"].encode())).hexdigest()
        try:
            if generation < self.store.min_generation(kind.value, id_):
                return fail(Reason.REVOKED)
            try:
                self.policy.check_fields(kind, d["f"])
            except ValueError:
                return fail(Reason.INVALID_FIELDS)
            if not self.store.use_nonce(seen, ts + self.policy.max_age + _NONCE_MARGIN, now):
                return fail(Reason.REPLAYED)
        except Exception:
            log.exception("the store failed, so a request could not be verified")
            return fail(Reason.STORE_ERROR)
        return Result(kind, Reason.OK, id_, owner, d["f"])
