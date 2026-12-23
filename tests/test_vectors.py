"""Check the shared vectors with a separate implementation of the format."""

import base64
import hashlib
import hmac
import json
import runpy
from pathlib import Path

import pytest

from is_agent_mine import HEADER, KeyRing, MemoryStore, Policy, Verifier

SPEC = Path(__file__).parent.parent / "spec"
DATA = json.loads((SPEC / "vectors.json").read_text(encoding="utf-8"))


def unb64(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def pack(*parts):
    return b"".join(len(p).to_bytes(8, "big") + p for p in parts)


def mac(key, *parts):
    return hmac.new(key, pack(*parts), hashlib.sha256).digest()


def test_file_is_current():
    assert runpy.run_path(str(SPEC / "generate.py"))["build"]() == DATA


@pytest.mark.parametrize("v", DATA["vectors"], ids=lambda v: v["name"])
def test_vector(v):
    c, p, body = v["credential"], v["policy"], unb64(v["body_base64url"])
    key = mac(unb64(DATA["master_keys"][c["key_id"]]), b"is-agent-mine/v1/key", c["kind"].encode(), c["id"].encode(),
              c["owner"].encode(), str(c["generation"]).encode())
    assert key == unb64(c["key"])
    path, _, query = v["target"].partition("?")
    parts = []
    for name in sorted(h.lower() for h in p["signed_headers"]):
        values = [x.strip(" \t") for n, x in v["headers"] if n.lower() == name]
        parts += [name.encode(), str(len(values)).encode(), *(x.encode() for x in values)]
    sig = mac(key, b"is-agent-mine/v1/request", p["audience"].encode(), v["claims"].encode(), v["method"].upper().encode(),
              path.encode(), query.encode(), pack(*parts), hashlib.sha256(body).digest())
    assert unb64(v["signature"]) == sig

    verifier = Verifier(KeyRing({k: unb64(x) for k, x in DATA["master_keys"].items()}),
                        Policy.from_dict(p), MemoryStore(), clock=lambda: v["ts"])
    headers = [tuple(h) for h in v["headers"]] + [(HEADER, v["token"])]
    r = verifier.verify(v["method"], v["target"], headers, body)
    assert (r.verified, r.id, r.fields) == (True, c["id"], v["fields"])
