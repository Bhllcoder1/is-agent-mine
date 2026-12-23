"""Write spec/vectors.json. Clients in every language must reproduce it."""

import base64
import json
from pathlib import Path

from is_agent_mine import FieldRule, KeyRing, Policy, sign

MASTER = bytes(range(32))
NOW = 1_800_000_000
DEFAULT = ["content-encoding", "content-type"]
ANY = {"client": FieldRule(), "note": FieldRule()}

CASES = [
    # name, kind, id, owner, generation, signed_headers, method, target, headers, body, fields
    ("simple get", "user", "alice", "", 1, [], "GET", "/v1/models", [], b"", {}),
    ("post with body", "user", "alice", "", 1, [], "POST", "/v1/messages", [], b'{"m":"Hello"}', {"client": "cli"}),
    ("agent with owner", "agent", "bot", "alice", 3, [], "POST", "/v1/messages", [], b"{}", {"client": "sdk"}),
    ("query kept as sent", "user", "alice", "", 1, [], "GET", "/s?b=2&a=1&a=%20x&e=", [], b"", {}),
    ("empty query", "user", "alice", "", 1, [], "GET", "/s?", [], b"", {}),
    ("second question mark", "user", "alice", "", 1, [], "GET", "/s?a=b?c", [], b"", {}),
    ("encoded path", "user", "alice", "", 1, [], "GET", "/a%2Fb/%C3%BC", [], b"", {}),
    ("lowercase method", "user", "alice", "", 1, [], "post", "/", [], b"", {}),
    ("signed headers", "user", "alice", "", 1, ["X-B", "x-a", "x-absent"], "GET", "/",
     [["X-A", " 1 "], ["x-b", "2"], ["X-B", "3"], ["x-other", "9"]], b"", {}),
    ("empty signed header", "user", "alice", "", 1, ["x-a"], "GET", "/", [["x-a", ""]], b"", {}),
    ("unicode id and field", "agent", "ay\u015fe-\U0001F916", "\u015firket", 1, [], "GET", "/", [], b"", {"note": "\u00fc \"\\ /"}),
    ("binary body", "user", "alice", "", 1, [], "PUT", "/f", [], bytes(range(256)), {}),
    ("only spaces and tabs are trimmed", "user", "alice", "", 1, ["x-a"], "GET", "/", [["x-a", " \t 1 \t2\t "]], b"", {}),
    ("no-break space is kept", "user", "alice", "", 1, ["x-a"], "GET", "/", [["x-a", "\u00a01\u00a0 "]], b"", {}),
    ("non-ascii header value", "user", "alice", "", 1, ["x-a"], "GET", "/", [["x-a", "M\u00fcnchen"]], b"", {}),
    ("content type signed", "user", "alice", "", 1, DEFAULT, "POST", "/v1/messages",
     [["Content-Type", "application/json"]], b"{}", {}),
    ("default headers absent", "user", "alice", "", 1, DEFAULT, "GET", "/", [], b"", {}),
]


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def build() -> dict:
    ring, out = KeyRing({"k1": MASTER}), []
    for name, kind, id_, owner, gen, signed, method, target, headers, body, fields in CASES:
        cred = ring.issue(kind, id_, owner=owner, generation=gen)
        policy = Policy("example-api", signed_headers=signed, fields=ANY)
        token = sign(cred, policy, method, target, [tuple(h) for h in headers], body,
                     fields=fields, now=NOW, nonce="nonce-1")
        _, claims, signature = token.split(".")
        out.append({
            "name": name, "credential": json.loads(cred.to_json()), "policy": policy.to_dict(),
            "method": method, "target": target, "headers": headers, "body_base64url": b64(body),
            "fields": fields, "ts": NOW, "nonce": "nonce-1",
            "claims": claims, "signature": signature, "token": token,
        })
    return {"version": "v1", "master_keys": {"k1": b64(MASTER)}, "vectors": out}


if __name__ == "__main__":
    Path(__file__).with_name("vectors.json").write_text(
        json.dumps(build(), indent=2) + "\n", encoding="utf-8", newline="\n")
