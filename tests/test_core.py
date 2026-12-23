import base64
import hashlib
import hmac
import json
import sqlite3
import threading
import time

import pytest

from is_agent_mine import (
    HEADER, Credential, FieldRule, KeyRing, MemoryStore, Origin, Policy, Reason, SQLiteStore, Verifier, sign,
)

NOW = 1_800_000_000
MASTER = bytes(range(32))
OTHER = bytes(range(7, 39))
POLICY = Policy(audience="test-api", signed_headers=("X-Client-Version",))
REQ = dict(method="POST", target="/v1/messages?a=1", headers={"x-client-version": "1.0"}, body=b'{"m":1}')


@pytest.fixture(params=["memory", "sqlite"])
def store(request, tmp_path):
    if request.param == "memory":
        yield MemoryStore()
    else:
        s = SQLiteStore(str(tmp_path / "s.db"))
        yield s
        s.close()


@pytest.fixture
def ring():
    return KeyRing({"k1": MASTER})


@pytest.fixture
def verifier(ring, store):
    return Verifier(ring, POLICY, store, clock=lambda: NOW)


USER_FIELDS = {"client": "cli", "client_version": "1.0"}
AGENT_FIELDS = {**USER_FIELDS, "run_id": "r1", "trigger": "schedule"}


def fields_for(cred):
    return USER_FIELDS if cred.kind is Origin.USER else AGENT_FIELDS


def signed(cred, now=NOW, policy=POLICY, fields=None, **change):
    r = {**REQ, **change}
    token = sign(cred, policy, **r, now=now, fields=fields or fields_for(cred))
    return {**r, "headers": {**r["headers"], HEADER: token}}


def test_user_and_agent(verifier, ring):
    # Turkish letters check that ids are not limited to ASCII
    r = verifier.verify(**signed(ring.issue("user", "ayşe")))
    assert (r.origin, r.id, r.verified) == (Origin.USER, "ayşe", True)
    assert r.fields == USER_FIELDS
    r = verifier.verify(**signed(ring.issue("agent", "bot", owner="ayşe")))
    assert (r.origin, r.id, r.owner) == (Origin.AGENT, "bot", "ayşe")
    assert r.fields == AGENT_FIELDS


@pytest.mark.parametrize("change", [
    {"method": "PUT"}, {"target": "/v1/other?a=1"}, {"target": "/v1/messages?a=2"},
    {"target": "/v1/messages"}, {"body": b'{"m":2}'}, {"body": b""},
])
def test_tampering(verifier, ring, change):
    r = verifier.verify(**{**signed(ring.issue("user", "u")), **change})
    assert (r.origin, r.reason, r.id) == (Origin.UNKNOWN, Reason.BAD_SIGNATURE, "")


@pytest.mark.parametrize("value", ["2.0", "", None])
def test_signed_header_tampering(verifier, ring, value):
    req = signed(ring.issue("user", "u"))
    del req["headers"]["x-client-version"]
    if value is not None:
        req["headers"]["X-Client-Version"] = value
    assert verifier.verify(**req).reason is Reason.BAD_SIGNATURE


@pytest.mark.parametrize("field,value", [("kind", "user"), ("id", "x"), ("own", "x"), ("gen", 2), ("ts", NOW + 1), ("n", "z"), ("f", USER_FIELDS)])
def test_claims_cannot_be_edited(verifier, ring, field, value):
    req = signed(ring.issue("agent", "bot", owner="u"))
    v, meta, sig = req["headers"][HEADER].split(".")
    d = json.loads(base64.urlsafe_b64decode(meta + "=" * (-len(meta) % 4)))
    d[field] = value
    meta = base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()
    req["headers"][HEADER] = f"{v}.{meta}.{sig}"
    assert verifier.verify(**req).reason is Reason.BAD_SIGNATURE


def test_agent_key_cannot_sign_as_user(verifier, ring):
    a = ring.issue("agent", "x")
    fake = Credential(Origin.USER, "x", a.key_id, a.generation, a.key)
    assert verifier.verify(**signed(fake)).reason is Reason.BAD_SIGNATURE


def test_replay(verifier, ring):
    req = signed(ring.issue("user", "u"))
    assert verifier.verify(**req).verified
    assert verifier.verify(**req).reason is Reason.REPLAYED


@pytest.mark.parametrize("offset,ok", [(-60, True), (60, True), (-61, False), (61, False)])
def test_time_window(verifier, ring, offset, ok):
    req = signed(ring.issue("user", "u"), now=NOW + offset)
    r = verifier.verify(**req)
    assert r.reason is (Reason.OK if ok else Reason.EXPIRED)


def test_no_replay_at_any_time_in_window(ring, store):
    t = [NOW]
    v = Verifier(ring, POLICY, store, clock=lambda: t[0])
    req = signed(ring.issue("user", "u"), now=NOW + 60)
    assert v.verify(**req).verified
    for t[0] in range(NOW, NOW + 200):
        assert not v.verify(**req).verified


def test_revoke_and_reissue(verifier, ring, store):
    store.revoke("user", "u", 1)
    assert verifier.verify(**signed(ring.issue("user", "u"))).reason is Reason.REVOKED
    assert verifier.verify(**signed(ring.issue("user", "u", generation=2))).verified
    assert verifier.verify(**signed(ring.issue("agent", "u"))).verified
    store.revoke("user", "u", 3)
    store.revoke("user", "u", 1)  # must not undo the later revocation
    assert verifier.verify(**signed(ring.issue("user", "u", generation=2))).reason is Reason.REVOKED


def test_rotation(ring, store):
    old = ring.issue("user", "u")
    both = KeyRing({"k1": MASTER, "k2": OTHER})
    v = Verifier(both, POLICY, store, clock=lambda: NOW)
    assert both.issue("user", "u").key_id == "k2"
    assert v.verify(**signed(old)).verified and v.verify(**signed(both.issue("user", "u"))).verified
    v = Verifier(KeyRing({"k2": OTHER}), POLICY, store, clock=lambda: NOW)
    assert v.verify(**signed(old)).reason is Reason.UNKNOWN_KEY


def test_other_company_or_audience(verifier, ring):
    other = KeyRing({"k1": bytes(range(9, 41))})
    assert verifier.verify(**signed(other.issue("user", "u"))).reason is Reason.BAD_SIGNATURE
    p = Policy(audience="other-api", signed_headers=POLICY.signed_headers)
    assert verifier.verify(**signed(ring.issue("user", "u"), policy=p)).reason is Reason.BAD_SIGNATURE


def enc(obj):
    raw = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
    return "v1." + base64.urlsafe_b64encode(raw).rstrip(b"=").decode() + ".x"


GOOD = {"kid": "k1", "kind": "user", "id": "u", "own": "", "gen": 1, "ts": NOW, "n": "n", "f": {}}


@pytest.mark.parametrize("token", [
    "", "x", "v1..", "v2.e30.x", "v1.!!.x", "v1.ü.x", "a.b.c.d", "v1." + "A" * 5000 + ".x",
    enc([]), enc({}), enc(b"[" * 2500), enc(b"\xff"),
    *[enc({**GOOD, **c}) for c in (
        {"kind": "unknown"}, {"kind": "admin"}, {"kind": []}, {"id": ""}, {"id": 5}, {"id": "a" * 201},
        {"id": "\ud800"}, {"gen": 0}, {"gen": True}, {"gen": 1.0}, {"ts": 10**400}, {"ts": -1},
        {"ts": "1"}, {"ts": float("nan")}, {"n": ""}, {"kid": None}, {"own": None}, {"f": None}, {"f": []})],
])
def test_malformed_never_raises(verifier, token):
    r = verifier.verify(**{**REQ, "headers": {HEADER: token}})
    assert (r.origin, r.reason) == (Origin.UNKNOWN, Reason.MALFORMED)


def test_missing_duplicate_and_non_ascii(verifier, ring):
    assert verifier.verify(**REQ).reason is Reason.MISSING
    t = signed(ring.issue("user", "u"))["headers"][HEADER]
    assert verifier.verify(**{**REQ, "headers": [(HEADER, t), (HEADER, t)]}).reason is Reason.MALFORMED
    assert verifier.verify(**{**REQ, "headers": {HEADER: enc(GOOD)[:-1] + "\xfc"}}).reason is Reason.BAD_SIGNATURE


def test_nonce_is_atomic(store):
    wins, gate = [], threading.Barrier(16)

    def go():
        gate.wait()
        wins.append(store.use_nonce("n", NOW + 60, NOW))

    threads = [threading.Thread(target=go) for _ in range(16)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert sorted(wins) == [False] * 15 + [True]


def test_sqlite_shared_between_connections(tmp_path):
    a, b = (SQLiteStore(str(tmp_path / "s.db")) for _ in range(2))
    assert a.use_nonce("n", NOW + 60, NOW) and not b.use_nonce("n", NOW + 60, NOW)
    a.revoke("user", "u", 4)
    assert b.min_generation("user", "u") == 5
    a.close(), b.close()


def test_matches_independent_hmac():
    """Rebuild the format by hand, so an accidental format change is noticed."""
    def pack(*parts):
        return b"".join(len(p).to_bytes(8, "big") + p for p in parts)

    def mac(key, *parts):
        return hmac.new(key, pack(*parts), hashlib.sha256).digest()

    cred = KeyRing({"k1": MASTER}).issue("agent", "bot", owner="u")
    assert cred.key == mac(MASTER, b"is-agent-mine/v1/key", b"agent", b"bot", b"u", b"1")
    _, meta, sig = sign(cred, POLICY, **REQ, now=NOW, nonce="abc", fields=AGENT_FIELDS).split(".")
    raw = mac(cred.key, b"is-agent-mine/v1/request", b"test-api", meta.encode(), b"POST", b"/v1/messages", b"a=1",
              pack(b"x-client-version", b"1", b"1.0"), hashlib.sha256(REQ["body"]).digest())
    assert sig == base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def test_secrets_stay_out_of_repr_and_keys_are_checked(ring):
    c = ring.issue("user", "u")
    assert repr(c.key) not in repr(c) and repr(MASTER) not in repr(ring)
    assert Credential.from_json(c.to_json()) == c
    entry = KeyRing.generate("k9")
    assert KeyRing.parse(entry).current == "k9"
    for bad in ("", "k1", "k1:c2hvcnQ", f"{entry},{entry}", "k1:!!"):
        with pytest.raises(ValueError):
            KeyRing.parse(bad)
    with pytest.raises(ValueError):
        ring.issue("unknown", "u")


INVALID = [
    ("user", {"client": "cli"}),                                  # required field is absent
    ("agent", USER_FIELDS),                                       # required only for agents
    ("user", {**USER_FIELDS, "client": "toaster"}),               # value is not allowed
    ("user", {**USER_FIELDS, "region": "eu"}),                    # field is not configured
    ("user", {**USER_FIELDS, "session_id": ""}),
    ("user", {**USER_FIELDS, "session_id": 5}),
    ("user", {**USER_FIELDS, "session_id": "x" * 201}),
]


@pytest.mark.parametrize("kind,fields", INVALID)
def test_field_rules_on_both_sides(verifier, ring, kind, fields):
    cred = ring.issue(kind, "x")
    with pytest.raises(ValueError):
        sign(cred, POLICY, **REQ, fields=fields)

    class Careless(Policy):
        def check_fields(self, kind, values):
            pass

    careless = Careless("test-api", POLICY.signed_headers)
    assert verifier.verify(**signed(cred, policy=careless, fields=fields)).reason is Reason.INVALID_FIELDS


def test_company_fields(ring, store):
    p = Policy("test-api", fields={"region": FieldRule(("user",), ("eu", "us")), "team": FieldRule()})
    v = Verifier(ring, p, store, clock=lambda: NOW)
    values = {"region": "eu", "team": "search"}
    assert v.verify(**signed(ring.issue("user", "u"), policy=p, fields=values)).fields == values


def test_policy_file_format():
    assert Policy.from_dict(json.loads(json.dumps(POLICY.to_dict()))) == POLICY
    assert Policy.from_dict({"audience": "a"}) == Policy("a")
    for bad in ({}, {"audience": ""}, {"audience": "a", "max_agee": 5}, {"audience": "a", "max_age": 0},
                {"audience": "a", "fields": []}, {"audience": "a", "fields": {"x": {"requird": []}}},
                {"audience": "a", "fields": {"x": {"required": ["admin"]}}},
                {"audience": "a", "fields": {"x": {"required": "user"}}},
                {"audience": "a", "fields": {"x": {"allowed": "eu"}}},
                {"audience": "a", "signed_headers": "x-a"}):
        with pytest.raises(ValueError):
            Policy.from_dict(bad)


def test_too_long_fields_fail_on_the_client(ring):
    p = Policy("a", fields={f"f{i}": FieldRule() for i in range(30)})
    with pytest.raises(ValueError, match="too long"):
        sign(ring.issue("user", "u"), p, "GET", "/", fields={f"f{i}": "x" * 200 for i in range(30)})


@pytest.mark.parametrize("value,ok", [
    (" \t1.0\t ", True), ("1.0\xa0", False), ("\x851.0", False), ("1.0\x1f", False), ("1.0\n", False)])
def test_only_spaces_and_tabs_around_header_values_are_ignored(verifier, ring, value, ok):
    req = signed(ring.issue("user", "u"))
    req["headers"]["x-client-version"] = value
    assert verifier.verify(**req).reason is (Reason.OK if ok else Reason.BAD_SIGNATURE)


@pytest.mark.parametrize("before,after", [
    ({"content-type": "application/json"}, {"content-type": "text/plain"}),
    ({"content-type": "application/json"}, {}), ({}, {"Content-Type": "text/plain"}), ({}, {"Content-Encoding": "gzip"})])
def test_content_headers_are_signed_by_default(ring, store, before, after):
    p = Policy("a", fields={})
    assert p.signed_headers == ("content-encoding", "content-type")
    v = Verifier(ring, p, store, clock=lambda: NOW)
    token = sign(ring.issue("user", "u"), p, "POST", "/", before, now=NOW)
    assert v.verify("POST", "/", {**after, HEADER: token}).reason is Reason.BAD_SIGNATURE
    assert v.verify("POST", "/", {**before, HEADER: token}).verified


@pytest.mark.parametrize("name", ["", "X-Tenant ", "x-tenant:", "x tenant", "x\n", "\ud800", "\u212aey", "\xfc", 5, None])
def test_impossible_header_names_are_errors(name):
    with pytest.raises(ValueError):
        Policy("a", signed_headers=[name])


@pytest.mark.parametrize("change", [
    {"target": "/\udcff"}, {"target": "/?\udcff"}, {"method": "\ud800"}, {"headers": {"x-client-version": "\udcff"}}])
def test_text_that_is_not_unicode_never_raises(verifier, change):
    r = {**REQ, **change}
    r["headers"] = {**r["headers"], HEADER: enc(GOOD)}
    assert verifier.verify(**r).reason is Reason.MALFORMED


@pytest.mark.parametrize("method", ["min_generation", "use_nonce"])
def test_store_error_is_a_result(ring, caplog, method):
    class Broken(MemoryStore):
        pass

    def fail(*args):
        raise RuntimeError("store is down")

    setattr(Broken, method, fail)
    r = Verifier(ring, POLICY, Broken(), clock=lambda: NOW).verify(**signed(ring.issue("user", "u")))
    assert (r.origin, r.reason, r.id) == (Origin.UNKNOWN, Reason.STORE_ERROR, "")
    assert "store is down" in caplog.text


@pytest.mark.parametrize("later", [61, 659])
def test_clock_differences_do_not_reopen_the_window(ring, store, later):
    """Another server, or a request that waited, still uses a time inside the window."""
    def at(t, policy=POLICY):
        return Verifier(ring, policy, store, clock=lambda: t)

    req = signed(ring.issue("user", "u"))
    assert at(NOW).verify(**req).verified
    assert at(NOW + later).verify(**signed(ring.issue("user", "other"), now=NOW + later)).verified
    assert at(NOW + 60).verify(**req).reason is Reason.REPLAYED
    raised = Policy(POLICY.audience, POLICY.signed_headers, max_age=600)
    assert at(NOW + 120, raised).verify(**req).reason is Reason.REPLAYED


def count(store):
    if isinstance(store, MemoryStore):
        return len(store._nonces)
    return store._db.execute("SELECT count(*) FROM nonces").fetchone()[0]


def test_cleanup_is_bounded_and_complete(store):
    for i in range(1000):
        store.use_nonce(f"old{i}", NOW, NOW)
    store.use_nonce("a", NOW + 100, NOW + 1)
    assert 1001 - 100 <= count(store) < 1001
    for i in range(20):
        store.use_nonce(f"new{i}", NOW + 100, NOW + 1)
    assert count(store) == 21


def test_sqlite_setup_waits_for_other_processes(tmp_path):
    path = str(tmp_path / "s.db")
    other = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
    other.execute("BEGIN IMMEDIATE")
    other.execute("CREATE TABLE x (y)")
    timer = threading.Timer(0.5, lambda: other.execute("COMMIT"))
    timer.start()
    SQLiteStore(path).close()
    timer.join()
    other.close()


def test_sqlite_waiting_has_a_limit(tmp_path, monkeypatch):
    s = SQLiteStore(str(tmp_path / "s.db"))
    monkeypatch.setattr("is_agent_mine.stores._TIMEOUT", 0.1)
    with s._lock:
        start = time.monotonic()
        t = threading.Thread(target=lambda: pytest.raises(sqlite3.OperationalError, s.min_generation, "user", "u"))
        t.start()
        t.join(5)
        assert not t.is_alive() and time.monotonic() - start < 5
    s.close()


def test_new_database_is_logged(tmp_path, caplog):
    path = str(tmp_path / "s.db")
    SQLiteStore(path).close()
    assert "new database" in caplog.text
    caplog.clear()
    SQLiteStore(path).close()
    assert not caplog.text


def test_weak_or_repeated_keys_are_errors():
    for keys in ({"k1": bytes(32)}, {"k1": b"a" * 40}, {"k1": MASTER, "k2": MASTER}):
        with pytest.raises(ValueError):
            KeyRing(keys)


def test_key_errors_never_print_the_key():
    a, b = KeyRing.generate("k1"), KeyRing.generate("k2")
    key, other = a[3:], b[3:]
    for text in (f"{key}:k1", f"{a},{other}:k2", f"{key}", f"k1:{key}!", f"{a},k2:{key}", f"k1:{key}k2:{other}", f"{key}:"):
        with pytest.raises(ValueError) as e:
            KeyRing.parse(text)
        assert key not in str(e.value) and other not in str(e.value)
        assert e.value.__suppress_context__ or e.value.__context__ is None


def test_damaged_credential_is_a_value_error(ring):
    good = json.loads(ring.issue("user", "u").to_json())
    for text in ("[]", "5", "{}", "[" * 100_000, json.dumps({**good, "key": ""}), json.dumps({**good, "key": "c2hvcnQ"}),
                 json.dumps({**good, "key": 5}), json.dumps({**good, "kind": []}), json.dumps({**good, "id": None})):
        with pytest.raises(ValueError):
            Credential.from_json(text)
