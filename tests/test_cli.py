import json
import os
import secrets
import subprocess

import pytest

from is_agent_mine import Credential, KeyRing, Policy, SQLiteStore, load_keys, load_policy
from is_agent_mine import config
from is_agent_mine.cli import main


@pytest.fixture(autouse=True)
def clean(monkeypatch, tmp_path):
    monkeypatch.delenv("IS_AGENT_MINE_KEYS", raising=False)
    monkeypatch.chdir(tmp_path)


def test_init_issue_revoke(capsys):
    assert main(["init", "--audience", "acme"]) == 0
    assert load_policy() == Policy("acme")
    secret = open(".env").read().split(":")[1].strip()
    assert secret not in capsys.readouterr().out

    assert main(["issue", "--kind", "agent", "--id", "bot", "--owner", "ayşe", "--out", "a.json"]) == 0
    cred = Credential.from_json(open("a.json", encoding="utf-8").read())
    assert cred == load_keys().issue("agent", "bot", owner="ayşe")

    assert main(["revoke", "--db", "s.db", "--kind", "agent", "--id", "bot"]) == 2
    store = SQLiteStore("s.db")
    assert main(["revoke", "--db", "s.db", "--kind", "agent", "--id", "bot"]) == 0
    assert store.min_generation("agent", "bot") == 2
    store.close()


@pytest.mark.parametrize("existing", [".env", "is-agent-mine.json"])
def test_init_never_overwrites(existing):
    with open(existing, "w") as f:
        f.write("mine")
    assert main(["init", "--audience", "acme"]) == 2
    assert os.listdir() == [existing] and open(existing).read() == "mine"


def test_issue_never_overwrites():
    main(["init", "--audience", "acme"])
    args = ["issue", "--kind", "user", "--id", "u", "--out", "u.json"]
    assert (main(args), main(args)) == (0, 2)


def test_environment_wins_over_file(monkeypatch, capsys):
    main(["init", "--audience", "acme"])
    capsys.readouterr()
    main(["keygen", "--key-id", "prod"])
    monkeypatch.setenv("IS_AGENT_MINE_KEYS", capsys.readouterr().out.strip())
    assert load_keys().current == "prod"


def test_missing_keys_and_bad_input():
    assert main(["issue", "--kind", "user", "--id", "u"]) == 2
    assert main(["init", "--audience", ""]) == 2 and os.listdir() == []
    assert main(["keygen", "--key-id", "a:b"]) == 2


def test_policy_file_default_signed_headers():
    main(["init", "--audience", "acme"])
    data = json.load(open("is-agent-mine.json"))
    assert data.pop("signed_headers") == ["content-encoding", "content-type"]
    json.dump(data, open("old.json", "w"))
    assert load_policy("old.json") == load_policy()


def test_policy_file_repeated_name_and_bom():
    with open("a.json", "w", encoding="utf-8-sig") as f:
        f.write('{"audience": "a"}')
    assert load_policy("a.json") == Policy("a")
    for text in ('{"audience": "a", "audience": "b"}',
                 '{"audience": "a", "fields": {"r": {"required": ["user"]}, "r": {}}}'):
        with open("b.json", "w") as f:
            f.write(text)
        with pytest.raises(ValueError, match="repeated"):
            load_policy("b.json")


@pytest.mark.parametrize("prefix", ["\ufeff", "export ", "\ufeffexport  ", "# comment\n"])
def test_env_file_forms(prefix):
    entry = KeyRing.generate("k7")
    with open(".env", "w", encoding="utf-8") as f:
        f.write(f"{prefix}IS_AGENT_MINE_KEYS={entry}\n#IS_AGENT_MINE_KEYS=x\n")
    assert load_keys().current == "k7"


def test_env_file_repeated_line_is_an_error():
    a, b = KeyRing.generate("k1"), KeyRing.generate("k2")
    with open(".env", "w") as f:
        f.write(f"IS_AGENT_MINE_KEYS={a}\nexport IS_AGENT_MINE_KEYS={b}\n")
    with pytest.raises(ValueError, match="more than one") as e:
        load_keys()
    assert a[3:] not in str(e.value) and b[3:] not in str(e.value)


def test_issue_says_which_key_it_used(monkeypatch, capsys):
    main(["init", "--audience", "acme"])
    capsys.readouterr()
    main(["issue", "--kind", "user", "--id", "u"])
    out = capsys.readouterr()
    assert Credential.from_json(out.out) and "'k1' from .env" in out.err
    monkeypatch.setenv("IS_AGENT_MINE_KEYS", KeyRing.generate("k1"))
    main(["issue", "--kind", "user", "--id", "u"])
    assert "'k1' from the environment variable IS_AGENT_MINE_KEYS" in capsys.readouterr().err


@pytest.mark.parametrize("failing", [".env", "is-agent-mine.json"])
def test_failed_init_leaves_nothing_behind(monkeypatch, failing):
    real = os.fdopen
    opened = []

    def fdopen(fd, *args, **kwargs):
        f = real(fd, *args, **kwargs)
        opened.append(f)
        if len(opened) == (1 if failing == ".env" else 2):
            def full(text):
                raise OSError(28, "No space left on device")
            f.write = full
        return f

    monkeypatch.setattr(config.os, "fdopen", fdopen)
    assert main(["init", "--audience", "acme"]) == 2 and os.listdir() == []
    monkeypatch.undo()


@pytest.mark.skipif(os.name != "nt", reason="Windows permissions")
def test_secret_files_are_private_on_windows(tmp_path, capsys):
    subprocess.run(["icacls", str(tmp_path), "/grant", "*S-1-5-32-545:(OI)(CI)(RX)"], check=True, capture_output=True)
    assert main(["init", "--audience", "acme"]) == 0
    main(["issue", "--kind", "user", "--id", "u", "--out", "u.json"])
    assert "Warning" not in capsys.readouterr().err
    for name in (".env", "u.json"):
        acl = subprocess.run(["icacls", name], check=True, capture_output=True, text=True, errors="replace").stdout
        # One entry, and it is not inherited
        assert acl.count(":(") == 1 and "(I)" not in acl and os.environ["USERNAME"].lower() in acl.lower(), acl
        assert open(name).read()


@pytest.mark.skipif(os.name != "nt", reason="Windows permissions")
@pytest.mark.parametrize("error", [OSError("no icacls"), subprocess.CalledProcessError(5, "icacls")])
def test_warning_when_permissions_cannot_be_set(monkeypatch, capsys, error):
    def fail(*args, **kwargs):
        raise error
    monkeypatch.setattr(config.subprocess, "run", fail)
    assert main(["init", "--audience", "acme"]) == 0
    assert "Warning: other accounts on this computer may be able to read .env" in capsys.readouterr().err
    assert load_keys()


def test_revoke_says_what_changed(capsys):
    SQLiteStore("s.db").close()

    def revoke(*args):
        code = main(["revoke", "--db", "s.db", "--kind", "user", *args])
        return code, "".join(capsys.readouterr())

    code, text = revoke("--id", "zoe\u0308", "--generation", "2")
    assert code == 0 and "never been revoked before" in text and "'zoe\\u0308'" in text
    assert "Generation 3 and later still work" in text
    code, text = revoke("--id", "zoe\u0308", "--generation", "1")
    assert code == 0 and "Nothing changed" in text and "generation 2 and earlier" in text
    code, text = revoke("--id", "zoe\u0308", "--generation", "3")
    assert code == 0 and "Revoked" in text and "never" not in text


@pytest.mark.parametrize("args", [
    ["--id", "u", "--generation", "0"], ["--id", "u", "--generation", str(2**63)], ["--id", ""], ["--id", "x" * 201]])
def test_revoke_checks_its_input(args):
    SQLiteStore("s.db").close()
    assert main(["revoke", "--db", "s.db", "--kind", "user", *args]) == 2


def test_revoke_on_a_file_that_is_not_a_database():
    with open("s.db", "w") as f:
        f.write("not a database" * 100)
    assert main(["revoke", "--db", "s.db", "--kind", "user", "--id", "u"]) == 2


@pytest.mark.parametrize("db", [None, "mysql://user:s3cret-pw@localhost/x", "missing.db"])
def test_revoke_needs_a_known_database(db, tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("IS_AGENT_MINE_STORE", raising=False)
    assert main(["revoke", *(["--db", db] if db else []), "--kind", "agent", "--id", "bot"]) == 2
    captured = capsys.readouterr()
    assert "s3cret-pw" not in captured.err and captured.out == ""
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("url", ["redis://:s3cret%2Dpw@127.0.0.1:1/0", "postgresql://u:s3cret%2Dpw@127.0.0.1:1/x"])
def test_revoke_reports_an_unreachable_server_without_the_password(url, monkeypatch, capsys):
    pytest.importorskip("redis" if url.startswith("redis") else "psycopg")
    monkeypatch.setenv("IS_AGENT_MINE_STORE", url)
    assert main(["revoke", "--kind", "agent", "--id", "bot"]) == 2
    captured = capsys.readouterr()
    assert "nothing was confirmed" in captured.err and captured.out == ""
    assert "s3cret" not in captured.err


@pytest.mark.parametrize("variable", ["IS_AGENT_MINE_TEST_REDIS_URL", "IS_AGENT_MINE_TEST_POSTGRES_URL"])
def test_revoke_in_a_shared_store(variable, monkeypatch, capsys):
    url = os.environ.get(variable)
    if not url:
        pytest.skip(f"{variable} is not set")
    from is_agent_mine.cli import _open_store
    name = "bot-" + secrets.token_hex(8)
    monkeypatch.setenv("IS_AGENT_MINE_STORE", url)
    assert main(["revoke", "--kind", "agent", "--id", name]) == 0
    assert "Revoked" in capsys.readouterr().out
    store = _open_store(url, None)
    try:
        assert store.min_generation("agent", name) == 2
    finally:
        store.close()
