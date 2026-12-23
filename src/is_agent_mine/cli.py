"""Command line tool for keys and credentials."""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any
from urllib.parse import unquote

from .config import KEYS_VARIABLE, load_keys, write_new
from .core import KeyRing, Policy, _check_id, _check_int
from .stores import SQLiteStore


STORE_VARIABLE = "IS_AGENT_MINE_STORE"


def _open_store(db: str | None, prefix: str | None) -> Any:
    if not db:
        raise ValueError(f"give --db or set {STORE_VARIABLE}")
    if db.startswith(("redis://", "rediss://")):
        from .redis_store import RedisStore
        return RedisStore.from_url(db, **({"prefix": prefix} if prefix else {}))
    if db.startswith(("postgresql://", "postgres://")):
        from .postgres_store import PostgresStore
        return PostgresStore(db, **({"table_prefix": prefix} if prefix else {}))
    if "://" in db:
        raise ValueError("unknown database type: use a file, redis://, rediss:// or postgresql://")
    if prefix:
        raise ValueError("--prefix is only for Redis and PostgreSQL")
    if not os.path.isfile(db):
        raise FileNotFoundError(f"database not found: {db}")
    return SQLiteStore(db)


def _hide_password(text: str, db: str | None) -> str:
    if db and "://" in db:
        text = text.replace(db, "<database URL>")
        password = db.split("://", 1)[1].rpartition("@")[0].partition(":")[2]
        for secret in filter(None, (password, unquote(password))):
            text = text.replace(secret, "***")
    return text


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(prog="is-agent-mine", description="Manage keys and credentials")
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("init", help="Create is-agent-mine.json and .env in this directory")
    p.add_argument("--audience", required=True, help="Name of your API, for example acme-api-production")
    p = sub.add_parser("keygen", help="Print a new master key, for key rotation")
    p.add_argument("--key-id", default="k1")
    p = sub.add_parser("issue", help="Issue a user or agent credential (reads the master key from IS_AGENT_MINE_KEYS or .env)")
    p.add_argument("--kind", choices=["user", "agent"], required=True)
    p.add_argument("--id", required=True)
    p.add_argument("--owner", default="", help="User that the agent works for")
    p.add_argument("--generation", type=int, default=1, help="Increase by one after a revocation")
    p.add_argument("--out", help="Write to this new file instead of the screen")
    p = sub.add_parser("revoke", help="Revoke a credential")
    p.add_argument("--db", default=os.environ.get(STORE_VARIABLE),
                   help="SQLite file, redis:// or postgresql:// URL that the server uses. "
                        f"Put a URL with a password in {STORE_VARIABLE}, not on the command line")
    p.add_argument("--prefix", help="Redis key prefix or PostgreSQL table prefix, if the server does not use the default")
    p.add_argument("--kind", choices=["user", "agent"], required=True)
    p.add_argument("--id", required=True)
    p.add_argument("--generation", type=int, default=1)
    args = parser.parse_args(argv)

    try:
        if args.command == "init":
            policy = json.dumps(Policy(audience=args.audience).to_dict(), indent=2, ensure_ascii=False)
            for name in ("is-agent-mine.json", ".env"):
                if os.path.lexists(name):
                    raise FileExistsError(f"{name} already exists, nothing was changed")
            write_new(".env", f"{KEYS_VARIABLE}={KeyRing.generate('k1')}\n")
            try:
                write_new("is-agent-mine.json", policy + "\n", secret=False)
            except BaseException:
                os.unlink(".env")
                raise
            print("Created is-agent-mine.json (settings) and .env (master key: keep it secret, never commit it)")
        elif args.command == "keygen":
            print(KeyRing.generate(args.key_id))
        elif args.command == "issue":
            source = f"the environment variable {KEYS_VARIABLE}" if os.environ.get(KEYS_VARIABLE) else ".env"
            cred = load_keys().issue(args.kind, args.id, owner=args.owner, generation=args.generation)
            text = cred.to_json()
            print(f"Using master key {cred.key_id!r} from {source}", file=sys.stderr)
            if args.out:
                write_new(args.out, text + "\n")
                print(f"Created {args.out} (secret: give it only to this {args.kind})")
            else:
                print(text)
        else:
            _check_id(args.id, "id")
            _check_int(args.generation, "generation", 1, 2**31)
            try:
                store = _open_store(args.db, args.prefix)
                try:
                    lowest = store.min_generation(args.kind, args.id)
                    store.revoke(args.kind, args.id, args.generation)
                finally:
                    store.close()
            except Exception as e:  # each database has its own exceptions
                print(f"Error: nothing was confirmed as revoked: {_hide_password(str(e), args.db)}", file=sys.stderr)
                return 2
            # !a, because two ids can look the same and still be different text
            name = f"{args.kind} {args.id!a}"
            if lowest > args.generation:
                print(f"Nothing changed: {name} generation {lowest - 1} and earlier were already revoked")
            else:
                print(f"Revoked: {name} generation {args.generation} and earlier, for every owner")
            if lowest == 1:
                print("Note: this id has never been revoked before. Check that it is correct: an unknown id is not an error")
            print(f"Generation {max(lowest, args.generation + 1)} and later still work")
    except (ValueError, OSError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
