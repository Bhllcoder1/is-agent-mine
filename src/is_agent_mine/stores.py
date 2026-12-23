"""Where used nonces and revocations are kept."""

from __future__ import annotations

import heapq
import logging
import os
import sqlite3
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Protocol

log = logging.getLogger("is_agent_mine")

# Each request adds one nonce and removes at most this many expired ones. The
# table still shrinks, and no request has to wait for a large cleanup.
_CLEANUP = 100
_TIMEOUT = 10  # seconds


class Store(Protocol):
    """Implement these three methods to use Redis, Postgres and so on."""

    def use_nonce(self, nonce: str, expires: float, now: float) -> bool:
        """Atomically record a nonce. Return False if it was already used."""
        ...

    def min_generation(self, kind: str, id: str) -> int:
        """Credentials with a lower generation than this are revoked."""
        ...

    def revoke(self, kind: str, id: str, generation: int) -> None:
        """Revoke this generation and every earlier one."""
        ...


class MemoryStore:
    """For tests and single-process servers. Forgets everything on restart."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._nonces: set[str] = set()
        self._expiry: list[tuple[float, str]] = []
        self._min: dict[tuple[str, str], int] = {}

    def use_nonce(self, nonce: str, expires: float, now: float) -> bool:
        with self._lock:
            for _ in range(_CLEANUP):
                if not self._expiry or self._expiry[0][0] >= now:
                    break
                self._nonces.discard(heapq.heappop(self._expiry)[1])
            if nonce in self._nonces:
                return False
            self._nonces.add(nonce)
            heapq.heappush(self._expiry, (expires, nonce))
            return True

    def min_generation(self, kind: str, id: str) -> int:
        with self._lock:
            return self._min.get((kind, id), 1)

    def revoke(self, kind: str, id: str, generation: int) -> None:
        with self._lock:
            self._min[kind, id] = max(self._min.get((kind, id), 1), generation + 1)


class SQLiteStore:
    """Shared by every process on one machine. Survives restarts."""

    def __init__(self, path: str) -> None:
        if not os.path.isfile(path) or not os.path.getsize(path):
            log.warning("new database %s: it has no earlier revocations or used requests", path)
        self._lock = threading.Lock()
        self._db = sqlite3.connect(path, check_same_thread=False, timeout=_TIMEOUT)
        deadline = time.monotonic() + _TIMEOUT
        while True:
            try:
                self._setup()
                return
            except sqlite3.OperationalError as e:
                # SQLite does not wait here when other processes start at the same time
                if "locked" not in str(e) or time.monotonic() > deadline:
                    self._db.close()
                    raise
                time.sleep(0.05)

    def _setup(self) -> None:
        self._db.execute("PRAGMA journal_mode=WAL")
        with self._db:
            self._db.execute("CREATE TABLE IF NOT EXISTS nonces (nonce TEXT PRIMARY KEY, expires REAL NOT NULL) WITHOUT ROWID")
            self._db.execute("CREATE INDEX IF NOT EXISTS nonces_expires ON nonces (expires)")
            self._db.execute("CREATE TABLE IF NOT EXISTS revoked (kind TEXT, id TEXT, min_generation INTEGER NOT NULL, PRIMARY KEY (kind, id))")

    @contextmanager
    def _locked(self) -> Iterator[None]:
        # Without a limit, waiting threads would queue behind one another
        if not self._lock.acquire(timeout=_TIMEOUT):
            raise sqlite3.OperationalError("waited too long for the database")
        try:
            yield
        finally:
            self._lock.release()

    def use_nonce(self, nonce: str, expires: float, now: float) -> bool:
        with self._locked(), self._db:
            self._db.execute("DELETE FROM nonces WHERE nonce IN "
                             "(SELECT nonce FROM nonces WHERE expires < ? LIMIT ?)", (now, _CLEANUP))
            return self._db.execute("INSERT OR IGNORE INTO nonces VALUES (?, ?)", (nonce, expires)).rowcount == 1

    def min_generation(self, kind: str, id: str) -> int:
        with self._locked():
            row = self._db.execute("SELECT min_generation FROM revoked WHERE kind = ? AND id = ?", (kind, id)).fetchone()
        return row[0] if row else 1

    def revoke(self, kind: str, id: str, generation: int) -> None:
        with self._locked(), self._db:
            self._db.execute(
                "INSERT INTO revoked VALUES (?, ?, ?) ON CONFLICT (kind, id) "
                "DO UPDATE SET min_generation = max(min_generation, excluded.min_generation)",
                (kind, id, generation + 1))

    def close(self) -> None:
        self._db.close()
