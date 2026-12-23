"""A store in PostgreSQL, shared by servers on several machines. Needs psycopg 3."""

from __future__ import annotations

import os
import queue
import re
import threading
import time
import weakref
from collections.abc import Callable
from typing import TYPE_CHECKING, Any, TypeVar

if TYPE_CHECKING:
    import psycopg

T = TypeVar("T")

_CLEANUP_BATCH = 1000
# Notice a dead network early. A value in the connection string wins. tcp_user_timeout
# has no effect on Windows. No setting here covers a server that is frozen but connected.
_CONNECT_DEFAULTS = {"connect_timeout": 5, "keepalives_idle": 30, "tcp_user_timeout": 10_000}


class PostgresStore:
    """Every database error is raised, so a failure never accepts a request.

    `connect` is a connection string, or a function that returns a new psycopg
    connection (for example to fetch a short-lived password). The store owns
    these connections and shares them between threads, one thread at a time.

    `clock_skew` is how many seconds a used nonce is kept after it expires. It
    must be larger than the clock difference between any two servers: otherwise
    a fast server deletes a nonce that a slow server would still accept. The
    verifier already adds 600 seconds, and this comes on top of them. Do not
    use 0: a request that waits for the database needs this margin too.
    """

    def __init__(self, connect: str | Callable[[], psycopg.Connection[Any]], *,
                 max_connections: int = 10, timeout: float = 5, table_prefix: str = "is_agent_mine_",
                 clock_skew: float = 60, cleanup_interval: float = 60) -> None:
        try:
            import psycopg
            from psycopg.rows import tuple_row
        except ImportError as e:
            raise ImportError("PostgresStore needs psycopg 3: pip install 'psycopg[binary]>=3.1.12'") from e
        if not re.fullmatch(r"[a-z_][a-z0-9_]{0,39}", table_prefix):
            raise ValueError("table_prefix must be 1 to 40 lowercase letters, digits or _")
        if max_connections < 1 or not clock_skew >= 0 or not cleanup_interval >= 0:
            raise ValueError("max_connections must be at least 1; clock_skew and cleanup_interval at least 0")

        if isinstance(connect, str):
            options = {**_CONNECT_DEFAULTS, **psycopg.conninfo.conninfo_to_dict(connect)}
            # PgBouncer can break prepared statements, so do not use them
            self._factory = lambda: psycopg.connect(autocommit=True, prepare_threshold=None, **options)
        else:
            self._factory = connect
        self._lost, self._row = psycopg.OperationalError, tuple_row
        self._max, self._timeout, self._closed = max_connections, timeout, False
        self._skew, self._interval, self._next_cleanup = clock_skew, cleanup_interval, 0.0
        self._nonces, self._revoked = table_prefix + "nonces", table_prefix + "revoked"
        self._reset()
        if hasattr(os, "register_at_fork"):
            # Two processes on one connection could read each other's answers
            reset = weakref.WeakMethod(self._reset)
            os.register_at_fork(after_in_child=lambda: (f := reset()) and f())
        self._run(self._create_tables)

    def use_nonce(self, nonce: str, expires: float, now: float) -> bool:
        def work(cur: Any) -> bool:
            self._cleanup(cur, now)
            # Naming the column makes this fail if the table has no unique index
            cur.execute(f"INSERT INTO {self._nonces} (nonce, expires) VALUES (%s, %s) "
                        "ON CONFLICT (nonce) DO NOTHING", (nonce, float(expires)))
            return cur.rowcount == 1
        return self._run(work)

    def min_generation(self, kind: str, id: str) -> int:
        def work(cur: Any) -> int:
            cur.execute(f"SELECT min_generation FROM {self._revoked} WHERE kind = %s AND id = %s", (kind, id))
            row = cur.fetchone()
            return row[0] if row else 1
        return self._run(work)

    def revoke(self, kind: str, id: str, generation: int) -> None:
        def work(cur: Any) -> None:
            cur.execute(f"INSERT INTO {self._revoked} AS r (kind, id, min_generation) VALUES (%s, %s, %s) "
                        "ON CONFLICT (kind, id) DO UPDATE "
                        "SET min_generation = GREATEST(r.min_generation, excluded.min_generation)",
                        (kind, id, generation + 1))
        self._run(work)

    def close(self) -> None:
        self._closed = True
        self._drain()

    def _reset(self) -> None:
        # One slot per allowed connection. None is a slot that is not connected yet
        self._slots: queue.LifoQueue[Any] = queue.LifoQueue()
        for _ in range(self._max):
            self._slots.put(None)
        self._cleanup_lock = threading.Lock()

    def _drain(self) -> None:
        while True:
            try:
                conn = self._slots.get_nowait()
            except queue.Empty:
                return
            if conn is not None:
                conn.close()

    def _run(self, work: Callable[[Any], T]) -> T:
        """Run work(cursor) on a connection that no other thread uses."""
        if self._closed:
            raise RuntimeError("the store is closed")
        try:
            conn = self._slots.get(timeout=self._timeout)
        except queue.Empty:
            raise TimeoutError(f"all {self._max} database connections are busy") from None
        try:
            if conn is not None:
                try:
                    return self._execute(conn, work)
                except self._lost:
                    if not conn.closed:
                        raise
                    # The connection died, perhaps while it was idle. One retry is
                    # safe: if the lost INSERT was saved, the retry reports a replay
                    conn = None
            conn = self._factory()
            if not conn.autocommit:
                conn.autocommit = True
            return self._execute(conn, work)
        except BaseException:
            # The state of this connection is not certain, so do not use it again
            if conn is not None:
                conn.close()
                conn = None
            raise
        finally:
            self._slots.put(conn)
            if self._closed:
                self._drain()

    def _execute(self, conn: Any, work: Callable[[Any], T]) -> T:
        with conn.cursor(row_factory=self._row) as cur:
            return work(cur)

    def _create_tables(self, cur: Any) -> None:
        # Look first, so that a role without the CREATE privilege can use existing tables
        def missing() -> bool:
            cur.execute("SELECT to_regclass(%s) IS NULL OR to_regclass(%s) IS NULL", (self._nonces, self._revoked))
            return cur.fetchone()[0]

        if not missing():
            return
        with cur.connection.transaction():
            # CREATE TABLE IF NOT EXISTS alone can fail when two servers run it together
            cur.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (self._nonces,))
            if not missing():
                return
            cur.execute(f'CREATE TABLE IF NOT EXISTS {self._nonces} '
                        '(nonce TEXT COLLATE "C" PRIMARY KEY, expires DOUBLE PRECISION NOT NULL)')
            cur.execute(f"CREATE INDEX IF NOT EXISTS {self._nonces}_expires ON {self._nonces} (expires)")
            cur.execute(f'CREATE TABLE IF NOT EXISTS {self._revoked} (kind TEXT COLLATE "C", id TEXT COLLATE "C", '
                        "min_generation BIGINT NOT NULL, PRIMARY KEY (kind, id))")

    def _cleanup(self, cur: Any, now: float) -> None:
        """At most once per interval, delete a limited number of old rows."""
        if time.monotonic() < self._next_cleanup or not self._cleanup_lock.acquire(blocking=False):
            return
        try:
            self._next_cleanup = time.monotonic() + self._interval
            # LEAST: a server whose clock is too fast cannot delete early.
            # SKIP LOCKED: servers that clean up together do not wait for each other
            cur.execute(
                f"DELETE FROM {self._nonces} WHERE nonce IN (SELECT nonce FROM {self._nonces} "
                "WHERE expires < LEAST(%s, extract(epoch FROM now())::float8) - %s "
                "ORDER BY expires LIMIT %s FOR UPDATE SKIP LOCKED)",
                (float(now), float(self._skew), _CLEANUP_BATCH))
            if cur.rowcount == _CLEANUP_BATCH:
                self._next_cleanup = 0.0  # more is left: continue on the next request
        finally:
            self._cleanup_lock.release()
