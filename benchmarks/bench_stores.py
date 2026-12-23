"""MemoryStore and SQLiteStore compared. Run: python benchmarks/bench_stores.py

The stores are filled first, because a busy server holds the nonces of the last
max_age seconds. Add the names of other stores to STORES to compare them.
"""

import itertools
import tempfile
import time
from pathlib import Path

from common import header, per_call, spread

from is_agent_mine import MemoryStore, SQLiteStore

REPEATS = 15
FILL = (0, 10_000, 100_000)


def fill(store, count, now):
    if isinstance(store, SQLiteStore):  # one transaction: use_nonce() would need one for each row
        with store._db:
            store._db.executemany("INSERT INTO nonces VALUES (?, ?)", ((f"fill{i:060}", now + 3600) for i in range(count)))
    else:
        for i in range(count):
            store.use_nonce(f"fill{i:060}", now + 3600, now)


def main() -> None:
    header(f"stores, microseconds per call: median [minimum - maximum] of {REPEATS} repeats, one thread")
    print(f"{'store':>12}  {'stored':>8}  {'use_nonce, new':>32}  {'use_nonce, repeated':>32}  {'min_generation':>32}")
    with tempfile.TemporaryDirectory() as folder:
        for name, count in itertools.product(("MemoryStore", "SQLiteStore"), FILL):
            store = MemoryStore() if name == "MemoryStore" else SQLiteStore(str(Path(folder, f"{count}.db")))
            now = time.time()
            fill(store, count, now)
            counter = itertools.count()

            def new(n):
                for _ in range(n):
                    assert store.use_nonce(f"new{next(counter):061}", now + 3600, now)

            def repeated(n):
                for _ in range(n):
                    assert not store.use_nonce(f"new{0:061}", now + 3600, now)

            def lookup(n):
                for _ in range(n):
                    store.min_generation("user", "bench")

            cells = [spread(per_call(run, repeats=REPEATS)) for run in (new, repeated, lookup)]
            print(f"{name:>12}  {count:>8,}  " + "  ".join(f"{c:>32}" for c in cells))
            if isinstance(store, SQLiteStore):
                store.close()


if __name__ == "__main__":
    main()
