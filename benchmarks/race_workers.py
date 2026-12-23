"""Send one signed request many times at once to several uvicorn worker processes that share
one SQLite file. Exactly one copy must be accepted. Run: python benchmarks/race_workers.py

Exit code 1 means that a round accepted zero copies or more than one.
"""

import argparse
import http.client
import json
import sys
import tempfile
import threading
from collections import Counter
from pathlib import Path

from common import header, token, uvicorn_server

from is_agent_mine import HEADER, SQLiteStore

TARGET, BODY = "/v1/messages", b'{"message":"pay once"}'


def ask(connection, headers):
    connection.request("POST", TARGET, BODY, headers)
    return json.loads(connection.getresponse().read())


def connect(port, workers, per_worker):
    """Open connections until every worker process holds `per_worker` of them.

    A connection stays with the process that accepted it, so each round really
    reaches all processes."""
    chosen, spare = {}, []
    for _ in range(workers * per_worker * 50):
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
        group = chosen.setdefault(ask(connection, {})["pid"], [])
        (group if len(group) < per_worker else spare).append(connection)
        if len(chosen) == workers and all(len(g) == per_worker for g in chosen.values()):
            break
    for connection in spare:
        connection.close()
    return chosen


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--copies", type=int, default=4, help="copies of the request for each worker")
    parser.add_argument("--rounds", type=int, default=200)
    parser.add_argument("--separate-memory", action="store_true",
                        help="give each process its own MemoryStore: must FAIL, which shows that this script finds errors")
    args = parser.parse_args()

    header("one signed request, sent many times at once")
    folder = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
    database = str(Path(folder.name, "race.db"))
    # Create the file first: processes that create it at the same time can fail with "database is locked"
    SQLiteStore(database).close()
    with folder, uvicorn_server({"BENCH_STORE": "memory" if args.separate_memory else database},
                                workers=args.workers) as port:
        groups = connect(port, args.workers, args.copies)
        connections = [c for group in groups.values() for c in group]
        if len(groups) < args.workers or len(connections) < args.workers * args.copies:
            print(f"INVALID: only { {pid: len(g) for pid, g in groups.items()} } connections for each process")
            return 2
        answers = [None] * len(connections)
        headers = {}
        barrier = threading.Barrier(len(connections) + 1)

        def send(index):
            for _ in range(args.rounds):
                barrier.wait()  # the main thread has a new request ready
                barrier.wait()  # all threads continue together
                try:
                    answers[index] = ask(connections[index], headers)
                except Exception as e:  # reported as a failed round
                    answers[index] = {"reason": f"error: {e!r}", "pid": None}
                barrier.wait()

        threads = [threading.Thread(target=send, args=(i,), daemon=True) for i in range(len(connections))]
        for thread in threads:
            thread.start()
        accepted, reasons, winners = Counter(), Counter(), Counter()
        for _ in range(args.rounds):
            headers = {HEADER: token("POST", TARGET, BODY)}
            barrier.wait()
            barrier.wait()
            barrier.wait()
            ok = [a for a in answers if a["reason"] == "ok"]
            accepted[len(ok)] += 1
            reasons.update(a["reason"] for a in answers)
            winners.update(a["pid"] for a in ok)
        for thread in threads:
            thread.join()
        for connection in connections:
            connection.close()

    print(f"{args.workers} worker processes, {len(connections)} copies for each request, {args.rounds} requests")
    print(f"accepted copies: requests  {dict(accepted)}")
    print(f"answers                    {dict(reasons)}")
    print(f"accepted by each process   {sorted(winners.values(), reverse=True)}")
    good = accepted == {1: args.rounds} and set(reasons) <= {"ok", "replayed"}
    print("PASS: exactly one copy of every request was accepted" if good else "FAIL")
    return 0 if good else 1


if __name__ == "__main__":
    sys.exit(main())
