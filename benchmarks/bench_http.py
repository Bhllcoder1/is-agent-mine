"""Latency that the ASGI middleware adds over real HTTP. Run: python benchmarks/bench_http.py

Three uvicorn servers run the same small app: without the middleware, with MemoryStore and
with SQLiteStore. One client sends one request at a time and takes the servers in turn, so
that other load on the computer affects all three. Requests are signed before the timer starts.
"""

import http.client
import json
import statistics
import tempfile
import time
from pathlib import Path

from common import KIB, MIB, header, quantile, token, uvicorn_server

from is_agent_mine import HEADER

ROUNDS, WARMUP = 300, 30
TARGET = "/v1/messages"


def request(connection, body, headers):
    start = time.perf_counter()
    connection.request("POST", TARGET, body, headers)
    data = connection.getresponse().read()
    return time.perf_counter() - start, json.loads(data)


def main() -> None:
    header(f"HTTP round trip, milliseconds, {ROUNDS} requests for each cell, one at a time")
    with tempfile.TemporaryDirectory() as folder, \
            uvicorn_server({"BENCH_STORE": "none"}) as plain, \
            uvicorn_server({"BENCH_STORE": "memory"}) as memory, \
            uvicorn_server({"BENCH_STORE": str(Path(folder, "bench.db"))}) as sqlite:
        servers = {name: http.client.HTTPConnection("127.0.0.1", port, timeout=30)
                   for name, port in (("no middleware", plain), ("MemoryStore", memory), ("SQLiteStore", sqlite))}
        print(f"{'body':>8}  {'server':>13}  {'median':>8}  {'p10':>8}  {'p90':>8}  {'p99':>8}  "
              f"{'added: median [p10 - p90]':>28}")
        for label, size, rounds in (("1 KiB", KIB, ROUNDS), ("100 KiB", 100 * KIB, ROUNDS), ("1 MiB", MIB, ROUNDS)):
            body = b"x" * size
            times = {name: [] for name in servers}
            names = list(servers)
            for i in range(WARMUP + rounds):
                for name in names[i % 3:] + names[:i % 3]:  # a different order each round
                    headers = {HEADER: token("POST", TARGET, body)}  # all servers get one, to compare equal requests
                    seconds, answer = request(servers[name], body, headers)
                    expected = None if name == "no middleware" else "ok"
                    if (answer["reason"], answer["size"]) != (expected, size):
                        raise RuntimeError(f"unexpected answer from {name}: {answer}")
                    if i >= WARMUP:
                        times[name].append(seconds * 1000)
            for name, values in times.items():
                added = ""
                if name != "no middleware":
                    # Compare inside a round: both requests were sent at almost the same moment
                    d = [a - b for a, b in zip(values, times["no middleware"])]
                    added = f"{statistics.median(d):.2f} [{quantile(d, .1):.2f} - {quantile(d, .9):.2f}]"
                print(f"{label:>8}  {name:>13}  {statistics.median(values):8.2f}  {quantile(values, .1):8.2f}  "
                      f"{quantile(values, .9):8.2f}  {quantile(values, .99):8.2f}  {added:>28}")
        for connection in servers.values():
            connection.close()


if __name__ == "__main__":
    main()
