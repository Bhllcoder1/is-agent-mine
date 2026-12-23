"""Helpers for the benchmark scripts. Standard library only."""

from __future__ import annotations

import os
import platform
import re
import signal
import statistics
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path

from is_agent_mine import KeyRing, Policy, sign

# A fixed key for local measurements. Never use it for a real server.
RING = KeyRing({"bench": bytes(range(32))})
POLICY = Policy(audience="benchmark")
FIELDS = {"client": "sdk", "client_version": "1"}
CREDENTIAL = RING.issue("user", "bench")
KIB, MIB = 1024, 1024 * 1024


def token(method: str, target: str, body: bytes) -> str:
    return sign(CREDENTIAL, POLICY, method, target, (), body, fields=FIELDS)


def header(title: str) -> None:
    print(f"# {title}")
    print(f"# Python {platform.python_version()}, {platform.system()} {platform.release()}, "
          f"{os.cpu_count()} logical CPUs. Rough numbers: they depend on what else is running.")


def per_call(run: Callable[[int], None], *, repeats: int, target_s: float = 0.03) -> list[float]:
    """Return seconds per call, once for each repeat. `run(n)` makes n calls."""
    n = 1
    while True:
        start = time.perf_counter()
        run(n)
        elapsed = time.perf_counter() - start
        if elapsed >= target_s or n >= 1_000_000:
            break
        n = max(n + 1, min(n * 10, int(n * target_s / max(elapsed, 1e-9) * 1.2)))
    out = []
    for _ in range(repeats):
        start = time.perf_counter()
        run(n)
        out.append((time.perf_counter() - start) / n)
    return out


def quantile(values: Sequence[float], q: float) -> float:
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int(q * len(ordered)))]


def spread(values: Sequence[float]) -> str:
    """Median [minimum - maximum] in microseconds."""
    us = [v * 1e6 for v in values]
    return f"{statistics.median(us):,.1f} [{min(us):,.1f} - {max(us):,.1f}]"


@contextmanager
def uvicorn_server(env: dict[str, str], *, workers: int = 1) -> Iterator[int]:
    """Start benchmarks/app.py in real uvicorn processes on a free local port."""
    command = [sys.executable, "-m", "uvicorn", "app:app", "--app-dir", str(Path(__file__).parent),
               "--host", "127.0.0.1", "--port", "0", "--workers", str(workers),
               "--no-access-log", "--timeout-keep-alive", "120"]
    windows = sys.platform == "win32"
    process = subprocess.Popen(
        command, env={**os.environ, **env}, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True, encoding="utf-8", errors="replace",
        creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if windows else 0, start_new_session=not windows)
    port: list[int] = []
    lines: list[str] = []
    started = threading.Event()

    def read() -> None:  # keeps the pipe empty, so that the server never blocks on it
        assert process.stdout is not None
        ready = 0
        for line in process.stdout:
            lines.append(line)
            if match := re.search(r"running on http://127\.0\.0\.1:(\d+)", line):
                port.append(int(match[1]))
            ready += "Application startup complete" in line
            if port and ready >= workers:
                started.set()
        started.set()

    threading.Thread(target=read, daemon=True).start()
    try:
        if not started.wait(30) or not port or process.poll() is not None:
            raise RuntimeError("uvicorn did not start:\n" + "".join(lines[-20:]))
        yield port[0]
    finally:
        try:
            if windows:  # a console signal can also reach this script. /T also stops the worker processes
                subprocess.run(["taskkill", "/F", "/T", "/PID", str(process.pid)], capture_output=True)
            else:
                process.terminate()
            process.wait(10)
        except subprocess.TimeoutExpired:
            if not windows:
                os.killpg(process.pid, signal.SIGKILL)
            process.wait(10)
