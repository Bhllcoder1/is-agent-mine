# Benchmarks

```
pip install -e ".[dev]"
python benchmarks/bench_crypto.py    # sign and verify by body size
python benchmarks/bench_stores.py    # MemoryStore and SQLiteStore
python benchmarks/bench_http.py      # what the ASGI middleware adds to a real HTTP request
python benchmarks/race_workers.py    # one request, many copies at once, several worker processes
```

Each script takes less than half a minute and uses only 127.0.0.1 and temporary files.

## Rough results

Two runs on 22 December 2026, on one Windows 11 desktop with Python 3.14 **while other programs were using it**. The two
medians show how much the numbers move. Expect other values on your server, and measure there before you decide anything.

| Measurement | Run 1, median | Run 2, median |
|---|---|---|
| `sign`, 1 KiB / 1 MiB / 10 MiB body | 0.021 / 0.37 / 3.4 ms | 0.015 / 0.31 / 2.7 ms |
| `verify` without a store, same sizes | 0.031 / 0.40 / 3.2 ms | 0.023 / 0.29 / 2.9 ms |
| New nonce, `MemoryStore` (100,000 stored) | 0.003 ms | 0.002 ms |
| New nonce, `SQLiteStore` (100,000 stored) | 2.2 ms | 1.1 ms |
| Added to a 1 KiB request, `MemoryStore` | 0.29 ms (p10-p90 0.18-0.40) | 0.26 ms (0.18-0.41) |
| Added to a 1 KiB request, `SQLiteStore` | 1.8 ms (1.4-2.4) | 1.3 ms (1.2-1.6) |
| Added to a 1 MiB request, `MemoryStore` | 2.8 ms (2.1-3.5) | 2.5 ms (1.8-3.4) |
| Added to a 1 MiB request, `SQLiteStore` | 4.5 ms (3.7-5.8) | 3.8 ms (3.1-4.8) |

- From about 1 MiB, almost all of the time in `sign` and `verify` is the SHA-256 of the body.
- `SQLiteStore` waits for the disk once for each accepted request, and one request at a time can write. This limits the
  whole server to roughly 500 to 1,000 accepted requests per second on this computer.
- `bench_http.py` sends one request at a time. It does not measure a server under load.

## The race

`race_workers.py` keeps the same number of connections open to every uvicorn worker process, and sends a copy of one
signed request on all of them at the same time. With 4 processes, 16 copies and 200 requests, exactly one copy of each
request was accepted. `--separate-memory` gives each process its own store. That run must fail, and it does: 4 copies of
each request are accepted.

This tests copies that arrive together. It does not test copies that arrive near the end of `max_age`.
