"""Share used nonces and revocations between servers, with Redis 6 or later."""

from __future__ import annotations

import math
import time
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    import redis

# One script, so that two administrators at the same time cannot lower the value.
# It always writes: WAIT reports success if its connection has written nothing.
_REVOKE = """
local value = ARGV[1]
local current = redis.call('GET', KEYS[1])
if current and tonumber(current) > tonumber(value) then value = current end
redis.call('SET', KEYS[1], value)
return 1
"""


class RedisStore:
    """Every error is raised. No request is accepted without an answer from Redis.

    Pass a synchronous client that reads from the primary, never from replicas.
    `clock_skew` is the largest difference, in seconds, between the clocks of any
    two servers. A nonce is kept for this much longer, because a server with a
    slow clock accepts the request for longer. The verifier already adds 600 seconds.
    `wait_replicas` makes each write fail unless this many replicas have it.
    """

    def __init__(self, client: redis.Redis, *, prefix: str = "is-agent-mine:", clock_skew: float = 60,
                 wait_replicas: int = 0, wait_ms: int = 1000) -> None:
        if not (math.isfinite(clock_skew) and clock_skew >= 1):
            raise ValueError("clock_skew must be at least 1 second")
        if wait_replicas < 0 or wait_ms < 1:  # WAIT with 0 ms would wait forever
            raise ValueError("invalid wait_replicas or wait_ms")
        self._client: Any = client
        self._prefix, self._skew = prefix, clock_skew
        self._replicas, self._wait_ms = wait_replicas, wait_ms

    @classmethod
    def from_url(cls, url: str, *, prefix: str = "is-agent-mine:", clock_skew: float = 60,
                 wait_replicas: int = 0, wait_ms: int = 1000, **options: Any) -> RedisStore:
        """Connect with short timeouts. `options` go to redis.Redis.from_url."""
        try:
            import redis
            from redis.backoff import NoBackoff
            from redis.retry import Retry
        except ImportError as e:
            raise ImportError("RedisStore.from_url needs the redis package: pip install redis") from e
        # The defaults of redis-py can block a request for almost a minute
        options = {"socket_timeout": 2, "socket_connect_timeout": 2, "retry": Retry(NoBackoff(), 1), **options}
        return cls(redis.Redis.from_url(url, **options), prefix=prefix, clock_skew=clock_skew,
                   wait_replicas=wait_replicas, wait_ms=wait_ms)

    def _key(self, *parts: str) -> bytes:
        # Encoded here, so that a client with another encoding cannot mix up two ids
        return (self._prefix + ":".join(parts)).encode("utf-8")

    def _write(self, command: str, *args: Any, **kwargs: Any) -> Any:
        if not self._replicas:
            return getattr(self._client, command)(*args, **kwargs)
        # WAIT only counts writes of its own connection, so send both together
        pipe = self._client.pipeline(transaction=False)
        getattr(pipe, command)(*args, **kwargs)
        pipe.wait(self._replicas, self._wait_ms)
        result, copies = pipe.execute()
        if copies < self._replicas:
            raise RuntimeError(f"only {copies} of {self._replicas} Redis replicas confirmed the write")
        return result

    def use_nonce(self, nonce: str, expires: float, now: float) -> bool:
        # A duration, not a date: the clock of the Redis server can also differ
        ttl_ms = math.ceil((max(0.0, expires - now) + self._skew) * 1000)
        result = self._write("set", self._key("nonce", nonce), b"1", nx=True, px=ttl_ms)
        if result is True:
            return True
        if result is None:
            return False
        # For example the coroutine of an asyncio client, which counts as true
        raise TypeError(f"unexpected answer from the Redis client: {type(result).__name__}")

    def min_generation(self, kind: str, id: str) -> int:
        value = self._client.get(self._key("min", kind, id))
        return 1 if value is None else int(value)

    def revoke(self, kind: str, id: str, generation: int) -> None:
        result = self._write("eval", _REVOKE, 1, self._key("min", kind, id), generation + 1)
        if result != 1:
            raise TypeError(f"unexpected answer from the Redis client: {type(result).__name__}")

    def check(self) -> list[str]:
        """Return problems that weaken protection without an error. Call it at startup."""
        problems = []
        policy = self._client.info("memory").get("maxmemory_policy")
        if policy != "noeviction":
            problems.append(f"maxmemory-policy is {policy}, not noeviction: Redis can delete nonces and revocations")
        seconds, micros = self._client.time()
        difference = abs(seconds + micros / 1e6 - time.time())
        if difference > self._skew / 2:  # two servers can be wrong in opposite directions
            problems.append(f"the clock differs from the Redis clock by {difference:.0f} s, "
                            f"and clock_skew is {self._skew:g} s")
        return problems

    def close(self) -> None:
        self._client.close()
