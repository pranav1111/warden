"""Rate limit: a token bucket per client (threat T6, unbounded consumption).

A bucket holds N tokens and refills at N per minute. Every request takes one, and an empty bucket means HTTP 429.
The buckets live in this process. Several Warden instances would need shared ones, for example in Redis.
"""
import time
from collections.abc import Callable


class RateLimiter:
    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self.clock = clock
        self._buckets: dict[str, tuple[float, float, int]] = {}      # name -> tokens, time of the last take, tokens per minute
        self._sweep_at = 1000

    def take(self, buckets: dict[str, int]) -> float:
        """Take one token from every bucket, or from none. Returns 0, or the seconds until a token is there.

        All or none, because a user whose own bucket is empty must not drain the bucket of everybody at the same address.
        A refused request changes nothing, so made-up user names cannot fill the memory either.
        """
        now, levels = self.clock(), {}
        for name, per_minute in buckets.items():
            tokens, at, _ = self._buckets.get(name, (per_minute, now, per_minute))
            levels[name] = min(per_minute, tokens + (now - at) * per_minute / 60)
        wait = max(((1 - level) * 60 / buckets[name] for name, level in levels.items() if level < 1), default=0.0)
        if not wait:
            self._buckets.update({name: (level - 1, now, buckets[name]) for name, level in levels.items()})
            if len(self._buckets) > self._sweep_at:                  # forget clients whose bucket is full again
                self._buckets = {k: (t, at, n) for k, (t, at, n) in self._buckets.items() if t + (now - at) * n / 60 < n}
                self._sweep_at = max(1000, 2 * len(self._buckets))
        return wait
