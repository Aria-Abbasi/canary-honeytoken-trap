"""Bounded per-address hit counters.

The tarpit tracks how many requests an address has made inside a rolling window
so it can delay each response progressively. The tracker is an OrderedDict keyed
by address, bounded by a configurable maximum, protected by a lock, and pruned
lazily on access. Evicting the least recently used address keeps memory bounded
under a spoofed source address flood.
"""

from __future__ import annotations

import threading
import time
from collections import OrderedDict, deque

MAX_HITS_PER_ADDRESS = 4096


class RateTracker:
    """Bounded per-address hit counter for the tarpit delay."""

    def __init__(self, window_seconds: int = 300, max_ips: int = 10000) -> None:
        if window_seconds < 1:
            raise ValueError("window_seconds must be positive")
        if max_ips < 1:
            raise ValueError("max_ips must be positive")
        self._window_seconds = float(window_seconds)
        self._max_ips = int(max_ips)
        self._buckets: OrderedDict[str, deque[float]] = OrderedDict()
        self._lock = threading.Lock()
        self._evictions = 0

    def step(self, key: str, now: float | None = None) -> int:
        """Record a hit and return the number of earlier hits in the window."""
        moment = time.monotonic() if now is None else now
        with self._lock:
            bucket = self._buckets.get(key)
            if bucket is None:
                while len(self._buckets) >= self._max_ips:
                    self._buckets.popitem(last=False)
                    self._evictions += 1
                bucket = deque()
                self._buckets[key] = bucket
            else:
                self._buckets.move_to_end(key)
            cutoff = moment - self._window_seconds
            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            if len(bucket) >= MAX_HITS_PER_ADDRESS:
                bucket.popleft()
            current = len(bucket)
            bucket.append(moment)
            return current

    def tracked_ips(self) -> int:
        with self._lock:
            return len(self._buckets)

    def hits_for(self, key: str) -> int:
        """Return the bounded number of recorded hits for an address."""
        with self._lock:
            bucket = self._buckets.get(key)
            return len(bucket) if bucket is not None else 0

    def evictions(self) -> int:
        with self._lock:
            return self._evictions

    def snapshot(self) -> dict[str, int]:
        with self._lock:
            return {"tracked_ips": len(self._buckets), "evictions": self._evictions}

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()
            self._evictions = 0
