"""
Input Deduplication Layer.

Sits BEFORE the analysis pipeline.  Hashes each normalized event by
(user, src_ip, action, 5-minute time bucket) and returns the cached
result if we've seen the exact same event recently.

This avoids burning LLM time on true duplicates (e.g., the same
firewall log line forwarded by two collectors).

Thread-safe via threading.Lock.
"""

from __future__ import annotations

import hashlib
import threading
from collections import OrderedDict
from datetime import datetime
from typing import Any, Optional

from src.models.event import NormalizedEvent
from config.settings import DEDUP_WINDOW_SECONDS, DEDUP_MAX_CACHE


class DeduplicationResult:
    """Result of a dedup check."""

    def __init__(
        self,
        is_duplicate: bool,
        dedup_key: str,
        cached_result: Optional[dict[str, Any]] = None,
    ):
        self.is_duplicate = is_duplicate
        self.dedup_key = dedup_key
        self.cached_result = cached_result  # The saved IngestResponse dict


class _CacheEntry:
    """One entry in the dedup cache."""
    __slots__ = ("result", "timestamp", "hit_count")

    def __init__(self, result: dict[str, Any], timestamp: float):
        self.result = result
        self.timestamp = timestamp
        self.hit_count = 1


class EventDeduplicator:
    """
    In-memory LRU dedup cache.

    Key = SHA-256(user || src_ip || action || 5-min-bucket)
    Value = cached IngestResponse dict

    Entries expire after DEDUP_WINDOW_SECONDS (default 300s).
    Cache capped at DEDUP_MAX_CACHE entries (LRU eviction).
    """

    def __init__(
        self,
        window_seconds: int = DEDUP_WINDOW_SECONDS,
        max_cache: int = DEDUP_MAX_CACHE,
    ):
        self.window_seconds = window_seconds
        self.max_cache = max_cache
        self._cache: OrderedDict[str, _CacheEntry] = OrderedDict()
        self._lock = threading.Lock()
        self._stats = {"hits": 0, "misses": 0, "evictions": 0}

    # ─── Public API ───────────────────────────────────────

    def check(self, event: NormalizedEvent) -> DeduplicationResult:
        """
        Check if this event is a duplicate.

        Returns DeduplicationResult with is_duplicate=True and cached_result
        if the same event was processed within the dedup window.
        """
        key = self._hash_event(event)
        now = datetime.utcnow().timestamp()

        with self._lock:
            self._evict_expired(now)

            if key in self._cache:
                entry = self._cache[key]
                entry.hit_count += 1
                # Move to end (most recently used)
                self._cache.move_to_end(key)
                self._stats["hits"] += 1
                return DeduplicationResult(
                    is_duplicate=True,
                    dedup_key=key,
                    cached_result=entry.result,
                )

            self._stats["misses"] += 1
            return DeduplicationResult(is_duplicate=False, dedup_key=key)

    def store(self, event: NormalizedEvent, result: dict[str, Any]) -> None:
        """Store a processed result for future dedup."""
        key = self._hash_event(event)
        now = datetime.utcnow().timestamp()

        with self._lock:
            if key in self._cache:
                # Update existing
                self._cache[key].result = result
                self._cache[key].timestamp = now
                self._cache.move_to_end(key)
            else:
                # New entry
                self._cache[key] = _CacheEntry(result=result, timestamp=now)
                # LRU eviction
                while len(self._cache) > self.max_cache:
                    self._cache.popitem(last=False)
                    self._stats["evictions"] += 1

    @property
    def stats(self) -> dict[str, Any]:
        with self._lock:
            return {
                **self._stats,
                "cache_size": len(self._cache),
                "hit_rate": (
                    self._stats["hits"] / max(self._stats["hits"] + self._stats["misses"], 1)
                ),
            }

    def clear(self) -> None:
        with self._lock:
            self._cache.clear()

    # ─── Internal ─────────────────────────────────────────

    def _hash_event(self, event: NormalizedEvent) -> str:
        """
        Compute dedup hash.  Same user + same IP + same action within
        the same 5-minute time bucket → same hash.
        """
        # 5-minute bucket: floor timestamp to nearest 5 min
        ts = event.timestamp
        bucket = ts.replace(
            minute=(ts.minute // 5) * 5, second=0, microsecond=0
        )

        raw = f"{event.user or ''}|{event.src_ip or ''}|{event.action}|{bucket.isoformat()}"
        return hashlib.sha256(raw.encode()).hexdigest()[:16]  # 16 hex chars is plenty

    def _evict_expired(self, now: float) -> None:
        """Remove entries older than the dedup window."""
        cutoff = now - self.window_seconds
        # OrderedDict is insertion-ordered; oldest are at the front
        while self._cache:
            key, entry = next(iter(self._cache.items()))
            if entry.timestamp < cutoff:
                self._cache.popitem(last=False)
                self._stats["evictions"] += 1
            else:
                break
