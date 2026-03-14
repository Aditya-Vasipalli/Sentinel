"""
Graceful Degradation Engine.

Manages 4 operational tiers based on LLM health:

  Tier 1 — FULL:      fast + full slow LLM + LLM governor reasoning
  Tier 2 — SHORT:     fast + abbreviated slow LLM (short prompt)
  Tier 3 — FAST_ONLY: fast analysis only, no LLM at all
  Tier 4 — CACHE:     parse + dedup cache lookup only (emergency)

Auto-downgrades when Ollama times out or returns errors.
Auto-recovers by periodically re-testing Ollama connectivity.

Thread-safe singleton.
"""

from __future__ import annotations

import threading
import time
from datetime import datetime
from enum import Enum
from typing import Any, Optional

from config.settings import LLM_HEALTH_CHECK_INTERVAL, LLM_TIMEOUT_SECONDS


class DegradationTier(str, Enum):
    FULL = "tier1_full"          # fast + full slow + LLM governor
    SHORT = "tier2_short"        # fast + short slow
    FAST_ONLY = "tier3_fast"     # fast only
    CACHE_ONLY = "tier4_cache"   # parse + cache only


# Ordering for comparisons
_TIER_RANK = {
    DegradationTier.FULL: 0,
    DegradationTier.SHORT: 1,
    DegradationTier.FAST_ONLY: 2,
    DegradationTier.CACHE_ONLY: 3,
}


class DegradationEngine:
    """
    Tracks system health and decides which operational tier to use.

    Usage:
        engine = DegradationEngine()
        tier = engine.current_tier

        # After a successful LLM call:
        engine.record_success()

        # After a failed/timed-out LLM call:
        engine.record_failure("timeout after 120s")

        # Periodically (or on /health):
        engine.try_recover()
    """

    def __init__(self):
        self._tier = DegradationTier.FULL
        self._lock = threading.Lock()
        self._consecutive_failures = 0
        self._total_failures = 0
        self._total_successes = 0
        self._last_failure_time: Optional[float] = None
        self._last_success_time: Optional[float] = None
        self._last_health_check: float = 0.0
        self._failure_reasons: list[str] = []  # last N reasons

    # ─── Current state ────────────────────────────────────

    @property
    def current_tier(self) -> DegradationTier:
        with self._lock:
            return self._tier

    @property
    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "tier": self._tier.value,
                "consecutive_failures": self._consecutive_failures,
                "total_failures": self._total_failures,
                "total_successes": self._total_successes,
                "last_failure": (
                    datetime.fromtimestamp(self._last_failure_time).isoformat()
                    if self._last_failure_time
                    else None
                ),
                "last_success": (
                    datetime.fromtimestamp(self._last_success_time).isoformat()
                    if self._last_success_time
                    else None
                ),
                "recent_errors": self._failure_reasons[-5:],
            }

    # ─── Record events ────────────────────────────────────

    def record_success(self) -> None:
        """Record a successful LLM call. May trigger tier upgrade."""
        with self._lock:
            self._consecutive_failures = 0
            self._total_successes += 1
            self._last_success_time = time.time()

            # Auto-recover: 2 consecutive successes → upgrade one tier
            if _TIER_RANK[self._tier] > 0:
                self._upgrade()

    def record_failure(self, reason: str = "unknown") -> None:
        """Record a failed LLM call. May trigger tier downgrade."""
        with self._lock:
            self._consecutive_failures += 1
            self._total_failures += 1
            self._last_failure_time = time.time()
            self._failure_reasons.append(reason)
            if len(self._failure_reasons) > 20:
                self._failure_reasons = self._failure_reasons[-20:]

            # Downgrade rules:
            # 1 consecutive failure  → drop one tier
            # 3 consecutive failures → drop to FAST_ONLY
            # 5 consecutive failures → drop to CACHE_ONLY
            if self._consecutive_failures >= 5:
                self._tier = DegradationTier.CACHE_ONLY
            elif self._consecutive_failures >= 3:
                self._tier = DegradationTier.FAST_ONLY
            else:
                self._downgrade()

    def try_recover(self) -> bool:
        """
        Test Ollama connectivity and upgrade tier if healthy.
        Returns True if LLM is reachable.
        Called from /health endpoint or periodically.
        """
        now = time.time()
        with self._lock:
            if now - self._last_health_check < LLM_HEALTH_CHECK_INTERVAL:
                return self._tier in (DegradationTier.FULL, DegradationTier.SHORT)
            self._last_health_check = now

        # Test Ollama outside the lock (can be slow)
        try:
            import requests
            from config.settings import OLLAMA_BASE_URL
            resp = requests.get(f"{OLLAMA_BASE_URL}/api/tags", timeout=5)
            alive = resp.status_code == 200
        except Exception:
            alive = False

        with self._lock:
            if alive:
                if _TIER_RANK[self._tier] > 0:
                    self._upgrade()
                return True
            else:
                if _TIER_RANK[self._tier] < 2:
                    self._tier = DegradationTier.FAST_ONLY
                return False

    def force_tier(self, tier: DegradationTier) -> None:
        """Manually set a tier (for testing/admin override)."""
        with self._lock:
            self._tier = tier

    # ─── Internal ─────────────────────────────────────────

    def _upgrade(self) -> None:
        """Move up one tier (better)."""
        current_rank = _TIER_RANK[self._tier]
        if current_rank > 0:
            target_rank = current_rank - 1
            for tier, rank in _TIER_RANK.items():
                if rank == target_rank:
                    self._tier = tier
                    break

    def _downgrade(self) -> None:
        """Move down one tier (worse)."""
        current_rank = _TIER_RANK[self._tier]
        if current_rank < 3:
            target_rank = current_rank + 1
            for tier, rank in _TIER_RANK.items():
                if rank == target_rank:
                    self._tier = tier
                    break
