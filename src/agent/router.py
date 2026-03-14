"""
Adaptive Model Router.

Decides which analysis tier to use based on the fast (deterministic)
analysis result.  Avoids burning GPU time on boring events.

Tiers:
  SKIP  — fast-only, no LLM at all.  <1s.
  SHORT — abbreviated LLM prompt (stripped context).  ~5-10s.
  FULL  — complete deep analysis prompt.  ~20-60s.
"""

from __future__ import annotations

from enum import Enum

from src.models.incident import AnalysisResult, SeverityLevel
from config.settings import ROUTING_SKIP_THRESHOLD, ROUTING_FULL_THRESHOLD


class AnalysisTier(str, Enum):
    SKIP = "skip"     # fast-only — no LLM
    SHORT = "short"   # abbreviated LLM pass
    FULL = "full"     # full deep analysis


class AdaptiveRouter:
    """
    Rule-based router that inspects the fast analysis output and decides
    how much LLM horsepower to throw at it.

    ROUTING SIGNAL = weighted combination of:
      0.35 × anomaly_score
      0.25 × rule_signal        (0.0 if no rules, min(matched/2, 1.0))
      0.20 × severity_signal    (low=0.0, medium=0.4, high=0.7, critical=1.0)
      0.10 × novelty_signal     (low=0.0, medium=0.5, high=1.0)
      0.10 × correlation_signal (min(correlated/3, 1.0))

    If signal < SKIP_THRESHOLD  → SKIP  (default 0.30)
    If signal >= FULL_THRESHOLD → FULL  (default 0.60)
    Otherwise                   → SHORT
    """

    _SEV_SIGNAL = {
        SeverityLevel.LOW: 0.0,
        SeverityLevel.MEDIUM: 0.4,
        SeverityLevel.HIGH: 0.7,
        SeverityLevel.CRITICAL: 1.0,
    }
    _NOV_SIGNAL = {"low": 0.0, "medium": 0.5, "high": 1.0}

    def __init__(
        self,
        skip_threshold: float = ROUTING_SKIP_THRESHOLD,
        full_threshold: float = ROUTING_FULL_THRESHOLD,
    ):
        self.skip_threshold = skip_threshold
        self.full_threshold = full_threshold

    def route(self, analysis: AnalysisResult) -> AnalysisTier:
        """Decide the analysis tier based on fast result."""
        signal = self._compute_signal(analysis)

        # Hard overrides: always go FULL for certain conditions
        if analysis.severity in (SeverityLevel.HIGH, SeverityLevel.CRITICAL):
            return AnalysisTier.FULL

        if len(analysis.matched_rules) >= 2:
            return AnalysisTier.FULL

        if analysis.novelty.value == "high":
            return AnalysisTier.FULL

        # Threshold-based routing
        if signal < self.skip_threshold:
            return AnalysisTier.SKIP
        elif signal >= self.full_threshold:
            return AnalysisTier.FULL
        else:
            return AnalysisTier.SHORT

    def _compute_signal(self, analysis: AnalysisResult) -> float:
        rule_signal = (
            min(len(analysis.matched_rules) / 2.0, 1.0)
            if analysis.matched_rules
            else 0.0
        )
        sev_signal = self._SEV_SIGNAL.get(analysis.severity, 0.0)
        nov_signal = self._NOV_SIGNAL.get(analysis.novelty.value, 0.5)
        corr_signal = (
            min(len(analysis.correlated_event_ids) / 3.0, 1.0)
            if analysis.correlated_event_ids
            else 0.0
        )

        return (
            0.35 * analysis.anomaly_score
            + 0.25 * rule_signal
            + 0.20 * sev_signal
            + 0.10 * nov_signal
            + 0.10 * corr_signal
        )
