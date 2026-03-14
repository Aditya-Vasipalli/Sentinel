"""
Analysis Agent.

The central detection component. Runs anomaly detection, rule matching,
and correlation on an event, then produces a unified AnalysisResult.

Flow:
  Event → [UEBA features] → [Anomaly score] → [Rule match] → [Correlate] → AnalysisResult
"""

from __future__ import annotations

from typing import Any, Optional

from src.models.event import NormalizedEvent
from src.models.incident import (
    AnalysisResult,
    NoveltyLevel,
    SeverityLevel,
)
from src.detection.anomaly_engine import AnomalyDetector, extract_ueba_features
from src.detection.rule_engine import RuleEngine
from src.detection.correlator import CorrelationEngine


class AnalysisAgent:
    """
    Unified analysis agent.
    Combines anomaly detection, rule matching, and cross-system correlation
    into a single coherent assessment.
    """

    def __init__(
        self,
        anomaly_detector: Optional[AnomalyDetector] = None,
        rule_engine: Optional[RuleEngine] = None,
        correlator: Optional[CorrelationEngine] = None,
    ):
        self.anomaly = anomaly_detector or AnomalyDetector()
        self.rules = rule_engine or RuleEngine()
        self.correlator = correlator or CorrelationEngine()

    def analyze(
        self,
        event: NormalizedEvent,
        baseline_events: list[dict] = None,
        recent_events: list[dict] = None,
    ) -> AnalysisResult:
        """
        Run full analysis on an event.

        Args:
            event: The normalized event to analyze
            baseline_events: Historical events for this user (UEBA baseline)
            recent_events: Recent events from all sources (for correlation)

        Returns:
            AnalysisResult with anomaly score, matched rules, and correlation
        """
        baseline_events = baseline_events or []
        recent_events = recent_events or []

        # ── Step 1: Extract UEBA features ─────────────────
        ueba_features = extract_ueba_features(event, baseline_events)

        # ── Step 2: Anomaly scoring ───────────────────────
        anomaly_score, anomaly_labels = self.anomaly.score(ueba_features)

        # ── Step 3: Correlation ───────────────────────────
        correlation = self.correlator.correlate(event, recent_events)

        # ── Step 4: Rule matching (with correlation context)
        matched_rules = self.rules.evaluate(event, correlation.context)

        # ── Step 5: Determine severity ────────────────────
        severity = self._determine_severity(anomaly_score, matched_rules, correlation)

        # ── Step 6: Calculate confidence ──────────────────
        confidence = self._calculate_confidence(
            anomaly_score, matched_rules, correlation, baseline_events
        )

        # ── Step 7: Assess novelty ────────────────────────
        novelty = self._assess_novelty(anomaly_score, matched_rules, correlation)

        # ── Step 8: Telemetry completeness ────────────────
        completeness = self._telemetry_completeness(event)

        # ── Step 9: Build evidence summary ────────────────
        evidence = self._build_evidence_summary(
            event, anomaly_score, anomaly_labels, matched_rules, correlation
        )

        return AnalysisResult(
            anomaly_score=anomaly_score,
            anomaly_labels=anomaly_labels,
            matched_rules=matched_rules,
            correlated_event_ids=correlation.correlated_event_ids,
            correlation_summary=correlation.summary,
            severity=severity,
            confidence=confidence,
            novelty=novelty,
            evidence_summary=evidence,
            telemetry_completeness=completeness,
            ueba_features=ueba_features,
        )

    # ─── Severity Determination ───────────────────────────

    def _determine_severity(
        self,
        anomaly_score: float,
        matched_rules: list,
        correlation,
    ) -> SeverityLevel:
        """
        Determine incident severity from all signals.
        Takes the highest severity from any source.
        """
        severity_rank = {
            SeverityLevel.LOW: 0,
            SeverityLevel.MEDIUM: 1,
            SeverityLevel.HIGH: 2,
            SeverityLevel.CRITICAL: 3,
        }

        max_severity = SeverityLevel.LOW

        # From rules
        for rule in matched_rules:
            if severity_rank[rule.severity] > severity_rank[max_severity]:
                max_severity = rule.severity

        # From anomaly score
        if anomaly_score > 0.9:
            candidate = SeverityLevel.CRITICAL
        elif anomaly_score > 0.75:
            candidate = SeverityLevel.HIGH
        elif anomaly_score > 0.5:
            candidate = SeverityLevel.MEDIUM
        else:
            candidate = SeverityLevel.LOW
        if severity_rank[candidate] > severity_rank[max_severity]:
            max_severity = candidate

        # Boost if attack chain detected
        if correlation.chain_match:
            match_score = correlation.chain_match.get("match_score", 0)
            if match_score > 0.6 and severity_rank[max_severity] < severity_rank[SeverityLevel.HIGH]:
                max_severity = SeverityLevel.HIGH

        return max_severity

    # ─── Confidence Calculation ───────────────────────────

    def _calculate_confidence(
        self,
        anomaly_score: float,
        matched_rules: list,
        correlation,
        baseline_events: list[dict],
    ) -> float:
        """
        Calculate overall confidence in the assessment.
        Higher when multiple signals agree.
        """
        signals = []

        # Anomaly signal strength (0-1)
        signals.append(min(anomaly_score, 1.0))

        # Rule match signal (0 or 1, weighted by count)
        if matched_rules:
            rule_signal = min(len(matched_rules) / 3.0, 1.0)  # saturates at 3 rules
            signals.append(rule_signal)

        # Correlation signal
        if correlation.chain_match:
            signals.append(correlation.chain_match.get("match_score", 0.5))
        elif correlation.related_count > 0:
            signals.append(min(correlation.related_count / 10.0, 0.5))

        # Baseline maturity penalty
        baseline_penalty = 1.0
        if len(baseline_events) < 50:
            baseline_penalty = 0.8  # limited history = less confident
        if len(baseline_events) < 10:
            baseline_penalty = 0.6

        if not signals:
            return 0.3

        raw_confidence = sum(signals) / len(signals)
        return round(min(raw_confidence * baseline_penalty, 1.0), 2)

    # ─── Novelty Assessment ──────────────────────────────

    def _assess_novelty(
        self,
        anomaly_score: float,
        matched_rules: list,
        correlation,
    ) -> NoveltyLevel:
        """
        How novel is this threat?
        HIGH anomaly + NO rule matches = potentially unknown threat.
        """
        has_anomaly = anomaly_score > 0.6
        has_rules = len(matched_rules) > 0
        has_chain = correlation.chain_match is not None

        if has_anomaly and not has_rules and not has_chain:
            return NoveltyLevel.HIGH  # Unknown pattern
        if has_anomaly and has_rules:
            return NoveltyLevel.LOW  # Known, just confirmed by anomaly
        if has_anomaly and has_chain and not has_rules:
            return NoveltyLevel.MEDIUM  # Matches chain but no specific rule
        return NoveltyLevel.LOW

    # ─── Telemetry Completeness ──────────────────────────

    def _telemetry_completeness(self, event: NormalizedEvent) -> float:
        """How complete is the event data? (0-1)"""
        fields = [
            event.src_ip,
            event.dst_ip,
            event.user,
            event.hostname,
            event.action,
            event.category,
            event.outcome,
        ]
        filled = sum(1 for f in fields if f is not None)
        return round(filled / len(fields), 2)

    # ─── Evidence Summary ────────────────────────────────

    def _build_evidence_summary(
        self,
        event: NormalizedEvent,
        anomaly_score: float,
        anomaly_labels: list[str],
        matched_rules: list,
        correlation,
    ) -> str:
        """Build a human-readable evidence summary."""
        parts = []

        # Event basics
        parts.append(
            f"Event: {event.action} by user '{event.user or 'unknown'}' "
            f"from {event.src_ip or 'unknown IP'} on {event.hostname or 'unknown host'}."
        )

        # Anomaly
        if anomaly_score > 0.5:
            labels_str = ", ".join(anomaly_labels) if anomaly_labels else "general anomaly"
            parts.append(f"Anomaly score: {anomaly_score:.2f} ({labels_str}).")

        # Rules
        if matched_rules:
            rules_str = ", ".join(r.rule_name for r in matched_rules)
            parts.append(f"Matched rules: {rules_str}.")

        # Correlation
        if correlation.chain_match:
            parts.append(f"Attack chain: {correlation.chain_match['description']}.")
        elif correlation.related_count > 0:
            parts.append(f"{correlation.related_count} related events found.")

        return " ".join(parts)
