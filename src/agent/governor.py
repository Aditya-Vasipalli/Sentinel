"""
Governor Agent (Master Arbiter).

The decision brain. Takes BOTH fast (deterministic) and slow (LLM)
analysis results and arbitrates between them to produce a final decision.

When both models agree → high confidence, safe to automate.
When they disagree → lower confidence, escalate for human review.

Uses Ollama for reasoning when needed, falls back to deterministic logic.
"""

from __future__ import annotations

from typing import Any, Optional

from src.models.incident import (
    AnalysisResult,
    SlowAnalysisResult,
    AutomationLevel,
    GovernorDecision,
    SeverityLevel,
)
from src.agent.llm import llm_invoke_json
from config.settings import GOVERNOR_AUTO_THRESHOLD, GOVERNOR_SUGGEST_THRESHOLD


class Governor:
    """
    Arbitrates between fast + slow analysis and makes justified decisions.

    DUAL-MODEL SCORING:
    When both fast and slow results are available:

    AUTOMATION_SCORE = (
        0.20 × fast_confidence +
        0.20 × slow_confidence +
        0.20 × agreement_bonus +
        0.15 × (1 - novelty_score) +
        0.10 × telemetry_completeness +
        0.10 × rule_match_signal +
        0.05 × correlation_signal
    )

    SINGLE-MODEL FALLBACK (fast only):
    AUTOMATION_SCORE = (
        0.30 × confidence +
        0.25 × (1 - novelty_score) +
        0.20 × telemetry_completeness +
        0.15 × rule_match_signal +
        0.10 × correlation_signal
    )

    > 0.80 → AUTO-EXECUTE
    > 0.60 → SUGGEST WITH APPROVAL
    < 0.60 → ESCALATE TO HUMAN
    """

    def __init__(self, use_llm: bool = True):
        self.use_llm = use_llm

    def decide(
        self,
        analysis: AnalysisResult,
        slow_analysis: Optional[SlowAnalysisResult] = None,
    ) -> GovernorDecision:
        """
        Evaluate fast + slow analysis and produce a decision.

        Args:
            analysis: Fast (deterministic) analysis result — always required
            slow_analysis: Slow (LLM) analysis result — optional but recommended
        """
        # ── Step 1: Compute automation score ──────────────
        automation_score = self._compute_automation_score(analysis, slow_analysis)

        # ── Step 2: Apply disagreement penalty ────────────
        if slow_analysis:
            automation_score = self._apply_disagreement_penalty(
                automation_score, analysis, slow_analysis
            )

        # ── Step 3: False positive override ───────────────
        if slow_analysis and not slow_analysis.is_true_positive:
            # Slow model says FP → lower automation score, escalate
            automation_score = min(automation_score, 0.55)

        # ── Step 4: Determine automation level ────────────
        automation_level = self._classify_automation(automation_score)

        # ── Step 5: Determine priority ────────────────────
        priority = self._determine_priority(analysis, slow_analysis, automation_score)

        # ── Step 6: Map to playbook type ──────────────────
        playbook_type = self._map_playbook_type(analysis)

        # ── Step 7: Generate reasoning ────────────────────
        if self.use_llm:
            reasoning, confidence_assessment = self._llm_reasoning(
                analysis, slow_analysis, automation_score, automation_level
            )
        else:
            reasoning, confidence_assessment = self._deterministic_reasoning(
                analysis, slow_analysis, automation_score, automation_level
            )

        # ── Step 8: Determine recommended actions ─────────
        recommended_actions = self._recommend_actions(analysis, slow_analysis, automation_level)

        # needs_human = fast says danger (high/critical) but slow disagrees
        # This catches cases where fast analyzer flags a serious threat but
        # the LLM analysis contradicts it — a human must break the tie.
        needs_human = False
        if slow_analysis:
            fast_is_danger = analysis.severity in (SeverityLevel.HIGH, SeverityLevel.CRITICAL)
            slow_is_safe = slow_analysis.severity in (SeverityLevel.LOW, SeverityLevel.MEDIUM)
            slow_says_fp = not slow_analysis.is_true_positive
            if fast_is_danger and (slow_is_safe or slow_says_fp):
                needs_human = True

        return GovernorDecision(
            automation_level=automation_level,
            priority=priority,
            automation_score=round(automation_score, 3),
            reasoning=reasoning,
            confidence_assessment=confidence_assessment,
            recommended_actions=recommended_actions,
            playbook_type=playbook_type,
            needs_human=needs_human,
        )

    # ─── Automation Score ─────────────────────────────────

    def _compute_automation_score(
        self,
        analysis: AnalysisResult,
        slow: Optional[SlowAnalysisResult] = None,
    ) -> float:
        """
        Weighted score determining how safe it is to automate.
        Higher = more confidence in automation.

        Uses dual-model formula when slow analysis is available.
        """
        novelty_map = {"low": 0.0, "medium": 0.5, "high": 1.0}
        novelty_val = novelty_map.get(analysis.novelty.value, 0.5)

        # Rule match signal: stronger if more rules match
        rule_signal = min(len(analysis.matched_rules) / 3.0, 1.0) if analysis.matched_rules else 0.0

        # Correlation signal
        correlation_signal = 0.0
        if analysis.correlated_event_ids:
            correlation_signal = min(len(analysis.correlated_event_ids) / 5.0, 1.0)

        if slow:
            # ── Dual-model scoring ──
            # Agreement bonus: how much do fast and slow agree?
            agreement = self._compute_agreement(analysis, slow)

            score = (
                0.20 * analysis.confidence
                + 0.20 * slow.confidence
                + 0.20 * agreement
                + 0.15 * (1.0 - novelty_val)
                + 0.10 * analysis.telemetry_completeness
                + 0.10 * rule_signal
                + 0.05 * correlation_signal
            )
        else:
            # ── Single-model fallback ──
            score = (
                0.30 * analysis.confidence
                + 0.25 * (1.0 - novelty_val)
                + 0.20 * analysis.telemetry_completeness
                + 0.15 * rule_signal
                + 0.10 * correlation_signal
            )

        return min(score, 1.0)

    def _compute_agreement(
        self, fast: AnalysisResult, slow: SlowAnalysisResult
    ) -> float:
        """
        Measure agreement between fast and slow analysis.
        Returns 0.0 (total disagreement) to 1.0 (full agreement).
        """
        agreement = 0.0

        # Severity agreement (0.0 or 0.5 or 1.0)
        sev_rank = {"low": 0, "medium": 1, "high": 2, "critical": 3}
        fast_sev = sev_rank[fast.severity.value]
        slow_sev = sev_rank[slow.severity.value]
        sev_diff = abs(fast_sev - slow_sev)
        if sev_diff == 0:
            agreement += 0.50  # Perfect severity match
        elif sev_diff == 1:
            agreement += 0.25  # One level off

        # Confidence proximity (0.0 to 0.30)
        conf_diff = abs(fast.confidence - slow.confidence)
        agreement += max(0.0, 0.30 * (1.0 - conf_diff))

        # True positive agreement (0.0 or 0.20)
        # If fast says high confidence (>0.7) and slow says true positive → agree
        if fast.confidence > 0.7 and slow.is_true_positive:
            agreement += 0.20
        elif fast.confidence < 0.5 and not slow.is_true_positive:
            agreement += 0.20  # Both think benign

        return min(agreement, 1.0)

    def _apply_disagreement_penalty(
        self,
        score: float,
        fast: AnalysisResult,
        slow: SlowAnalysisResult,
    ) -> float:
        """Penalize automation score when models disagree significantly."""
        sev_rank = {"low": 0, "medium": 1, "high": 2, "critical": 3}
        sev_diff = abs(sev_rank[fast.severity.value] - sev_rank[slow.severity.value])

        # Big severity disagreement → force escalation territory
        if sev_diff >= 2:
            score *= 0.70  # 30% penalty

        # One model highly confident, other not → suspicious
        conf_diff = abs(fast.confidence - slow.confidence)
        if conf_diff > 0.4:
            score *= 0.85  # 15% penalty

        return score

    def _classify_automation(self, score: float) -> AutomationLevel:
        if score >= GOVERNOR_AUTO_THRESHOLD:
            return AutomationLevel.AUTO
        elif score >= GOVERNOR_SUGGEST_THRESHOLD:
            return AutomationLevel.SUGGEST
        else:
            return AutomationLevel.ESCALATE

    # ─── Priority ─────────────────────────────────────────

    def _determine_priority(
        self,
        analysis: AnalysisResult,
        slow: Optional[SlowAnalysisResult],
        automation_score: float,
    ) -> SeverityLevel:
        """
        Priority may differ from severity.
        Takes the HIGHER of fast/slow severity, then upgrades for novelty.
        """
        rank = {"low": 0, "medium": 1, "high": 2, "critical": 3}
        inv_rank = {0: SeverityLevel.LOW, 1: SeverityLevel.MEDIUM, 2: SeverityLevel.HIGH, 3: SeverityLevel.CRITICAL}

        # Start with fast severity
        fast_rank = rank[analysis.severity.value]
        priority_rank = fast_rank

        # If slow analysis available, take the higher severity
        if slow:
            slow_rank = rank[slow.severity.value]
            priority_rank = max(fast_rank, slow_rank)

        # If novelty is high, bump priority up
        if analysis.novelty.value == "high":
            priority_rank = min(priority_rank + 1, 3)

        # If slow says "immediate" urgency, bump up
        if slow and slow.urgency == "immediate":
            priority_rank = min(priority_rank + 1, 3)

        return inv_rank[priority_rank]

    # ─── Playbook Mapping ────────────────────────────────

    def _map_playbook_type(self, analysis: AnalysisResult) -> Optional[str]:
        """Map the analysis to a playbook type."""
        # Check matched rules for hints
        for rule in analysis.matched_rules:
            rule_to_playbook = {
                "R001": "brute_force_response",
                "R002": "impossible_travel_response",
                "R003": "privilege_escalation_response",
                "R004": "data_exfiltration_response",
                "R005": "suspicious_process_response",
                "R006": "off_hours_access_response",
            }
            if rule.rule_id in rule_to_playbook:
                return rule_to_playbook[rule.rule_id]

        # Fallback based on severity
        if analysis.severity in (SeverityLevel.HIGH, SeverityLevel.CRITICAL):
            return "generic_high_severity_response"
        return "generic_investigation"

    # ─── LLM Reasoning ───────────────────────────────────

    def _llm_reasoning(
        self,
        analysis: AnalysisResult,
        slow: Optional[SlowAnalysisResult],
        automation_score: float,
        automation_level: AutomationLevel,
    ) -> tuple[str, str]:
        """Use Ollama to generate explainable reasoning from both analyses."""

        slow_section = ""
        if slow:
            slow_section = f"""
SLOW (LLM) ANALYSIS:
- Threat narrative: {slow.threat_narrative}
- Severity: {slow.severity.value}
- Confidence: {slow.confidence:.2f}
- True positive: {slow.is_true_positive}
- False positive reason: {slow.false_positive_reason or 'N/A'}
- Behavioral analysis: {slow.behavioral_analysis}
- Attack hypothesis: {slow.attack_hypothesis or 'N/A'}
- MITRE techniques: {', '.join(slow.mitre_techniques) if slow.mitre_techniques else 'none'}
- Urgency: {slow.urgency}
- Business impact: {slow.business_impact or 'N/A'}"""

        agreement_text = ""
        if slow:
            agreement = self._compute_agreement(analysis, slow)
            if agreement > 0.7:
                agreement_text = "Fast and slow analysis AGREE strongly."
            elif agreement > 0.4:
                agreement_text = "Fast and slow analysis partially agree."
            else:
                agreement_text = "Fast and slow analysis DISAGREE — high uncertainty."

        prompt = f"""You are a security incident response Governor agent.
You must arbitrate between the fast (deterministic) and slow (LLM) analysis
to explain your final decision.

FAST (DETERMINISTIC) ANALYSIS:
- Anomaly score: {analysis.anomaly_score:.2f}
- Anomaly indicators: {', '.join(analysis.anomaly_labels) if analysis.anomaly_labels else 'none'}
- Matched rules: {', '.join(r.rule_name for r in analysis.matched_rules) if analysis.matched_rules else 'none'}
- Severity: {analysis.severity.value}
- Confidence: {analysis.confidence:.2f}
- Novelty: {analysis.novelty.value}
- Telemetry completeness: {analysis.telemetry_completeness:.0%}
- Correlated events: {len(analysis.correlated_event_ids)}
- Evidence: {analysis.evidence_summary}
{slow_section}

{agreement_text}

AUTOMATION SCORE: {automation_score:.3f}
DECISION: {automation_level.value}

Respond in JSON:
{{
    "reasoning": "2-3 sentence explanation referencing BOTH analyses (or just fast if slow unavailable). Explain agreement/disagreement between models.",
    "confidence_assessment": "1-2 sentences on confidence level, citing specific agreements or conflicts between the two analysis models"
}}

Be specific. Reference actual scores, severities, and evidence. Do not be generic."""

        try:
            result = llm_invoke_json(prompt)
            if result.get("parse_error"):
                return self._deterministic_reasoning(analysis, slow, automation_score, automation_level)
            return (
                result.get("reasoning", "LLM reasoning unavailable."),
                result.get("confidence_assessment", "Assessment unavailable."),
            )
        except Exception:
            return self._deterministic_reasoning(analysis, slow, automation_score, automation_level)

    # ─── Deterministic Reasoning (Fallback) ──────────────

    def _deterministic_reasoning(
        self,
        analysis: AnalysisResult,
        slow: Optional[SlowAnalysisResult],
        automation_score: float,
        automation_level: AutomationLevel,
    ) -> tuple[str, str]:
        """Rule-based reasoning when LLM is unavailable."""
        parts = []

        # Dual-model agreement assessment
        has_anomaly = analysis.anomaly_score > 0.5
        has_rules = len(analysis.matched_rules) > 0

        if slow:
            if analysis.severity == slow.severity:
                parts.append(f"Fast and slow models agree: severity is {analysis.severity.value}.")
            else:
                parts.append(
                    f"Models disagree: fast says {analysis.severity.value}, "
                    f"slow says {slow.severity.value}."
                )

            if not slow.is_true_positive:
                parts.append(
                    f"Slow analysis flags possible FALSE POSITIVE: {slow.false_positive_reason or 'unspecified reason'}."
                )
        else:
            if has_anomaly and has_rules:
                parts.append("Both anomaly detection and rule matching signal a threat.")
            elif has_anomaly:
                parts.append("Anomaly detection flagged this but no known rules matched.")
            elif has_rules:
                rules = ", ".join(r.rule_name for r in analysis.matched_rules)
                parts.append(f"Rule matched ({rules}) but anomaly score is within normal range.")

        # Decision rationale
        if automation_level == AutomationLevel.AUTO:
            parts.append(
                f"Automation score {automation_score:.2f} exceeds threshold. "
                f"Safe to auto-execute response."
            )
        elif automation_level == AutomationLevel.SUGGEST:
            parts.append(
                f"Automation score {automation_score:.2f} is moderate. "
                f"Suggesting response with human approval required."
            )
        else:
            parts.append(
                f"Automation score {automation_score:.2f} is below threshold. "
                f"Escalating to human analyst."
            )

        reasoning = " ".join(parts)

        # Confidence assessment
        conf_parts = []
        if slow:
            avg_conf = (analysis.confidence + slow.confidence) / 2
            conf_parts.append(
                f"Combined confidence: fast={analysis.confidence:.0%}, slow={slow.confidence:.0%} (avg {avg_conf:.0%})."
            )
        else:
            if analysis.confidence > 0.8:
                conf_parts.append(f"Confidence is strong at {analysis.confidence:.0%}.")
            elif analysis.confidence > 0.6:
                conf_parts.append(f"Confidence is moderate at {analysis.confidence:.0%}.")
            else:
                conf_parts.append(f"Confidence is low at {analysis.confidence:.0%}.")

        if analysis.telemetry_completeness < 0.7:
            conf_parts.append("Telemetry is incomplete, which may affect accuracy.")
        if analysis.novelty.value == "high":
            conf_parts.append("This appears to be a novel, previously unseen pattern.")

        confidence_assessment = " ".join(conf_parts)

        return reasoning, confidence_assessment

    # ─── Recommended Actions ─────────────────────────────

    def _recommend_actions(
        self,
        analysis: AnalysisResult,
        slow: Optional[SlowAnalysisResult],
        automation_level: AutomationLevel,
    ) -> list[str]:
        """Generate recommended actions from fast + slow analysis."""
        actions = []

        # Fast analysis rule-based actions
        for rule in analysis.matched_rules:
            action_map = {
                "R001": "Block source IP and enforce account lockout",
                "R002": "Disable user account pending verification",
                "R003": "Revoke elevated privileges immediately",
                "R004": "Isolate endpoint and block data transfer channels",
                "R005": "Terminate suspicious process and quarantine binary",
                "R006": "Flag for review during next business day",
            }
            if rule.rule_id in action_map:
                actions.append(action_map[rule.rule_id])

        # Slow analysis recommended actions (merge, deduplicate)
        if slow and slow.recommended_actions:
            for action in slow.recommended_actions:
                if action not in actions:
                    actions.append(action)

        # False positive notice
        if slow and not slow.is_true_positive:
            actions.insert(0, f"POSSIBLE FALSE POSITIVE: {slow.false_positive_reason or 'Review manually'}")

        if not actions:
            if analysis.severity in (SeverityLevel.HIGH, SeverityLevel.CRITICAL):
                actions.append("Investigate immediately — high severity anomaly detected")
            else:
                actions.append("Monitor and collect additional telemetry")

        if automation_level == AutomationLevel.ESCALATE:
            actions.append("Escalate to senior analyst for review")

        return actions
