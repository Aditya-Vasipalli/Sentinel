"""
Slow Analysis Agent (LLM-Powered).

Deep reasoning about security events using Mistral 7B.
Takes the fast analysis output + raw event context and produces
a thorough threat assessment with behavioral analysis.

This is the "slow brain" — runs ~15-30s on GPU but catches
what rules and anomaly scores miss:
  - Contextual false positive detection
  - Behavioral deviation narratives
  - Attack hypothesis generation
  - Business impact assessment
"""

from __future__ import annotations

from typing import Any, Optional

from src.models.event import NormalizedEvent
from src.models.incident import (
    AnalysisResult,
    SlowAnalysisResult,
    SeverityLevel,
)
from src.agent.llm import llm_invoke_json
from src.agent.output_validator import OutputValidator, build_retry_prompt


class SlowAnalyzer:
    """
    LLM-powered deep security event analysis.

    Takes the fast analysis as context and uses the LLM to:
    1. Validate or challenge the fast analysis verdict
    2. Generate behavioral deviation narrative
    3. Hypothesize attack techniques
    4. Assess false positive probability
    5. Recommend specific actions

    Supports two modes:
      - FULL:  complete deep analysis prompt (~20-60s)
      - SHORT: abbreviated prompt with stripped context (~5-15s)

    Includes output validation with 1 retry on failure.
    """

    def __init__(self):
        self._validator = OutputValidator()

    def analyze(
        self,
        event: NormalizedEvent,
        fast_result: AnalysisResult,
        baseline_summary: Optional[str] = None,
        recent_context: Optional[str] = None,
        short_mode: bool = False,
    ) -> SlowAnalysisResult:
        """
        Run deep LLM analysis on an event.

        Args:
            event: The normalized event to analyze
            fast_result: Output from the fast (deterministic) analyzer
            baseline_summary: Optional summary of user's normal behavior
            recent_context: Optional summary of recent related events
            short_mode: If True, use abbreviated prompt for faster response
        """
        if short_mode:
            prompt = self._build_short_prompt(event, fast_result)
        else:
            prompt = self._build_prompt(event, fast_result, baseline_summary, recent_context)

        try:
            result_dict = llm_invoke_json(prompt)
            if result_dict.get("parse_error"):
                return self._fallback(fast_result)

            result = self._parse_response(result_dict, fast_result)

            # Validate output
            validation = self._validator.validate_slow_analysis(result, event, fast_result)
            if not validation.is_valid:
                # Retry once with error feedback
                retry_prompt = build_retry_prompt(prompt, validation)
                retry_dict = llm_invoke_json(retry_prompt)
                if not retry_dict.get("parse_error"):
                    result = self._parse_response(retry_dict, fast_result)
                # Return whatever we got (retried or not)

            return result
        except Exception:
            return self._fallback(fast_result)

    def _build_prompt(
        self,
        event: NormalizedEvent,
        fast: AnalysisResult,
        baseline_summary: Optional[str],
        recent_context: Optional[str],
    ) -> str:
        """Build the deep analysis prompt for the LLM."""
        rules_text = "None matched"
        if fast.matched_rules:
            rules_text = "\n".join(
                f"  - {r.rule_name} (severity: {r.severity.value}, MITRE: {r.mitre_id or 'N/A'})"
                for r in fast.matched_rules
            )

        ueba_text = "\n".join(f"  - {k}: {v}" for k, v in fast.ueba_features.items())

        return f"""You are a senior cybersecurity threat analyst performing deep analysis.

EVENT DETAILS:
  Action: {event.action}
  User: {event.user or 'unknown'}
  Source IP: {event.src_ip or 'unknown'}
  Destination IP: {event.dst_ip or 'unknown'}
  Hostname: {event.hostname or 'unknown'}
  Category: {event.category}
  Outcome: {event.outcome}
  Timestamp: {event.timestamp.isoformat()}
  Additional details: {event.details or 'none'}

FAST ANALYSIS (automated, deterministic):
  Anomaly score: {fast.anomaly_score:.3f}
  Anomaly indicators: {', '.join(fast.anomaly_labels) if fast.anomaly_labels else 'none'}
  Severity: {fast.severity.value}
  Confidence: {fast.confidence:.2f}
  Novelty: {fast.novelty.value}

MATCHED RULES:
{rules_text}

UEBA BEHAVIORAL FEATURES:
{ueba_text}

CORRELATION:
  Correlated events: {len(fast.correlated_event_ids)}
  Summary: {fast.correlation_summary or 'No correlation data'}

USER BASELINE: {baseline_summary or 'No baseline data available'}
RECENT ACTIVITY: {recent_context or 'No recent activity context'}

TASK: Provide a deep threat analysis. Consider:
1. Could this be a FALSE POSITIVE? (VPN, travel, shift work, automated process, backup job, password typo)
2. What specific BEHAVIORAL DEVIATION does this represent from normal patterns?
3. What ATTACK TECHNIQUE might this be? (reference MITRE ATT&CK)
4. What is the potential BUSINESS IMPACT?
5. Do you AGREE or DISAGREE with the fast analysis severity?

Respond ONLY in this JSON format:
{{
    "threat_narrative": "2-3 sentences describing what you think is happening",
    "is_true_positive": true,
    "false_positive_reason": null,
    "severity": "low|medium|high|critical",
    "confidence": 0.75,
    "behavioral_analysis": "How this deviates from expected behavior",
    "attack_hypothesis": "Hypothesized attack technique or null if benign",
    "mitre_techniques": ["T1110"],
    "recommended_actions": ["action1", "action2"],
    "business_impact": "Potential impact on business operations",
    "urgency": "immediate|high|medium|low",
    "escalation_reason": "Why this needs human attention, or null"
}}

Rules:
- severity must be one of: low, medium, high, critical
- confidence must be 0.0-1.0
- urgency must be one of: immediate, high, medium, low
- If false positive, set is_true_positive to false and explain false_positive_reason
- Be specific to THIS event, not generic
- Reference actual IPs, usernames, and actions from the event data"""

    def _build_short_prompt(
        self,
        event: NormalizedEvent,
        fast: AnalysisResult,
    ) -> str:
        """Build an abbreviated prompt for SHORT mode — faster, less context."""
        rules_text = ", ".join(r.rule_name for r in fast.matched_rules) if fast.matched_rules else "none"

        return f"""Quick security event assessment.

EVENT: action={event.action}, user={event.user or 'unknown'}, src_ip={event.src_ip or 'unknown'}, severity={fast.severity.value}, anomaly={fast.anomaly_score:.2f}, rules=[{rules_text}]

Is this a true positive or false positive? Respond ONLY in JSON:
{{
    "threat_narrative": "1 sentence: what is happening",
    "is_true_positive": true,
    "false_positive_reason": null,
    "severity": "low|medium|high|critical",
    "confidence": 0.75,
    "behavioral_analysis": "1 sentence: how this deviates from normal",
    "attack_hypothesis": null,
    "mitre_techniques": [],
    "recommended_actions": ["action1"],
    "business_impact": null,
    "urgency": "medium",
    "escalation_reason": null
}}"""

    def _parse_response(self, result: dict, fast: AnalysisResult) -> SlowAnalysisResult:
        """Parse LLM JSON response into SlowAnalysisResult."""
        # Map severity string
        sev_map = {
            "low": SeverityLevel.LOW,
            "medium": SeverityLevel.MEDIUM,
            "high": SeverityLevel.HIGH,
            "critical": SeverityLevel.CRITICAL,
        }
        severity = sev_map.get(
            result.get("severity", "medium").lower(),
            SeverityLevel.MEDIUM,
        )

        # Clamp confidence
        confidence = result.get("confidence", 0.5)
        confidence = max(0.0, min(1.0, float(confidence)))

        # Validate urgency
        urgency = result.get("urgency", "medium")
        if urgency not in ("immediate", "high", "medium", "low"):
            urgency = "medium"

        return SlowAnalysisResult(
            threat_narrative=result.get("threat_narrative", "Deep analysis completed."),
            severity=severity,
            confidence=confidence,
            is_true_positive=result.get("is_true_positive", True),
            false_positive_reason=result.get("false_positive_reason"),
            behavioral_analysis=result.get("behavioral_analysis", "No behavioral deviation noted."),
            attack_hypothesis=result.get("attack_hypothesis"),
            mitre_techniques=result.get("mitre_techniques", []),
            recommended_actions=result.get("recommended_actions", []),
            escalation_reason=result.get("escalation_reason"),
            business_impact=result.get("business_impact"),
            urgency=urgency,
        )

    def _fallback(self, fast: AnalysisResult) -> SlowAnalysisResult:
        """Fallback when LLM fails — echo fast analysis with lower confidence."""
        return SlowAnalysisResult(
            threat_narrative=f"LLM analysis unavailable. Fast analysis: {fast.evidence_summary}",
            severity=fast.severity,
            confidence=fast.confidence * 0.8,  # Penalize for missing deep analysis
            is_true_positive=True,  # Assume true positive when uncertain
            behavioral_analysis="LLM analysis unavailable — relying on fast analysis only.",
            mitre_techniques=[
                r.mitre_id for r in fast.matched_rules if r.mitre_id
            ],
            recommended_actions=["Review manually — deep analysis was unavailable"],
            urgency="high" if fast.severity.value in ("high", "critical") else "medium",
        )


def build_baseline_summary(baseline_events: list[dict]) -> str:
    """Build a concise summary of user baseline for the LLM prompt."""
    if not baseline_events:
        return "No baseline data available"

    total = len(baseline_events)
    actions = {}
    ips = set()
    hosts = set()
    hours = []

    for e in baseline_events[:100]:  # Cap to avoid prompt bloat
        action = e.get("action", "unknown")
        actions[action] = actions.get(action, 0) + 1
        if e.get("src_ip"):
            ips.add(e["src_ip"])
        if e.get("hostname"):
            hosts.add(e["hostname"])
        ts = e.get("timestamp", "")
        if "T" in ts:
            try:
                hour = int(ts.split("T")[1][:2])
                hours.append(hour)
            except (ValueError, IndexError):
                pass

    parts = [f"Total baseline events: {total}"]
    parts.append(f"Common actions: {', '.join(f'{a}({c})' for a, c in sorted(actions.items(), key=lambda x: -x[1])[:5])}")
    parts.append(f"Known IPs: {', '.join(list(ips)[:5])}")
    parts.append(f"Known hosts: {', '.join(list(hosts)[:5])}")
    if hours:
        parts.append(f"Typical hours: {min(hours):02d}:00-{max(hours):02d}:00")

    return ". ".join(parts)


def build_recent_context(recent_events: list[dict]) -> str:
    """Build a concise summary of recent events for the LLM prompt."""
    if not recent_events:
        return "No recent context"

    total = len(recent_events)
    actions = {}
    for e in recent_events[:50]:
        action = e.get("action", "unknown")
        actions[action] = actions.get(action, 0) + 1

    action_summary = ", ".join(f"{a}({c})" for a, c in sorted(actions.items(), key=lambda x: -x[1])[:5])
    return f"{total} recent correlated events. Actions: {action_summary}"
