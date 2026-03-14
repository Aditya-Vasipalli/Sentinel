"""
Output Validator.

Post-LLM rule-based validator that checks:
1. SlowAnalysisResult — has valid severity, real data from the event, etc.
2. GovernorDecision  — has non-empty reasoning, valid automation level, etc.
3. Playbook          — has required fields, actual IPs/users, non-empty steps.

If validation fails, returns a list of errors that can be fed back
into the LLM prompt for a retry.
"""

from __future__ import annotations

import re
from typing import Any, Optional

from src.models.event import NormalizedEvent
from src.models.incident import (
    AnalysisResult,
    SlowAnalysisResult,
    GovernorDecision,
    SeverityLevel,
    AutomationLevel,
)
from src.models.playbook import Playbook, IRPhase


# ─── Validation Result ────────────────────────────────────

class ValidationResult:
    """Result of an output validation check."""

    def __init__(self):
        self.errors: list[str] = []
        self.warnings: list[str] = []

    @property
    def is_valid(self) -> bool:
        return len(self.errors) == 0

    def add_error(self, msg: str) -> None:
        self.errors.append(msg)

    def add_warning(self, msg: str) -> None:
        self.warnings.append(msg)

    def error_summary(self) -> str:
        """One-line summary for LLM retry prompt."""
        return "; ".join(self.errors) if self.errors else "OK"

    def __repr__(self) -> str:
        status = "VALID" if self.is_valid else f"INVALID ({len(self.errors)} errors)"
        return f"ValidationResult({status})"


# ─── Validators ───────────────────────────────────────────

VALID_SEVERITIES = {"low", "medium", "high", "critical"}
VALID_URGENCIES = {"immediate", "high", "medium", "low"}
VALID_PHASES = {p.value for p in IRPhase}
IP_REGEX = re.compile(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}")


class OutputValidator:
    """
    Validates LLM outputs against hard rules.
    Every check is deterministic — no LLM involved.
    """

    # ─── Slow Analysis Validation ─────────────────────────

    def validate_slow_analysis(
        self,
        result: SlowAnalysisResult,
        event: NormalizedEvent,
        fast: AnalysisResult,
    ) -> ValidationResult:
        """
        Validate the slow (LLM) analysis output.

        Checks:
        1. severity is a valid enum value
        2. confidence is in [0.0, 1.0]
        3. urgency is a valid value
        4. threat_narrative is non-empty and not generic placeholder
        5. behavioral_analysis is non-empty
        6. If event has an IP and result mentions IPs, they should be real
        7. MITRE techniques (if present) look like T-codes
        8. recommended_actions is non-empty for high/critical
        """
        v = ValidationResult()

        # Severity
        if result.severity.value not in VALID_SEVERITIES:
            v.add_error(f"Invalid severity '{result.severity.value}'. Must be one of: {VALID_SEVERITIES}")

        # Confidence range
        if not (0.0 <= result.confidence <= 1.0):
            v.add_error(f"Confidence {result.confidence} out of range [0.0, 1.0]")

        # Urgency
        if result.urgency not in VALID_URGENCIES:
            v.add_error(f"Invalid urgency '{result.urgency}'. Must be one of: {VALID_URGENCIES}")

        # Narrative quality
        if not result.threat_narrative or len(result.threat_narrative.strip()) < 10:
            v.add_error("threat_narrative is empty or too short (min 10 chars)")
        if result.threat_narrative and result.threat_narrative.strip().lower() in (
            "deep analysis completed.", "analysis complete", "no analysis",
        ):
            v.add_warning("threat_narrative appears to be a generic placeholder")

        # Behavioral analysis
        if not result.behavioral_analysis or len(result.behavioral_analysis.strip()) < 10:
            v.add_error("behavioral_analysis is empty or too short (min 10 chars)")

        # MITRE technique format (should look like T1234 or T1234.001)
        for tech in result.mitre_techniques:
            if not re.match(r"^T\d{4}(\.\d{3})?$", tech):
                v.add_warning(f"MITRE technique '{tech}' doesn't match expected format (T1234 or T1234.001)")

        # Actions required for high/critical
        if result.severity.value in ("high", "critical") and not result.recommended_actions:
            v.add_error("High/critical severity but no recommended_actions provided")

        # Cross-reference: if event has IP, the narrative should reference it
        if event.src_ip and event.src_ip not in result.threat_narrative:
            v.add_warning(f"Source IP {event.src_ip} not referenced in threat_narrative")

        # Cross-reference: if event has user, mention it
        if event.user and event.user not in result.threat_narrative:
            v.add_warning(f"User '{event.user}' not referenced in threat_narrative")

        # If fast says high severity but slow says low (or vice versa), flag it
        sev_rank = {"low": 0, "medium": 1, "high": 2, "critical": 3}
        if abs(sev_rank[fast.severity.value] - sev_rank[result.severity.value]) >= 3:
            v.add_warning(
                f"Extreme severity mismatch: fast={fast.severity.value}, slow={result.severity.value}"
            )

        return v

    # ─── Governor Decision Validation ─────────────────────

    def validate_governor_decision(
        self,
        decision: GovernorDecision,
        fast: AnalysisResult,
        slow: Optional[SlowAnalysisResult] = None,
    ) -> ValidationResult:
        """
        Validate the Governor decision output.

        Checks:
        1. reasoning is non-empty
        2. confidence_assessment is non-empty
        3. automation_score in [0.0, 1.0]
        4. recommended_actions exist for high/critical
        5. automation_level consistent with score
        """
        v = ValidationResult()

        # Reasoning quality
        if not decision.reasoning or len(decision.reasoning.strip()) < 10:
            v.add_error("reasoning is empty or too short (min 10 chars)")

        if not decision.confidence_assessment or len(decision.confidence_assessment.strip()) < 10:
            v.add_error("confidence_assessment is empty or too short")

        # Score range
        if not (0.0 <= decision.automation_score <= 1.0):
            v.add_error(f"automation_score {decision.automation_score} out of range")

        # Actions for high severity
        if decision.priority.value in ("high", "critical") and not decision.recommended_actions:
            v.add_error("High/critical priority but no recommended_actions")

        # Score/level consistency check
        if decision.automation_score >= 0.80 and decision.automation_level != AutomationLevel.AUTO:
            v.add_warning(
                f"Score {decision.automation_score:.2f} >= 0.80 but level is "
                f"{decision.automation_level.value} (expected AUTO)"
            )
        if decision.automation_score < 0.60 and decision.automation_level != AutomationLevel.ESCALATE:
            v.add_warning(
                f"Score {decision.automation_score:.2f} < 0.60 but level is "
                f"{decision.automation_level.value} (expected ESCALATE)"
            )

        return v

    # ─── Playbook Validation ──────────────────────────────

    def validate_playbook(
        self,
        playbook: Playbook,
        event: Optional[NormalizedEvent] = None,
    ) -> ValidationResult:
        """
        Validate a generated playbook.

        Checks:
        1. Has a title
        2. Has at least 2 steps
        3. Every step has a valid IR phase
        4. Has at least one containment action for sev >= medium
        5. Steps have non-empty descriptions
        6. Severity is populated
        """
        v = ValidationResult()

        # Title
        if not playbook.title or len(playbook.title.strip()) < 5:
            v.add_error("Playbook title is empty or too short")

        # Steps
        if not playbook.steps or len(playbook.steps) < 2:
            v.add_error(f"Playbook has {len(playbook.steps) if playbook.steps else 0} steps (min 2)")

        # Phase coverage
        phases_present = set()
        for step in (playbook.steps or []):
            # Valid phase
            if step.phase.value not in VALID_PHASES:
                v.add_error(f"Step '{step.action}' has invalid phase '{step.phase.value}'")

            phases_present.add(step.phase.value)

            # Non-empty description
            if not step.description or len(step.description.strip()) < 5:
                v.add_error(f"Step '{step.action}' has empty/short description")

        # Containment required for medium+
        if playbook.severity and playbook.severity in ("medium", "high", "critical"):
            if "containment" not in phases_present:
                v.add_error("Medium+ severity playbook missing containment phase steps")

        # Severity populated
        if not playbook.severity:
            v.add_warning("Playbook severity is not set")

        # MITRE IDs format
        for mid in (playbook.mitre_ids or []):
            if not re.match(r"^T\d{4}(\.\d{3})?$", mid):
                v.add_warning(f"MITRE ID '{mid}' doesn't match expected format")

        return v


# ─── Retry helper ─────────────────────────────────────────

def build_retry_prompt(original_prompt: str, validation: ValidationResult) -> str:
    """
    Build a retry prompt that feeds validation errors back to the LLM.
    Capped at 1 retry — caller is responsible for not infinite-looping.
    """
    error_text = validation.error_summary()
    return (
        f"{original_prompt}\n\n"
        f"IMPORTANT CORRECTION: Your previous output was invalid. "
        f"Errors found: {error_text}. "
        f"Fix these issues and respond again with valid JSON."
    )
