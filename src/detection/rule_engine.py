"""
Rule Engine.

Sigma-style detection rules defined in Python.
Each rule checks an event and returns a match (or None).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from src.models.event import NormalizedEvent
from src.models.incident import MatchedRule, SeverityLevel


@dataclass
class RuleDefinition:
    """A detection rule."""
    rule_id: str
    name: str
    severity: SeverityLevel
    mitre_id: Optional[str]
    description: str

    def check(self, event: NormalizedEvent, context: dict = None) -> bool:
        """Override in subclasses or use lambda-based rules."""
        raise NotImplementedError


class RuleEngine:
    """
    Evaluates events against a set of detection rules.
    Returns all matching rules with their metadata.
    """

    def __init__(self):
        self.rules: list[RuleDefinition] = []
        self._load_default_rules()

    def evaluate(
        self, event: NormalizedEvent, context: dict = None
    ) -> list[MatchedRule]:
        """Check event against all rules. Returns list of matches."""
        matches = []
        ctx = context or {}
        for rule in self.rules:
            try:
                if rule.check(event, ctx):
                    matches.append(
                        MatchedRule(
                            rule_id=rule.rule_id,
                            rule_name=rule.name,
                            severity=rule.severity,
                            mitre_id=rule.mitre_id,
                            description=rule.description,
                        )
                    )
            except Exception:
                continue
        return matches

    def _load_default_rules(self):
        """Load built-in detection rules."""

        # ─── R001: Brute Force ────────────────────────────
        class BruteForce(RuleDefinition):
            def __init__(self):
                super().__init__(
                    rule_id="R001",
                    name="Brute Force - Multiple Failed Logins",
                    severity=SeverityLevel.HIGH,
                    mitre_id="T1110",
                    description="Multiple failed login attempts from same source",
                )

            def check(self, event: NormalizedEvent, context: dict = None) -> bool:
                if event.action not in ("login_failed", "authentication_failure", "logon_failure"):
                    return False
                # Check context for recent failures from same source
                recent_failures = context.get("recent_failed_logins", 0)
                return recent_failures >= 5

        # ─── R002: Impossible Travel ─────────────────────
        class ImpossibleTravel(RuleDefinition):
            def __init__(self):
                super().__init__(
                    rule_id="R002",
                    name="Impossible Travel - Geographically Infeasible Login",
                    severity=SeverityLevel.CRITICAL,
                    mitre_id="T1078",
                    description="Login from geographically distant location within short timeframe",
                )

            def check(self, event: NormalizedEvent, context: dict = None) -> bool:
                return context.get("impossible_travel_detected", False) if context else False

        # ─── R003: Privilege Escalation ───────────────────
        class PrivilegeEscalation(RuleDefinition):
            def __init__(self):
                super().__init__(
                    rule_id="R003",
                    name="Privilege Escalation Attempt",
                    severity=SeverityLevel.CRITICAL,
                    mitre_id="T1548",
                    description="User attempting to elevate privileges",
                )

            def check(self, event: NormalizedEvent, context: dict = None) -> bool:
                escalation_actions = {
                    "privilege_escalation", "sudo", "runas", "admin_access",
                    "role_change", "permission_change",
                }
                if event.action.lower() in escalation_actions:
                    return True
                details = event.details or {}
                return details.get("new_privileges") is not None

        # ─── R004: Data Exfiltration Indicators ──────────
        class DataExfiltration(RuleDefinition):
            def __init__(self):
                super().__init__(
                    rule_id="R004",
                    name="Data Exfiltration Indicators",
                    severity=SeverityLevel.HIGH,
                    mitre_id="T1041",
                    description="Unusual data transfer volume or pattern",
                )

            def check(self, event: NormalizedEvent, context: dict = None) -> bool:
                exfil_actions = {
                    "large_upload", "bulk_download", "usb_copy",
                    "cloud_upload", "file_transfer", "data_export",
                }
                if event.action.lower() in exfil_actions:
                    return True
                details = event.details or {}
                bytes_transferred = details.get("bytes", 0)
                if isinstance(bytes_transferred, (int, float)):
                    return bytes_transferred > 100_000_000  # > 100MB
                return False

        # ─── R005: Suspicious Process Execution ──────────
        class SuspiciousProcess(RuleDefinition):
            def __init__(self):
                super().__init__(
                    rule_id="R005",
                    name="Suspicious Process Execution",
                    severity=SeverityLevel.MEDIUM,
                    mitre_id="T1059",
                    description="Execution of commonly abused tools or scripts",
                )

            def check(self, event: NormalizedEvent, context: dict = None) -> bool:
                suspicious_processes = {
                    "powershell", "cmd.exe", "wscript", "cscript",
                    "mshta", "certutil", "bitsadmin", "msiexec",
                    "regsvr32", "rundll32", "mimikatz", "psexec",
                }
                action_lower = event.action.lower()
                if action_lower in ("process_start", "process_create"):
                    proc_name = (event.details or {}).get("process_name", "").lower()
                    return any(s in proc_name for s in suspicious_processes)
                return action_lower in suspicious_processes

        # ─── R006: Off-Hours Access ──────────────────────
        class OffHoursAccess(RuleDefinition):
            def __init__(self):
                super().__init__(
                    rule_id="R006",
                    name="Off-Hours System Access",
                    severity=SeverityLevel.LOW,
                    mitre_id="T1078",
                    description="Access to systems outside normal business hours",
                )

            def check(self, event: NormalizedEvent, context: dict = None) -> bool:
                hour = event.timestamp.hour
                return hour < 6 or hour > 22

        # Register all
        self.rules = [
            BruteForce(),
            ImpossibleTravel(),
            PrivilegeEscalation(),
            DataExfiltration(),
            SuspiciousProcess(),
            OffHoursAccess(),
        ]
