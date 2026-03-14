"""
Correlation Engine.

Correlates events across systems to identify multi-stage attacks.
Uses both temporal correlation and causal chain reasoning.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any, Optional

from src.models.event import NormalizedEvent


# ─── Attack Chain Knowledge Base ──────────────────────────

ATTACK_CHAINS = {
    "credential_theft_to_lateral_movement": {
        "stages": [
            {"actions": ["login_failed", "authentication_failure", "brute_force"], "role": "initial_access"},
            {"actions": ["login_success", "authentication_success"], "role": "credential_obtained"},
            {"actions": ["remote_login", "rdp_session", "ssh_login", "lateral_movement"], "role": "lateral_move"},
        ],
        "description": "Failed logins followed by success then lateral movement",
        "mitre_chain": "T1110 → T1078 → T1021",
    },
    "data_exfiltration_chain": {
        "stages": [
            {"actions": ["file_access", "directory_listing", "bulk_read"], "role": "reconnaissance"},
            {"actions": ["file_copy", "archive_create", "compress"], "role": "staging"},
            {"actions": ["large_upload", "cloud_upload", "usb_copy", "data_export", "file_transfer"], "role": "exfiltration"},
        ],
        "description": "Recon → staging → exfiltration pattern",
        "mitre_chain": "T1083 → T1560 → T1041",
    },
    "privilege_escalation_chain": {
        "stages": [
            {"actions": ["login_success", "authentication_success"], "role": "initial_access"},
            {"actions": ["process_start", "process_create", "script_execution"], "role": "execution"},
            {"actions": ["privilege_escalation", "sudo", "runas", "admin_access"], "role": "escalation"},
        ],
        "description": "Login → execute → escalate privileges",
        "mitre_chain": "T1078 → T1059 → T1548",
    },
    "malware_execution_chain": {
        "stages": [
            {"actions": ["email_received", "download", "file_write"], "role": "delivery"},
            {"actions": ["process_start", "process_create", "script_execution"], "role": "execution"},
            {"actions": ["network_connection", "dns_query", "c2_beacon"], "role": "command_and_control"},
        ],
        "description": "Delivery → execution → C2 communication",
        "mitre_chain": "T1566 → T1059 → T1071",
    },
}


class CorrelationEngine:
    """
    Correlates events to find multi-stage attack patterns.
    Two methods:
    1. Temporal: events from same user/host within time window
    2. Causal: events matching known attack chain sequences
    """

    def __init__(self, time_window_minutes: int = 60):
        self.time_window = timedelta(minutes=time_window_minutes)

    def correlate(
        self,
        event: NormalizedEvent,
        recent_events: list[dict],
    ) -> CorrelationResult:
        """
        Correlate a new event against recent events.
        Returns correlated event IDs, chain match, and summary.
        """
        # Find events related by user, host, or IP
        related = self._find_related_events(event, recent_events)

        # Check for attack chain matches
        chain_match = self._match_attack_chains(event, related)

        # Build context for rule engine
        context = self._build_context(event, related)

        # Generate summary
        summary = self._build_summary(event, related, chain_match)

        return CorrelationResult(
            correlated_event_ids=[e.get("event_id", "") for e in related],
            chain_match=chain_match,
            context=context,
            summary=summary,
            related_count=len(related),
        )

    def _find_related_events(
        self,
        event: NormalizedEvent,
        recent_events: list[dict],
    ) -> list[dict]:
        """Find events related by user, host, or IP within time window."""
        related = []
        for re_event in recent_events:
            # Skip self
            if re_event.get("event_id") == event.event_id:
                continue

            # Check shared attributes
            shared = False
            if event.user and re_event.get("user") == event.user:
                shared = True
            if event.src_ip and re_event.get("src_ip") == event.src_ip:
                shared = True
            if event.hostname and re_event.get("hostname") == event.hostname:
                shared = True
            if event.dst_ip and re_event.get("dst_ip") == event.dst_ip:
                shared = True

            if shared:
                related.append(re_event)

        return related

    def _match_attack_chains(
        self,
        event: NormalizedEvent,
        related: list[dict],
    ) -> Optional[dict]:
        """Check if the event + related events match a known attack chain."""
        all_actions = [event.action.lower()] + [
            e.get("action", "").lower() for e in related
        ]

        best_match = None
        best_score = 0

        for chain_name, chain in ATTACK_CHAINS.items():
            stages_matched = 0
            matched_stages = []

            for stage in chain["stages"]:
                stage_actions = set(stage["actions"])
                if stage_actions & set(all_actions):
                    stages_matched += 1
                    matched_stages.append(stage["role"])

            # Need at least 2 stages for a meaningful chain
            match_score = stages_matched / len(chain["stages"])
            if stages_matched >= 2 and match_score > best_score:
                best_score = match_score
                best_match = {
                    "chain_name": chain_name,
                    "description": chain["description"],
                    "mitre_chain": chain["mitre_chain"],
                    "stages_matched": matched_stages,
                    "match_score": match_score,
                    "total_stages": len(chain["stages"]),
                }

        return best_match

    def _build_context(
        self,
        event: NormalizedEvent,
        related: list[dict],
    ) -> dict[str, Any]:
        """
        Build context dict for the rule engine.
        Aggregates info from related events to enable context-aware rules.
        """
        context: dict[str, Any] = {}

        # Count recent failed logins from same source
        failed_logins = sum(
            1 for e in related
            if e.get("action") in ("login_failed", "authentication_failure", "logon_failure")
            and (e.get("src_ip") == event.src_ip or e.get("user") == event.user)
        )
        context["recent_failed_logins"] = failed_logins

        # Check for impossible travel
        if event.src_ip:
            unique_ips = set()
            for e in related:
                if e.get("user") == event.user and e.get("src_ip"):
                    unique_ips.add(e["src_ip"])
            unique_ips.add(event.src_ip)
            # Simple heuristic: if user logged in from 3+ different IPs in window, flag
            context["impossible_travel_detected"] = len(unique_ips) >= 3

        # Count distinct hosts accessed
        hosts_accessed = set()
        for e in related:
            if e.get("user") == event.user:
                if e.get("hostname"):
                    hosts_accessed.add(e["hostname"])
                if e.get("dst_ip"):
                    hosts_accessed.add(e["dst_ip"])
        context["distinct_hosts_accessed"] = len(hosts_accessed)

        # Total events from this user/source in window
        context["total_related_events"] = len(related)

        return context

    def _build_summary(
        self,
        event: NormalizedEvent,
        related: list[dict],
        chain_match: Optional[dict],
    ) -> str:
        """Build a human-readable correlation summary."""
        parts = []

        if not related:
            return "No correlated events found in time window."

        parts.append(f"Found {len(related)} related events.")

        # Summarize by action type
        action_counts: dict[str, int] = {}
        for e in related:
            action = e.get("action", "unknown")
            action_counts[action] = action_counts.get(action, 0) + 1
        action_summary = ", ".join(f"{a}: {c}" for a, c in action_counts.items())
        parts.append(f"Actions: {action_summary}.")

        if chain_match:
            parts.append(
                f"Matches attack chain: {chain_match['description']} "
                f"({chain_match['match_score']:.0%} stages matched). "
                f"MITRE: {chain_match['mitre_chain']}."
            )

        return " ".join(parts)


class CorrelationResult:
    """Result of correlation analysis."""

    def __init__(
        self,
        correlated_event_ids: list[str],
        chain_match: Optional[dict],
        context: dict[str, Any],
        summary: str,
        related_count: int,
    ):
        self.correlated_event_ids = correlated_event_ids
        self.chain_match = chain_match
        self.context = context
        self.summary = summary
        self.related_count = related_count
