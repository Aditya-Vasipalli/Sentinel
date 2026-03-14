"""
Incident Clustering Engine.

Prevents alert explosion by grouping related events into the same incident
instead of creating a new incident for every single log line.

Clustering key = actor (user or src_ip) + incident_type (rule ID or action).
Events with the same key within a time window are merged into one incident.

Thread-safe via threading.Lock (FastAPI may use threadpool workers).
"""

from __future__ import annotations

import threading
import uuid
from datetime import datetime, timedelta
from typing import Any, Optional

from pydantic import BaseModel, Field

from src.models.event import NormalizedEvent
from src.models.incident import (
    AnalysisResult,
    GovernorDecision,
    SeverityLevel,
)


# ─── Severity ranking for upgrade comparisons ────────────

_SEV_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def _sev_val(sev: SeverityLevel) -> int:
    return _SEV_RANK.get(sev.value, 0)


# ─── Cluster Entry ────────────────────────────────────────

class ClusterEntry(BaseModel):
    """One open cluster (= one incident that can still absorb events)."""
    incident_id: str
    cluster_key: str
    event_ids: list[str] = Field(default_factory=list)
    event_count: int = 1
    severity: SeverityLevel = SeverityLevel.LOW
    automation_level: str = "escalate"
    playbook_type: Optional[str] = None
    playbook_id: Optional[str] = None
    created_at: datetime = Field(default_factory=datetime.utcnow)
    last_updated: datetime = Field(default_factory=datetime.utcnow)


# ─── Clustering Engine ───────────────────────────────────

class IncidentCluster:
    """
    In-memory clustering engine.

    When a new event arrives (after analysis + governor), we compute a cluster
    key from the event's actor and incident type.  If an open cluster with the
    same key exists and hasn't expired, the event is merged into it.  Otherwise
    a new cluster (= new incident) is created.

    The merge window is 30 minutes by default — meaning related events arriving
    within 30 minutes of the *last* event in the cluster are grouped together.
    This is a sliding window (updated on every merge), not a fixed window.
    """

    def __init__(self, merge_window_seconds: int = 1800):
        self.merge_window = timedelta(seconds=merge_window_seconds)
        self._clusters: dict[str, ClusterEntry] = {}   # key → entry
        self._incident_map: dict[str, str] = {}         # incident_id → key
        self._lock = threading.Lock()

    # ─── Public API ───────────────────────────────────────

    def find_or_create(
        self,
        event: NormalizedEvent,
        analysis: AnalysisResult,
        decision: GovernorDecision,
    ) -> tuple[str, bool, int]:
        """
        Find an existing cluster or create a new one.

        Returns:
            (incident_id, is_new_incident, event_count)
        """
        key = self._compute_key(event, analysis, decision)
        now = datetime.utcnow()

        with self._lock:
            self._evict_expired(now)

            if key in self._clusters:
                entry = self._clusters[key]
                # Merge
                entry.event_ids.append(event.event_id)
                entry.event_count += 1
                entry.last_updated = now

                # Severity upgrade (never downgrade)
                if _sev_val(decision.priority) > _sev_val(entry.severity):
                    entry.severity = decision.priority

                entry.automation_level = decision.automation_level.value

                if decision.playbook_type and not entry.playbook_type:
                    entry.playbook_type = decision.playbook_type

                return entry.incident_id, False, entry.event_count

            # New cluster
            incident_id = str(uuid.uuid4())
            self._clusters[key] = ClusterEntry(
                incident_id=incident_id,
                cluster_key=key,
                event_ids=[event.event_id],
                event_count=1,
                severity=decision.priority,
                automation_level=decision.automation_level.value,
                playbook_type=decision.playbook_type,
                created_at=now,
                last_updated=now,
            )
            self._incident_map[incident_id] = key
            return incident_id, True, 1

    def get_cluster(self, incident_id: str) -> Optional[ClusterEntry]:
        """Get a cluster by incident ID."""
        with self._lock:
            key = self._incident_map.get(incident_id)
            if key and key in self._clusters:
                return self._clusters[key]
        return None

    def get_all_clusters(self) -> list[dict[str, Any]]:
        """Return a snapshot of all open clusters."""
        with self._lock:
            now = datetime.utcnow()
            return [
                {
                    "incident_id": e.incident_id,
                    "cluster_key": e.cluster_key,
                    "event_count": e.event_count,
                    "severity": e.severity.value,
                    "automation_level": e.automation_level,
                    "playbook_type": e.playbook_type,
                    "created_at": e.created_at.isoformat(),
                    "last_updated": e.last_updated.isoformat(),
                    "age_seconds": (now - e.created_at).total_seconds(),
                    "idle_seconds": (now - e.last_updated).total_seconds(),
                    "is_expired": (now - e.last_updated) > self.merge_window,
                }
                for e in self._clusters.values()
            ]

    def close_cluster(self, incident_id: str) -> bool:
        """Manually close (evict) a cluster so future events create a new one."""
        with self._lock:
            key = self._incident_map.pop(incident_id, None)
            if key:
                self._clusters.pop(key, None)
                return True
            return False

    @property
    def open_count(self) -> int:
        with self._lock:
            return len(self._clusters)

    # ─── Internal ─────────────────────────────────────────

    def _compute_key(
        self,
        event: NormalizedEvent,
        analysis: AnalysisResult,
        decision: GovernorDecision,
    ) -> str:
        """
        Compute a clustering key.

        Key = actor :: incident_type

        Actor: the primary entity generating the event.
          Priority: user > src_ip > hostname > "unknown"

        Incident type: what kind of incident this is.
          Priority: playbook_type > first matched rule ID > action
        """
        # Actor
        actor = event.user or event.src_ip or event.hostname or "unknown"

        # Incident type
        incident_type = "generic"
        if decision.playbook_type:
            incident_type = decision.playbook_type
        elif analysis.matched_rules:
            incident_type = analysis.matched_rules[0].rule_id
        elif event.action:
            incident_type = event.action

        return f"{actor}::{incident_type}"

    def _evict_expired(self, now: datetime) -> None:
        """Remove clusters that have been idle longer than the merge window."""
        expired_keys = [
            key for key, entry in self._clusters.items()
            if (now - entry.last_updated) > self.merge_window
        ]
        for key in expired_keys:
            entry = self._clusters.pop(key)
            self._incident_map.pop(entry.incident_id, None)
