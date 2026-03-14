"""
Playbook schemas — NIST SP 800-61 / CISA Compliant.

Playbooks follow the 6-phase NIST Incident Response lifecycle:
1. Preparation
2. Detection & Analysis
3. Containment
4. Eradication
5. Recovery
6. Post-Incident Activity (Lessons Learned)
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field
import uuid


class IRPhase(str, Enum):
    """NIST SP 800-61 Incident Response phases."""
    PREPARATION = "preparation"
    DETECTION_ANALYSIS = "detection_and_analysis"
    CONTAINMENT = "containment"
    ERADICATION = "eradication"
    RECOVERY = "recovery"
    POST_INCIDENT = "post_incident_activity"


class PlaybookStep(BaseModel):
    """Single step in a response playbook, tagged to an IR phase."""
    order: int
    phase: IRPhase
    action: str
    description: str
    target: Optional[str] = None  # e.g. "user:john.smith", "host:WORKSTATION-47"
    automated: bool = False  # can this step be auto-executed?
    completed: bool = False


class Playbook(BaseModel):
    """
    NIST/CISA-compliant incident response playbook.
    Steps are organized by the 6 IR lifecycle phases.
    """
    playbook_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    incident_id: str
    created_at: datetime = Field(default_factory=datetime.utcnow)

    title: str
    playbook_type: str  # e.g. "brute_force_response", "data_exfil_response"

    # Incident context
    incident_summary: Optional[str] = None
    severity: Optional[str] = None
    mitre_ids: list[str] = Field(default_factory=list)

    steps: list[PlaybookStep] = Field(default_factory=list)

    estimated_containment_minutes: Optional[int] = None
    adapted_from: Optional[str] = None  # ID of similar past incident

    # LLM-generated summary
    summary: Optional[str] = None

    def steps_by_phase(self) -> dict[str, list[PlaybookStep]]:
        """Group steps by IR phase for display."""
        grouped: dict[str, list[PlaybookStep]] = {}
        for phase in IRPhase:
            phase_steps = [s for s in self.steps if s.phase == phase]
            if phase_steps:
                grouped[phase.value] = phase_steps
        return grouped
