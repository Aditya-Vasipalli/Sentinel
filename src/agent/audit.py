"""
Processing Audit Trail.

Records every decision the pipeline made for a given event:
  - Which analysis tier was selected (and why)
  - Whether the event was deduplicated
  - Whether it was clustered into an existing incident
  - LLM call outcomes (success / fail / retried)
  - Validation results (pass / fail / warnings)
  - Current degradation tier
  - Timing for each stage

This is the evidence chain that CISA expects for auditability.
Attached to each IngestResponse so the caller sees exactly what happened.
"""

from __future__ import annotations

import time
from typing import Any, Optional

from pydantic import BaseModel, Field


class AuditEntry(BaseModel):
    """Single step in the processing audit trail."""
    stage: str           # e.g., "parse", "dedup", "fast_analysis", "routing", "slow_analysis"
    action: str          # what happened: "executed", "skipped", "cached", "retried"
    detail: Optional[str] = None
    duration_ms: Optional[float] = None


class AuditTrail(BaseModel):
    """
    Full audit trail for one event's journey through the pipeline.
    Attached to the IngestResponse.
    """
    entries: list[AuditEntry] = Field(default_factory=list)
    analysis_tier: Optional[str] = None          # skip / short / full
    degradation_tier: Optional[str] = None       # tier1_full / tier2_short / etc.
    was_deduplicated: bool = False
    was_clustered: bool = False                   # merged into existing incident
    llm_calls: int = 0                            # how many LLM invocations
    llm_retries: int = 0                          # how many were retries after validation fail
    validation_errors: list[str] = Field(default_factory=list)
    validation_warnings: list[str] = Field(default_factory=list)
    total_duration_ms: Optional[float] = None

    def add(
        self,
        stage: str,
        action: str,
        detail: Optional[str] = None,
        duration_ms: Optional[float] = None,
    ) -> None:
        self.entries.append(AuditEntry(
            stage=stage, action=action, detail=detail, duration_ms=duration_ms,
        ))


class Timer:
    """Simple context-manager timer for measuring stage durations."""

    def __init__(self):
        self._start: float = 0
        self.elapsed_ms: float = 0

    def __enter__(self):
        self._start = time.perf_counter()
        return self

    def __exit__(self, *args):
        self.elapsed_ms = (time.perf_counter() - self._start) * 1000
