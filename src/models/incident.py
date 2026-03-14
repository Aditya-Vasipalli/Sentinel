"""
Incident schemas.

AnalysisResult = output of the Analysis Agent
GovernorDecision = output of the Governor
Incident = the full incident record tying everything together
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field
import uuid


class SeverityLevel(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class NoveltyLevel(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class AutomationLevel(str, Enum):
    AUTO = "auto"           # Confidence > 0.8, safe to auto-execute
    SUGGEST = "suggest"     # Confidence 0.6-0.8, suggest with approval
    ESCALATE = "escalate"   # Confidence < 0.6, needs human


class MatchedRule(BaseModel):
    """A detection rule that matched."""
    rule_id: str
    rule_name: str
    severity: SeverityLevel
    mitre_id: Optional[str] = None
    description: Optional[str] = None


class AnalysisResult(BaseModel):
    """
    Output of the Fast Analysis Agent.
    Deterministic: anomaly detection + rule matching + correlation.
    Runs in <1s with no LLM.
    """
    # Anomaly detection
    anomaly_score: float = Field(ge=0.0, le=1.0)
    anomaly_labels: list[str] = Field(default_factory=list)  # what's anomalous

    # Rule matching
    matched_rules: list[MatchedRule] = Field(default_factory=list)

    # Correlation
    correlated_event_ids: list[str] = Field(default_factory=list)
    correlation_summary: Optional[str] = None

    # Overall assessment
    severity: SeverityLevel
    confidence: float = Field(ge=0.0, le=1.0)
    novelty: NoveltyLevel
    evidence_summary: str
    telemetry_completeness: float = Field(ge=0.0, le=1.0)

    # UEBA
    ueba_features: dict[str, Any] = Field(default_factory=dict)


class SlowAnalysisResult(BaseModel):
    """
    Output of the Slow (LLM) Analysis Agent.
    Deep reasoning about the event using Mistral 7B.
    Runs in ~15-30s on GPU.
    """
    # LLM threat assessment
    threat_narrative: str  # What the LLM thinks is happening
    severity: SeverityLevel
    confidence: float = Field(ge=0.0, le=1.0)

    # Verdicts
    is_true_positive: bool  # LLM's opinion: real threat or benign?
    false_positive_reason: Optional[str] = None  # If FP, why?

    # Deep analysis
    behavioral_analysis: str  # How this deviates from normal behavior
    attack_hypothesis: Optional[str] = None  # Hypothesized attack technique
    mitre_techniques: list[str] = Field(default_factory=list)

    # Recommendations
    recommended_actions: list[str] = Field(default_factory=list)
    escalation_reason: Optional[str] = None  # Why escalation is needed

    # Risk assessment
    business_impact: Optional[str] = None  # Potential business impact
    urgency: str = "medium"  # immediate / high / medium / low


class GovernorDecision(BaseModel):
    """
    Output of the Governor.
    Decides what action is justified given the analysis.
    """
    automation_level: AutomationLevel
    priority: SeverityLevel
    automation_score: float = Field(ge=0.0, le=1.0)

    reasoning: str  # LLM-generated explanation
    confidence_assessment: str  # why confident / why not
    recommended_actions: list[str] = Field(default_factory=list)

    playbook_type: Optional[str] = None  # e.g. "brute_force", "data_exfil"
    needs_human: bool = False


class Incident(BaseModel):
    """
    Full incident record. The central data structure.
    Ties together events, analysis, decision, and response.
    """
    incident_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    created_at: datetime = Field(default_factory=datetime.utcnow)
    updated_at: datetime = Field(default_factory=datetime.utcnow)

    # Source events that triggered this incident
    event_ids: list[str] = Field(default_factory=list)
    event_count: int = 1  # How many events are in this cluster
    cluster_key: Optional[str] = None  # Clustering key (actor::type)

    # Fast analysis output (deterministic, <1s)
    analysis: Optional[AnalysisResult] = None

    # Slow analysis output (LLM-powered, ~15-30s)
    slow_analysis: Optional[SlowAnalysisResult] = None

    # Governor output (arbitrates fast + slow)
    decision: Optional[GovernorDecision] = None

    # Playbook
    playbook_id: Optional[str] = None

    # Status tracking
    status: str = "new"  # new / investigating / contained / resolved / false_positive

    # Knowledge capture
    analyst_feedback: Optional[str] = None
    analyst_override: Optional[str] = None
    feedback_reason: Optional[str] = None

    # Similar past incidents (from vector search)
    similar_incidents: list[dict[str, Any]] = Field(default_factory=list)
