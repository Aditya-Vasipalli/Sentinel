"""
LangGraph orchestration.

Wires together: Fast Analysis → Slow Analysis → Governor → Incident
into a stateful graph that processes events through the dual-model pipeline.

Flow:
  event → fast_analyze (deterministic, <1s)
        → slow_analyze (LLM, ~15-30s)
        → governor (arbitrates both)
        → create_incident
"""

from __future__ import annotations

from typing import Any, Optional, TypedDict

from langgraph.graph import StateGraph, END

from src.models.event import NormalizedEvent
from src.models.incident import (
    AnalysisResult,
    SlowAnalysisResult,
    GovernorDecision,
    Incident,
)
from src.models.playbook import Playbook
from src.detection.analysis_agent import AnalysisAgent
from src.detection.slow_analyzer import SlowAnalyzer, build_baseline_summary, build_recent_context
from src.agent.governor import Governor


class PipelineState(TypedDict):
    """State passed through the LangGraph pipeline."""
    event: dict  # NormalizedEvent as dict
    baseline_events: list[dict]
    recent_events: list[dict]
    analysis: Optional[dict]  # Fast AnalysisResult as dict
    slow_analysis: Optional[dict]  # SlowAnalysisResult as dict
    decision: Optional[dict]  # GovernorDecision as dict
    incident: Optional[dict]  # Incident as dict
    playbook: Optional[dict]  # Playbook as dict
    error: Optional[str]
    skip_slow: bool  # Skip LLM slow analysis (for fast-only mode)


# ─── Node Functions ───────────────────────────────────────

def fast_analyze_node(state: PipelineState) -> PipelineState:
    """Run the Fast (deterministic) Analysis Agent on the event."""
    try:
        event = NormalizedEvent(**state["event"])
        agent = AnalysisAgent()
        result = agent.analyze(
            event=event,
            baseline_events=state.get("baseline_events", []),
            recent_events=state.get("recent_events", []),
        )
        state["analysis"] = result.model_dump(mode="json")
    except Exception as e:
        state["error"] = f"Fast analysis failed: {str(e)}"
    return state


def slow_analyze_node(state: PipelineState) -> PipelineState:
    """Run the Slow (LLM) Analysis Agent on the event."""
    if state.get("error") or not state.get("analysis"):
        return state

    if state.get("skip_slow", False):
        return state  # Fast-only mode

    try:
        event = NormalizedEvent(**state["event"])
        fast_result = AnalysisResult(**state["analysis"])

        # Build context summaries for the LLM
        baseline_summary = build_baseline_summary(state.get("baseline_events", []))
        recent_context = build_recent_context(state.get("recent_events", []))

        analyzer = SlowAnalyzer()
        slow_result = analyzer.analyze(
            event=event,
            fast_result=fast_result,
            baseline_summary=baseline_summary,
            recent_context=recent_context,
        )
        state["slow_analysis"] = slow_result.model_dump(mode="json")
    except Exception as e:
        # Slow analysis failure is non-fatal — governor proceeds with fast only
        state["slow_analysis"] = None
    return state


def govern_node(state: PipelineState) -> PipelineState:
    """Run the Governor on fast + slow analysis results."""
    if state.get("error") or not state.get("analysis"):
        return state

    try:
        analysis = AnalysisResult(**state["analysis"])

        # Parse slow analysis if available
        slow_analysis = None
        if state.get("slow_analysis"):
            slow_analysis = SlowAnalysisResult(**state["slow_analysis"])

        governor = Governor(use_llm=True)
        decision = governor.decide(analysis, slow_analysis)
        state["decision"] = decision.model_dump(mode="json")
    except Exception as e:
        # Fallback to no-LLM governor with fast analysis only
        try:
            analysis = AnalysisResult(**state["analysis"])
            governor = Governor(use_llm=False)
            decision = governor.decide(analysis)
            state["decision"] = decision.model_dump(mode="json")
        except Exception as e2:
            state["error"] = f"Governor failed: {str(e2)}"
    return state


def create_incident_node(state: PipelineState) -> PipelineState:
    """Create an Incident record from fast + slow analysis + decision."""
    if state.get("error"):
        return state

    try:
        event_data = state["event"]

        # Build slow analysis model if present
        slow_analysis = None
        if state.get("slow_analysis"):
            slow_analysis = SlowAnalysisResult(**state["slow_analysis"])

        incident = Incident(
            event_ids=[event_data.get("event_id", "unknown")],
            analysis=AnalysisResult(**state["analysis"]) if state.get("analysis") else None,
            slow_analysis=slow_analysis,
            decision=GovernorDecision(**state["decision"]) if state.get("decision") else None,
        )
        state["incident"] = incident.model_dump(mode="json")
    except Exception as e:
        state["error"] = f"Incident creation failed: {str(e)}"
    return state


def should_generate_playbook(state: PipelineState) -> str:
    """Decide whether to generate a playbook or skip."""
    if state.get("error"):
        return "end"

    decision = state.get("decision", {})
    severity = decision.get("priority", "low")

    # Generate playbook for anything medium or above
    if severity in ("medium", "high", "critical"):
        return "generate_playbook"
    return "end"


# ─── Build Graph ──────────────────────────────────────────

def build_pipeline() -> StateGraph:
    """
    Build the SENTINEL dual-model processing pipeline.

    Flow:
    event → fast_analyze → slow_analyze → govern → create_incident → done

    The slow analysis is LLM-powered and can be skipped via skip_slow=True.
    Governor arbitrates between both when slow results are available.
    """
    graph = StateGraph(PipelineState)

    # Add nodes
    graph.add_node("fast_analyze", fast_analyze_node)
    graph.add_node("slow_analyze", slow_analyze_node)
    graph.add_node("govern", govern_node)
    graph.add_node("create_incident", create_incident_node)

    # Edges: fast → slow → govern → incident
    graph.add_edge("fast_analyze", "slow_analyze")
    graph.add_edge("slow_analyze", "govern")
    graph.add_edge("govern", "create_incident")
    graph.add_edge("create_incident", END)

    # Entry point
    graph.set_entry_point("fast_analyze")

    return graph.compile()


def run_pipeline(
    event: NormalizedEvent,
    baseline_events: list[dict] = None,
    recent_events: list[dict] = None,
    skip_slow: bool = False,
) -> PipelineState:
    """
    Run an event through the full dual-model pipeline.

    Args:
        event: Normalized event to analyze
        baseline_events: Historical baseline for this user/entity
        recent_events: Recent related events for correlation context
        skip_slow: If True, skip the LLM slow analysis (fast-only mode)

    Returns:
        Final state with fast analysis, slow analysis, decision, and incident.
    """
    pipeline = build_pipeline()

    initial_state: PipelineState = {
        "event": event.model_dump(mode="json"),
        "baseline_events": baseline_events or [],
        "recent_events": recent_events or [],
        "analysis": None,
        "slow_analysis": None,
        "decision": None,
        "incident": None,
        "playbook": None,
        "error": None,
        "skip_slow": skip_slow,
    }

    return pipeline.invoke(initial_state)
