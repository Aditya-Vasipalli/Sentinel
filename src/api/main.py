"""
SENTINEL FastAPI Application.

Exposes endpoints for:
- Ingesting logs
- Querying incidents
- Getting playbooks
- Providing feedback (knowledge preservation)
- Health checks
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Optional

from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel, model_validator

from src.models.event import LogSource, NormalizedEvent, RawLog
from src.models.incident import Incident
from src.models.playbook import Playbook
from src.ingestion.parser import LogParser
from src.ingestion.es_client import ESClient
from src.detection.analysis_agent import AnalysisAgent
from src.detection.incident_cluster import IncidentCluster
from src.detection.dedup import EventDeduplicator
from src.agent.governor import Governor
from src.agent.knowledge import KnowledgeStore
from src.agent.router import AdaptiveRouter, AnalysisTier
from src.agent.degradation import DegradationEngine, DegradationTier
from src.agent.output_validator import OutputValidator
from src.agent.audit import AuditTrail, Timer
from src.playbook.generator import PlaybookGenerator

# ─── App ──────────────────────────────────────────────────

app = FastAPI(
    title="SENTINEL",
    description="Autonomous Cyber Incident Response Agent",
    version="1.0.0",
)

# Mount frontend dashboard
try:
    from frontend.server import mount_frontend
    mount_frontend(app)
except Exception:
    pass  # Frontend is optional

# ─── Dependencies (initialized lazily) ───────────────────

_parser: Optional[LogParser] = None
_es: Optional[ESClient] = None
_analysis_agent: Optional[AnalysisAgent] = None
_governor: Optional[Governor] = None
_knowledge: Optional[KnowledgeStore] = None
_playbook_gen: Optional[PlaybookGenerator] = None
_cluster: Optional[IncidentCluster] = None
_dedup: Optional[EventDeduplicator] = None
_router: Optional[AdaptiveRouter] = None
_degradation: Optional[DegradationEngine] = None
_validator: Optional[OutputValidator] = None

# In-memory stores (work without Elasticsearch)
_incident_store: dict[str, dict] = {}   # incident_id -> incident dict
_playbook_store: dict[str, dict] = {}   # playbook_id -> playbook dict


def get_parser() -> LogParser:
    global _parser
    if _parser is None:
        _parser = LogParser()
    return _parser


def get_es() -> ESClient:
    global _es
    if _es is None:
        _es = ESClient()
    return _es


def get_analysis_agent() -> AnalysisAgent:
    global _analysis_agent
    if _analysis_agent is None:
        _analysis_agent = AnalysisAgent()
    return _analysis_agent


def get_governor() -> Governor:
    global _governor
    if _governor is None:
        _governor = Governor(use_llm=True)
    return _governor


def get_knowledge() -> KnowledgeStore:
    global _knowledge
    if _knowledge is None:
        _knowledge = KnowledgeStore()
    return _knowledge


def get_playbook_gen() -> PlaybookGenerator:
    global _playbook_gen
    if _playbook_gen is None:
        _playbook_gen = PlaybookGenerator(use_llm=True)
    return _playbook_gen


def get_cluster() -> IncidentCluster:
    global _cluster
    if _cluster is None:
        _cluster = IncidentCluster()
    return _cluster


def get_dedup() -> EventDeduplicator:
    global _dedup
    if _dedup is None:
        _dedup = EventDeduplicator()
    return _dedup


def get_router() -> AdaptiveRouter:
    global _router
    if _router is None:
        _router = AdaptiveRouter()
    return _router


def get_degradation() -> DegradationEngine:
    global _degradation
    if _degradation is None:
        _degradation = DegradationEngine()
    return _degradation


def get_validator() -> OutputValidator:
    global _validator
    if _validator is None:
        _validator = OutputValidator()
    return _validator


# ─── Request/Response Models ─────────────────────────────

class IngestRequest(BaseModel):
    """
    Raw log ingestion request. Accepts ANY format.

    Two ways to use:
      1. Wrapped:   {"raw": <log_data>, "source": "siem"}
      2. Direct:    Send ANY JSON body — it auto-wraps as the log.
         Example:   {"geo_location": "US", "risk_score": 67} → treated as raw log
    """
    raw: str | dict[str, Any]
    source: str = "custom"  # siem, edr, firewall, auth, proxy, dns, custom
    use_llm_parser: bool = False  # Enable LLM-assisted parsing for unknown formats

    @model_validator(mode="before")
    @classmethod
    def auto_wrap_raw_log(cls, data: Any) -> Any:
        """If the body doesn't have a 'raw' field, treat the entire body as the log."""
        if isinstance(data, dict) and "raw" not in data:
            # The entire body IS the log — wrap it
            return {"raw": data, "source": data.pop("source", "custom")}
        return data


class IngestResponse(BaseModel):
    event_id: str
    incident_id: Optional[str] = None
    severity: Optional[str] = None
    automation_level: Optional[str] = None
    playbook_id: Optional[str] = None
    reasoning: Optional[str] = None
    detected_format: Optional[str] = None  # What format was auto-detected
    is_new_incident: bool = True  # False if merged into an existing incident
    event_count: int = 1  # Total events in this incident cluster
    # Audit trail
    analysis_tier: Optional[str] = None      # skip / short / full
    degradation_tier: Optional[str] = None   # tier1_full / tier2_short / etc.
    was_deduplicated: bool = False
    mitre_techniques: list[str] = []          # MITRE ATT&CK IDs from slow analysis
    matched_rules: list[dict] = []            # Rules matched by fast analysis
    needs_human: bool = False                 # Governor: fast/slow disagree on severity
    audit: Optional[dict[str, Any]] = None   # Full audit trail


class FeedbackRequest(BaseModel):
    incident_id: str
    feedback: str
    is_false_positive: bool = False
    override_action: Optional[str] = None


class BulkIngestRequest(BaseModel):
    logs: list[IngestRequest]


# ─── Endpoints ────────────────────────────────────────────

@app.get("/health")
def health():
    """Health check — fast, does not block on ES connection."""
    es_ok = False
    if _es is not None:  # Only check if already initialized
        try:
            es_ok = _es.ping()
        except Exception:
            pass

    knowledge_count = 0
    try:
        knowledge_count = get_knowledge().count()
    except Exception:
        pass

    return {
        "status": "ok",
        "elasticsearch": es_ok,
        "knowledge_store_count": knowledge_count,
        "open_clusters": get_cluster().open_count,
        "degradation_tier": get_degradation().current_tier.value,
        "dedup_stats": get_dedup().stats,
    }


@app.post("/ingest", response_model=IngestResponse)
def ingest_log(req: IngestRequest):
    """
    Ingest a single log entry in ANY format.

    Full pipeline:
      1. Parse           — auto-detect format, normalize
      2. Dedup           — skip true duplicates (same event within 5 min)
      3. Fast analysis   — deterministic anomaly + rules + correlation (<1s)
      4. Route           — decide: skip LLM / short LLM / full LLM
      5. Slow analysis   — LLM deep reasoning (if routed)
      6. Validate        — check LLM output, retry once if invalid
      7. Governor        — arbitrate fast + slow, decide action
      8. Cluster         — merge into existing incident or create new
      9. Playbook        — generate NIST response plan (if severity >= medium)
     10. Store           — ES + ChromaDB knowledge base
    """
    pipeline_timer = Timer()
    pipeline_timer.__enter__()
    audit = AuditTrail()

    try:
        source = LogSource(req.source)
    except ValueError:
        source = LogSource.CUSTOM

    # ── Stage 1: Parse ────────────────────────────────────
    with Timer() as t:
        raw = RawLog(raw=req.raw, source=source)
        parser = get_parser()
        event = parser.parse(raw)

    detected_format = None
    if isinstance(req.raw, dict):
        detected_format = "json"
    elif isinstance(req.raw, str):
        from src.ingestion.parser import FormatDetector
        fmt, _ = FormatDetector().detect(req.raw)
        detected_format = fmt.value

    audit.add("parse", "executed", detail=f"format={detected_format}", duration_ms=t.elapsed_ms)

    # Optional: LLM-assisted enrichment
    if req.use_llm_parser:
        try:
            from src.ingestion.llm_parser import LLMLogParser
            llm_parser = LLMLogParser(enabled=True)
            event = llm_parser.enrich(event)
            audit.add("llm_parse", "executed")
        except Exception:
            audit.add("llm_parse", "failed")

    # ── Stage 2: Dedup ────────────────────────────────────
    dedup = get_dedup()
    dedup_result = dedup.check(event)

    if dedup_result.is_duplicate and dedup_result.cached_result:
        audit.add("dedup", "cache_hit", detail=f"key={dedup_result.dedup_key[:8]}...")
        audit.was_deduplicated = True
        pipeline_timer.__exit__(None, None, None)
        audit.total_duration_ms = pipeline_timer.elapsed_ms

        cached = dedup_result.cached_result
        cached["event_id"] = event.event_id  # New event ID, same incident
        cached["was_deduplicated"] = True
        cached["audit"] = audit.model_dump()
        return IngestResponse(**cached)

    audit.add("dedup", "cache_miss")

    # ── Stage 3: Store raw event ──────────────────────────
    es = get_es()
    try:
        es.index_event(event)
    except Exception:
        pass

    # ── Stage 4: Get context ──────────────────────────────
    baseline_events = []
    recent_events = []
    try:
        if event.user:
            baseline_events = es.get_user_baseline(event.user)
        recent_events = es.search_events(
            user=event.user,
            src_ip=event.src_ip,
            hostname=event.hostname,
            time_range_minutes=60,
        )
    except Exception:
        pass

    # ── Stage 5: Fast analysis ────────────────────────────
    with Timer() as t:
        agent = get_analysis_agent()
        analysis = agent.analyze(event, baseline_events, recent_events)
    audit.add("fast_analysis", "executed",
              detail=f"sev={analysis.severity.value} conf={analysis.confidence:.2f} rules={len(analysis.matched_rules)}",
              duration_ms=t.elapsed_ms)

    # ── Stage 6: Adaptive routing ─────────────────────────
    degradation = get_degradation()
    deg_tier = degradation.current_tier
    audit.degradation_tier = deg_tier.value

    router = get_router()
    analysis_tier = router.route(analysis)

    # Degradation overrides routing
    if deg_tier == DegradationTier.CACHE_ONLY:
        analysis_tier = AnalysisTier.SKIP
        audit.add("routing", "degraded", detail="tier4_cache → forced skip")
    elif deg_tier == DegradationTier.FAST_ONLY:
        analysis_tier = AnalysisTier.SKIP
        audit.add("routing", "degraded", detail="tier3_fast → forced skip")
    elif deg_tier == DegradationTier.SHORT and analysis_tier == AnalysisTier.FULL:
        analysis_tier = AnalysisTier.SHORT
        audit.add("routing", "degraded", detail="tier2_short → capped to short")
    else:
        audit.add("routing", "decided", detail=f"tier={analysis_tier.value}")

    audit.analysis_tier = analysis_tier.value

    # ── Stage 7: Slow analysis (LLM) ─────────────────────
    slow_analysis = None

    if analysis_tier == AnalysisTier.SKIP:
        audit.add("slow_analysis", "skipped", detail="routing=skip")
    else:
        short_mode = (analysis_tier == AnalysisTier.SHORT)
        with Timer() as t:
            try:
                from src.detection.slow_analyzer import SlowAnalyzer, build_baseline_summary, build_recent_context
                slow_analyzer = SlowAnalyzer()
                slow_analysis = slow_analyzer.analyze(
                    event=event,
                    fast_result=analysis,
                    baseline_summary=build_baseline_summary(baseline_events),
                    recent_context=build_recent_context(recent_events),
                    short_mode=short_mode,
                )
                audit.llm_calls += 1
                degradation.record_success()
                audit.add("slow_analysis", "executed",
                          detail=f"mode={'short' if short_mode else 'full'} sev={slow_analysis.severity.value}",
                          duration_ms=t.elapsed_ms)

                # Validate slow analysis output
                validator = get_validator()
                val_result = validator.validate_slow_analysis(slow_analysis, event, analysis)
                if not val_result.is_valid:
                    audit.validation_errors.extend(val_result.errors)
                    audit.add("validation", "errors_found",
                              detail=f"{len(val_result.errors)} errors")
                if val_result.warnings:
                    audit.validation_warnings.extend(val_result.warnings)

            except Exception as exc:
                degradation.record_failure(str(exc)[:100])
                audit.add("slow_analysis", "failed", detail=str(exc)[:100],
                          duration_ms=t.elapsed_ms)

    # ── Stage 8: Governor decision ────────────────────────
    with Timer() as t:
        governor = get_governor()
        # Use LLM for governor reasoning only if we're on tier 1 (full)
        if deg_tier in (DegradationTier.FAST_ONLY, DegradationTier.CACHE_ONLY):
            governor_instance = Governor(use_llm=False)
            decision = governor_instance.decide(analysis, slow_analysis)
        else:
            decision = governor.decide(analysis, slow_analysis)
    audit.add("governor", "executed",
              detail=f"score={decision.automation_score:.2f} level={decision.automation_level.value}",
              duration_ms=t.elapsed_ms)

    # Validate governor output
    val_gov = get_validator().validate_governor_decision(decision, analysis, slow_analysis)
    if not val_gov.is_valid:
        audit.validation_errors.extend(val_gov.errors)
    if val_gov.warnings:
        audit.validation_warnings.extend(val_gov.warnings)

    # ── Stage 9: Clustering ───────────────────────────────
    cluster_engine = get_cluster()
    incident_id, is_new, event_count = cluster_engine.find_or_create(
        event, analysis, decision
    )
    audit.was_clustered = not is_new
    audit.add("clustering", "merged" if not is_new else "new",
              detail=f"events={event_count}")

    if is_new:
        incident = Incident(
            incident_id=incident_id,
            event_ids=[event.event_id],
            event_count=1,
            cluster_key=cluster_engine._compute_key(event, analysis, decision),
            analysis=analysis,
            slow_analysis=slow_analysis,
            decision=decision,
        )
    else:
        cluster_entry = cluster_engine.get_cluster(incident_id)
        incident = Incident(
            incident_id=incident_id,
            event_ids=cluster_entry.event_ids if cluster_entry else [event.event_id],
            event_count=event_count,
            cluster_key=cluster_entry.cluster_key if cluster_entry else None,
            analysis=analysis,
            slow_analysis=slow_analysis,
            decision=decision,
        )

    # ── Stage 10: Similar incidents ───────────────────────
    knowledge = get_knowledge()
    similar = knowledge.find_similar(analysis.evidence_summary)
    incident.similar_incidents = similar

    # ── Stage 11: Playbook generation ─────────────────────
    playbook_id = None
    if decision.priority.value in ("medium", "high", "critical"):
        # Generate playbook if: new incident, OR existing cluster has no playbook yet,
        # OR the playbook type has changed (e.g. severity upgrade changed the response type)
        cluster_entry = cluster_engine.get_cluster(incident_id)
        existing_playbook = cluster_entry.playbook_type if cluster_entry else None
        needs_playbook = (
            is_new
            or not existing_playbook
            or existing_playbook != decision.playbook_type
        )
        # Inherit playbook_id from cluster if it already has one
        if not needs_playbook and cluster_entry and cluster_entry.playbook_id:
            playbook_id = cluster_entry.playbook_id
        if needs_playbook:
            with Timer() as t:
                playbook = get_playbook_gen().generate(incident, similar)
            playbook_id = playbook.playbook_id
            incident.playbook_id = playbook_id

            # Validate playbook
            val_pb = get_validator().validate_playbook(playbook, event)
            if not val_pb.is_valid:
                audit.validation_errors.extend(val_pb.errors)
            if val_pb.warnings:
                audit.validation_warnings.extend(val_pb.warnings)

            audit.add("playbook", "generated",
                      detail=f"type={decision.playbook_type} steps={len(playbook.steps)}",
                      duration_ms=t.elapsed_ms)
            try:
                es.index_playbook(playbook)
            except Exception:
                pass
            # Store in memory for ES-free retrieval
            _playbook_store[playbook_id] = playbook.model_dump() if hasattr(playbook, 'model_dump') else playbook.__dict__
            # Save playbook_id on cluster so merged events inherit it
            if cluster_entry:
                cluster_entry.playbook_id = playbook_id

    # ── Stage 12: Store ───────────────────────────────────
    try:
        es.index_incident(incident)
    except Exception:
        pass

    # Store in memory for ES-free retrieval
    _incident_store[incident.incident_id] = {
        "incident_id": incident.incident_id,
        "event_ids": incident.event_ids,
        "event_count": incident.event_count,
        "severity": decision.priority.value,
        "automation_level": decision.automation_level.value,
        "created_at": datetime.utcnow().isoformat(),
        "status": "new",
        "decision": {
            "priority": decision.priority.value,
            "automation_level": decision.automation_level.value,
            "automation_score": getattr(decision, 'automation_score', None),
            "reasoning": decision.reasoning,
            "playbook_type": decision.playbook_type,
            "needs_human": getattr(decision, 'needs_human', False),
            "recommended_actions": getattr(decision, 'recommended_actions', []),
        },
        "analysis": {
            "severity": analysis.severity.value,
            "confidence": analysis.confidence,
            "evidence_summary": analysis.evidence_summary,
            "anomaly_score": getattr(analysis, 'anomaly_score', 0),
            "is_novel": getattr(analysis, 'is_novel', False),
            "matched_rules": [
                {"rule_id": r.rule_id, "rule_name": r.rule_name, "description": r.description,
                 "mitre_id": getattr(r, 'mitre_id', None)}
                for r in analysis.matched_rules
            ] if analysis.matched_rules else [],
        },
        "slow_analysis": {
            "severity": slow_analysis.severity.value,
            "confidence": slow_analysis.confidence,
            "is_true_positive": slow_analysis.is_true_positive,
            "false_positive_reason": slow_analysis.false_positive_reason,
            "threat_narrative": slow_analysis.threat_narrative,
            "behavioral_analysis": slow_analysis.behavioral_analysis,
            "attack_hypothesis": slow_analysis.attack_hypothesis,
            "mitre_techniques": slow_analysis.mitre_techniques,
            "recommended_actions": slow_analysis.recommended_actions,
            "business_impact": slow_analysis.business_impact,
            "urgency": slow_analysis.urgency,
        } if slow_analysis else None,
        "playbook_id": playbook_id,
    }

    knowledge.store_incident(incident)

    # Finalize audit
    pipeline_timer.__exit__(None, None, None)
    audit.total_duration_ms = pipeline_timer.elapsed_ms

    # Cache for dedup
    # Collect MITRE techniques from slow analysis + matched rules from fast analysis
    mitre_techniques = []
    if slow_analysis and hasattr(slow_analysis, 'mitre_techniques'):
        mitre_techniques = slow_analysis.mitre_techniques or []
    matched_rules_data = []
    if analysis.matched_rules:
        matched_rules_data = [
            {"rule_id": r.rule_id, "rule_name": r.rule_name, "mitre_id": getattr(r, 'mitre_id', None)}
            for r in analysis.matched_rules
        ]

    response_dict = dict(
        event_id=event.event_id,
        incident_id=incident.incident_id,
        severity=decision.priority.value,
        automation_level=decision.automation_level.value,
        playbook_id=playbook_id,
        reasoning=decision.reasoning,
        detected_format=detected_format,
        is_new_incident=is_new,
        event_count=event_count,
        analysis_tier=analysis_tier.value,
        degradation_tier=deg_tier.value,
        was_deduplicated=False,
        mitre_techniques=mitre_techniques,
        matched_rules=matched_rules_data,
        needs_human=getattr(decision, 'needs_human', False),
    )
    dedup.store(event, response_dict)

    return IngestResponse(
        **response_dict,
        audit=audit.model_dump(),
    )


@app.post("/ingest/bulk")
def ingest_bulk(req: BulkIngestRequest):
    """Ingest multiple logs at once."""
    results = []
    for log_req in req.logs:
        try:
            result = ingest_log(log_req)
            results.append(result.model_dump())
        except Exception as e:
            results.append({"error": str(e)})
    return {"results": results, "count": len(results)}


@app.post("/ingest/raw")
def ingest_raw_text(
    raw_text: str,
    source: str = "custom",
    use_llm_parser: bool = False,
):
    """
    Ingest raw text directly — accepts ANY string.
    Useful for piping log files, syslog forwarding, or pasting log lines.
    Supports multi-line input (splits on newlines and processes each line).
    """
    lines = [l.strip() for l in raw_text.strip().split("\n") if l.strip()]
    if not lines:
        raise HTTPException(400, "Empty input")

    results = []
    for line in lines:
        try:
            req = IngestRequest(raw=line, source=source, use_llm_parser=use_llm_parser)
            result = ingest_log(req)
            results.append(result.model_dump())
        except Exception as e:
            results.append({"error": str(e), "line": line[:200]})

    return {"results": results, "count": len(results)}


@app.get("/parser/formats")
def parser_formats():
    """
    List all supported log formats and ingestion statistics.
    Shows what formats have been parsed in this session.
    """
    from src.ingestion.parser import LogFormat
    return {
        "supported_formats": [f.value for f in LogFormat],
        "format_descriptions": {
            "json": "JSON objects (flat, nested, vendor-specific schemas)",
            "cef": "Common Event Format (ArcSight, Splunk, etc.)",
            "leef": "Log Event Extended Format (IBM QRadar)",
            "xml": "XML logs (Windows Event Log, generic XML)",
            "csv": "CSV/TSV with auto-detected headers",
            "w3c": "W3C Extended Log Format (IIS, Apache)",
            "clf": "NCSA Common/Combined Log Format (Apache, Nginx access logs)",
            "syslog_bsd": "BSD Syslog (RFC 3164)",
            "syslog_rfc5424": "IETF Syslog (RFC 5424)",
            "key_value": "Key=Value pairs (Splunk, firewall logs)",
            "unstructured": "Free-text (regex + optional LLM extraction)",
        },
        "session_stats": get_parser().format_stats,
    }


@app.get("/incidents")
def list_incidents(status: Optional[str] = None):
    """List incidents, optionally filtered by status."""
    # Try ES first, fall back to in-memory cluster data
    try:
        incidents = get_es().list_incidents(status=status)
        return {"incidents": incidents, "count": len(incidents)}
    except Exception:
        pass

    # Fallback: build incident list from in-memory stores
    incidents = list(_incident_store.values())
    if status:
        incidents = [i for i in incidents if i.get("status") == status]
    return {"incidents": incidents, "count": len(incidents)}


@app.get("/incidents/{incident_id}")
def get_incident(incident_id: str):
    """Get full incident details."""
    # Try ES first
    try:
        incident = get_es().get_incident(incident_id)
        if incident:
            return incident
    except Exception:
        pass

    # Fallback: in-memory store
    if incident_id in _incident_store:
        return _incident_store[incident_id]

    # Fallback: cluster engine
    cluster_entry = get_cluster().get_cluster(incident_id)
    if cluster_entry:
        return {
            "incident_id": cluster_entry.incident_id,
            "severity": cluster_entry.severity.value,
            "automation_level": cluster_entry.automation_level,
            "event_count": cluster_entry.event_count,
            "created_at": cluster_entry.created_at.isoformat(),
            "status": "open",
        }
    raise HTTPException(404, "Incident not found")


@app.get("/playbooks/{playbook_id}")
def get_playbook(playbook_id: str):
    """Get a playbook by ID."""
    # Try ES first
    try:
        playbook = get_es().get_playbook(playbook_id)
        if playbook:
            return playbook
    except Exception:
        pass

    # Fallback: in-memory store
    if playbook_id in _playbook_store:
        return _playbook_store[playbook_id]
    raise HTTPException(404, "Playbook not found")


@app.post("/feedback")
def submit_feedback(req: FeedbackRequest):
    """
    Submit analyst feedback for an incident.
    This feeds the knowledge preservation layer.
    """
    # Update incident in ES
    es = get_es()
    try:
        es.update_incident(req.incident_id, {
            "analyst_feedback": req.feedback,
            "analyst_override": req.override_action,
            "status": "false_positive" if req.is_false_positive else "resolved",
            "updated_at": datetime.utcnow().isoformat(),
        })
    except Exception:
        pass

    # Update knowledge store
    knowledge = get_knowledge()
    knowledge.store_feedback(
        req.incident_id,
        req.feedback,
        was_false_positive=req.is_false_positive,
    )

    return {"status": "feedback recorded", "incident_id": req.incident_id}


@app.get("/knowledge/similar")
def find_similar(query: str, n: int = 3):
    """Find similar past incidents by text query."""
    knowledge = get_knowledge()
    results = knowledge.find_similar(query, n_results=n)
    return {"similar_incidents": results}


# ─── Summary ──────────────────────────────────────────────

@app.get("/summary")
def summary():
    """
    Aggregate summary for the SIEM dashboard page.
    Returns event counts, severity breakdown, and timeline data.
    """
    cluster_engine = get_cluster()
    clusters = cluster_engine.get_all_clusters()

    severity_counts = {"low": 0, "medium": 0, "high": 0, "critical": 0}
    automation_counts = {"auto": 0, "suggest": 0, "escalate": 0}
    total_events = 0
    event_rules = []
    rule_counts: dict[str, dict] = {}

    for c in clusters:
        sev = c.get("severity", "low")
        if isinstance(sev, str) and sev in severity_counts:
            severity_counts[sev] += 1
        count = c.get("event_count", 1)
        total_events += count
        auto = c.get("automation_level", "suggest")
        if isinstance(auto, str) and auto in automation_counts:
            automation_counts[auto] += 1

        # Build rule summary from cluster keys
        key = c.get("cluster_key", "unknown")
        if key not in rule_counts:
            rule_counts[key] = {"rule": key, "severity": sev, "count": 0}
        rule_counts[key]["count"] += count

    event_rules = sorted(rule_counts.values(), key=lambda r: r["count"], reverse=True)

    return {
        "total_events": total_events,
        "total_incidents": len(clusters),
        "open_clusters": len([c for c in clusters if not c.get("is_expired", False)]),
        "by_severity": severity_counts,
        "by_automation": automation_counts,
        "access_events": severity_counts["low"] + severity_counts["medium"],
        "threat_events": severity_counts["high"] + severity_counts["critical"],
        "audit_events": automation_counts["auto"],
        "endpoint_events": total_events,
        "event_rules": event_rules[:20],
    }


# ─── Cluster Management ──────────────────────────────────

@app.get("/clusters")
def list_clusters():
    """
    List all open incident clusters.
    Each cluster represents a group of related events that share one incident ID.
    Clusters expire after 30 minutes of inactivity (no new events merging in).
    """
    cluster_engine = get_cluster()
    clusters = cluster_engine.get_all_clusters()
    return {
        "clusters": clusters,
        "open_count": len([c for c in clusters if not c["is_expired"]]),
        "total_count": len(clusters),
    }


@app.delete("/clusters/{incident_id}")
def close_cluster(incident_id: str):
    """
    Manually close a cluster so future events of the same type create a new incident
    instead of merging into this one.  Useful after an incident is resolved.
    """
    cluster_engine = get_cluster()
    closed = cluster_engine.close_cluster(incident_id)
    if not closed:
        raise HTTPException(404, "Cluster not found or already expired")
    return {"status": "cluster closed", "incident_id": incident_id}