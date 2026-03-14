"""
LLM-assisted log parser.

When all deterministic parsers fail to extract meaningful fields from
an unknown/custom log format, the LLM is used as a last resort to
identify and extract security-relevant fields.

This is OPTIONAL and expensive (~2-5s per log). Only invoked when:
1. The deterministic parser returns action="unstructured_event"
2. The GenericFieldExtractor found no IPs, users, or actions
3. The log is long enough to potentially contain useful data
"""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any, Optional

from src.models.event import LogSource, NormalizedEvent


_LLM_PARSE_PROMPT = """You are a log parser. Extract security-relevant fields from this raw log entry.

RAW LOG:
{log_text}

Return a JSON object with ONLY the fields you can confidently extract:
{{
  "timestamp": "ISO-8601 or null",
  "src_ip": "source IP or null",
  "dst_ip": "destination IP or null",
  "user": "username or null",
  "hostname": "hostname or null",
  "action": "what happened (e.g. login_failed, file_access, connection_denied)",
  "category": "log category (e.g. authentication, network, endpoint, firewall)",
  "outcome": "success or failure or null",
  "severity": "critical/high/medium/low or null",
  "summary": "one-line description of the event"
}}

Rules:
- Only include fields with actual values, use null for unknown
- action MUST be a short snake_case descriptor
- Be precise, do not guess
"""


class LLMLogParser:
    """
    Uses the local Ollama LLM to parse completely unknown log formats.
    Falls back gracefully if LLM is unavailable.
    """

    def __init__(self, enabled: bool = True) -> None:
        self.enabled = enabled
        self._llm = None

    def _get_llm(self):
        """Lazy LLM initialization."""
        if self._llm is None:
            try:
                from src.agent.llm import get_llm
                self._llm = get_llm()
            except Exception:
                self.enabled = False
        return self._llm

    def should_invoke(self, event: NormalizedEvent) -> bool:
        """
        Decide if LLM parsing is needed.
        Only invoke when deterministic parsing found almost nothing.
        """
        if not self.enabled:
            return False

        # Skip if deterministic parser already found useful fields
        has_action = event.action not in ("unknown", "unstructured_event")
        has_user = event.user is not None
        has_ip = event.src_ip is not None or event.dst_ip is not None

        if has_action and (has_user or has_ip):
            return False  # Deterministic parser did fine

        # Skip very short logs (not worth LLM cost)
        raw = event.raw_log or ""
        if len(raw) < 20:
            return False

        return True

    def parse(self, raw_text: str, source: LogSource) -> Optional[NormalizedEvent]:
        """
        Use LLM to extract fields from raw text.
        Returns enhanced NormalizedEvent or None on failure.
        """
        llm = self._get_llm()
        if llm is None:
            return None

        prompt = _LLM_PARSE_PROMPT.format(log_text=raw_text[:2000])  # Truncate

        try:
            from src.agent.llm import llm_invoke_json
            result = llm_invoke_json(prompt)
        except Exception:
            return None

        if not result or not isinstance(result, dict):
            return None

        # Parse timestamp
        timestamp = datetime.utcnow()
        ts_str = result.get("timestamp")
        if ts_str:
            for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%d %H:%M:%S"):
                try:
                    timestamp = datetime.strptime(ts_str[:19], fmt[:19])
                    break
                except (ValueError, TypeError):
                    continue

        return NormalizedEvent(
            timestamp=timestamp,
            source=source,
            src_ip=result.get("src_ip"),
            dst_ip=result.get("dst_ip"),
            user=result.get("user"),
            hostname=result.get("hostname"),
            action=result.get("action") or "llm_parsed_event",
            category=result.get("category") or "llm_parsed",
            outcome=result.get("outcome"),
            source_severity=result.get("severity"),
            details={"raw_message": raw_text, "llm_summary": result.get("summary"), "llm_parsed": True},
            raw_log=raw_text,
        )

    def enrich(self, event: NormalizedEvent) -> NormalizedEvent:
        """
        Enrich an existing NormalizedEvent with LLM-extracted fields.
        Only fills in missing fields, doesn't overwrite existing ones.
        """
        if not self.should_invoke(event):
            return event

        llm_event = self.parse(event.raw_log or "", event.source)
        if llm_event is None:
            return event

        # Merge: keep existing fields, fill gaps with LLM
        merged = event.model_copy()
        if not merged.src_ip and llm_event.src_ip:
            merged.src_ip = llm_event.src_ip
        if not merged.dst_ip and llm_event.dst_ip:
            merged.dst_ip = llm_event.dst_ip
        if not merged.user and llm_event.user:
            merged.user = llm_event.user
        if not merged.hostname and llm_event.hostname:
            merged.hostname = llm_event.hostname
        if merged.action in ("unknown", "unstructured_event") and llm_event.action:
            merged.action = llm_event.action
        if not merged.category and llm_event.category:
            merged.category = llm_event.category
        if not merged.outcome and llm_event.outcome:
            merged.outcome = llm_event.outcome
        if not merged.source_severity and llm_event.source_severity:
            merged.source_severity = llm_event.source_severity

        # Mark as LLM-enriched in details
        details = dict(merged.details)
        details["llm_enriched"] = True
        if llm_event.details.get("llm_summary"):
            details["llm_summary"] = llm_event.details["llm_summary"]
        merged.details = details

        return merged
