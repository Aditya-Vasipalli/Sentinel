"""
Elasticsearch client.

Handles indexing and querying of events, incidents, and playbooks.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any, Optional

from elasticsearch import Elasticsearch

from config.settings import (
    ES_HOST,
    ES_INDEX_EVENTS,
    ES_INDEX_INCIDENTS,
    ES_INDEX_PLAYBOOKS,
)
from src.models.event import NormalizedEvent
from src.models.incident import Incident
from src.models.playbook import Playbook


class ESClient:
    """Elasticsearch operations for SENTINEL."""

    def __init__(self, host: str = ES_HOST):
        self.es = Elasticsearch(
            host,
            request_timeout=2,
            retry_on_timeout=False,
            max_retries=0,
        )
        self._available = False
        try:
            if self.es.ping():
                self._ensure_indices()
                self._available = True
        except Exception:
            pass  # ES not running — degrade gracefully

    def ping(self) -> bool:
        """Check if Elasticsearch is reachable."""
        return self._available

    def _ensure_indices(self):
        """Create indices if they don't exist."""
        for index in (ES_INDEX_EVENTS, ES_INDEX_INCIDENTS, ES_INDEX_PLAYBOOKS):
            if not self.es.indices.exists(index=index):
                self.es.indices.create(index=index)

    # ─── Events ───────────────────────────────────────────

    def index_event(self, event: NormalizedEvent) -> str:
        """Store a normalized event. Returns the event_id."""
        self.es.index(
            index=ES_INDEX_EVENTS,
            id=event.event_id,
            document=event.model_dump(mode="json"),
        )
        return event.event_id

    def index_events_bulk(self, events: list[NormalizedEvent]) -> int:
        """Bulk index events. Returns count indexed."""
        if not events:
            return 0
        operations = []
        for event in events:
            operations.append({"index": {"_index": ES_INDEX_EVENTS, "_id": event.event_id}})
            operations.append(event.model_dump(mode="json"))
        result = self.es.bulk(operations=operations, refresh=True)
        return len(events) - len(result.get("errors", []))

    def get_event(self, event_id: str) -> Optional[dict]:
        """Retrieve a single event."""
        try:
            result = self.es.get(index=ES_INDEX_EVENTS, id=event_id)
            return result["_source"]
        except Exception:
            return None

    def search_events(
        self,
        user: Optional[str] = None,
        src_ip: Optional[str] = None,
        hostname: Optional[str] = None,
        action: Optional[str] = None,
        time_range_minutes: int = 60,
        max_results: int = 100,
    ) -> list[dict]:
        """Search events with filters. Used for correlation."""
        must = []
        if user:
            must.append({"match": {"user": user}})
        if src_ip:
            must.append({"match": {"src_ip": src_ip}})
        if hostname:
            must.append({"match": {"hostname": hostname}})
        if action:
            must.append({"match": {"action": action}})

        must.append({
            "range": {
                "timestamp": {
                    "gte": f"now-{time_range_minutes}m",
                    "lte": "now",
                }
            }
        })

        query = {"bool": {"must": must}} if must else {"match_all": {}}

        result = self.es.search(
            index=ES_INDEX_EVENTS,
            query=query,
            size=max_results,
            sort=[{"timestamp": "desc"}],
        )
        return [hit["_source"] for hit in result["hits"]["hits"]]

    def get_user_baseline(self, user: str, days: int = 30) -> list[dict]:
        """Get historical events for a user (for UEBA baseline)."""
        result = self.es.search(
            index=ES_INDEX_EVENTS,
            query={
                "bool": {
                    "must": [
                        {"match": {"user": user}},
                        {"range": {"timestamp": {"gte": f"now-{days}d"}}},
                    ]
                }
            },
            size=1000,
            sort=[{"timestamp": "desc"}],
        )
        return [hit["_source"] for hit in result["hits"]["hits"]]

    # ─── Incidents ────────────────────────────────────────

    def index_incident(self, incident: Incident) -> str:
        """Store an incident. Returns incident_id."""
        self.es.index(
            index=ES_INDEX_INCIDENTS,
            id=incident.incident_id,
            document=incident.model_dump(mode="json"),
            refresh=True,
        )
        return incident.incident_id

    def get_incident(self, incident_id: str) -> Optional[dict]:
        """Retrieve a single incident."""
        try:
            result = self.es.get(index=ES_INDEX_INCIDENTS, id=incident_id)
            return result["_source"]
        except Exception:
            return None

    def update_incident(self, incident_id: str, updates: dict) -> bool:
        """Partial update of an incident."""
        try:
            self.es.update(
                index=ES_INDEX_INCIDENTS,
                id=incident_id,
                doc=updates,
                refresh=True,
            )
            return True
        except Exception:
            return False

    def list_incidents(self, status: Optional[str] = None, max_results: int = 50) -> list[dict]:
        """List incidents, optionally filtered by status."""
        query = {"match": {"status": status}} if status else {"match_all": {}}
        result = self.es.search(
            index=ES_INDEX_INCIDENTS,
            query=query,
            size=max_results,
            sort=[{"created_at": "desc"}],
        )
        return [hit["_source"] for hit in result["hits"]["hits"]]

    # ─── Playbooks ────────────────────────────────────────

    def index_playbook(self, playbook: Playbook) -> str:
        """Store a generated playbook."""
        self.es.index(
            index=ES_INDEX_PLAYBOOKS,
            id=playbook.playbook_id,
            document=playbook.model_dump(mode="json"),
            refresh=True,
        )
        return playbook.playbook_id

    def get_playbook(self, playbook_id: str) -> Optional[dict]:
        """Retrieve a playbook."""
        try:
            result = self.es.get(index=ES_INDEX_PLAYBOOKS, id=playbook_id)
            return result["_source"]
        except Exception:
            return None
