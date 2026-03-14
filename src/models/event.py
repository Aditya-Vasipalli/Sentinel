"""
Raw and normalized event schemas.

RawLog = whatever comes in (any format)
NormalizedEvent = our internal standard (everything converts to this)
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field
import uuid


class LogSource(str, Enum):
    """Where the log came from."""
    SIEM = "siem"
    EDR = "edr"
    FIREWALL = "firewall"
    AUTH = "auth"
    PROXY = "proxy"
    DNS = "dns"
    CUSTOM = "custom"


class RawLog(BaseModel):
    """
    Raw log as received. Can be any format.
    We store the original and track where it came from.
    """
    raw: str | dict[str, Any]
    source: LogSource = LogSource.CUSTOM
    received_at: datetime = Field(default_factory=datetime.utcnow)
    metadata: dict[str, Any] = Field(default_factory=dict)


class NormalizedEvent(BaseModel):
    """
    Our internal standard event schema.
    Every log gets converted to this before analysis.
    
    This is the contract between ingestion and detection.
    """
    event_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: datetime
    source: LogSource

    # Who
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    user: Optional[str] = None
    hostname: Optional[str] = None

    # What
    action: str  # e.g. "login_failed", "file_access", "process_start"
    category: Optional[str] = None  # e.g. "authentication", "network", "endpoint"
    outcome: Optional[str] = None  # "success", "failure"

    # Severity from source (if any)
    source_severity: Optional[str] = None

    # Extra fields (varies by source)
    details: dict[str, Any] = Field(default_factory=dict)

    # Original raw log reference
    raw_log: Optional[str] = None
