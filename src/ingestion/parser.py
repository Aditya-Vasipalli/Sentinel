"""
Universal Log Parser — Scalable, Format-Agnostic.

Ingests ANY format of structured or unstructured logs:

STRUCTURED:
  - JSON (dict or string, nested or flat)
  - CEF (Common Event Format — ArcSight, Splunk)
  - LEEF (Log Event Extended Format — IBM QRadar)
  - XML (Windows Event Log, generic XML)
  - CSV/TSV (header auto-detection or positional)
  - W3C Extended Log Format (IIS, Apache)
  - NCSA Common/Combined Log Format (Apache, Nginx access logs)

SEMI-STRUCTURED:
  - Syslog (BSD/RFC 3164, IETF/RFC 5424)
  - Key=Value pairs (Splunk, firewall logs)

UNSTRUCTURED:
  - Free-text logs (application logs, custom formats)
  - Multi-line logs (Java stack traces, etc.)
  - Any text — GenericFieldExtractor pulls IPs, users, timestamps, etc.

Adaptive: FormatDetector auto-identifies the format with confidence.
"""

from __future__ import annotations

import csv
import io
import json
import re
import xml.etree.ElementTree as ET
from datetime import datetime
from enum import Enum
from typing import Any, Optional

from src.models.event import LogSource, NormalizedEvent, RawLog
from src.ingestion.field_extractor import GenericFieldExtractor


# ─── Format Enum ──────────────────────────────────────────

class LogFormat(str, Enum):
    """Detected log format."""
    JSON = "json"
    CEF = "cef"
    LEEF = "leef"
    XML = "xml"
    CSV = "csv"
    W3C = "w3c"
    CLF = "clf"              # NCSA Common/Combined Log Format
    SYSLOG_BSD = "syslog_bsd"
    SYSLOG_RFC5424 = "syslog_rfc5424"
    KEY_VALUE = "key_value"
    UNSTRUCTURED = "unstructured"


# ─── Format Detector ─────────────────────────────────────

class FormatDetector:
    """
    Auto-detect log format from content with confidence scoring.
    Returns (format, confidence) tuple.
    """

    # Common Log Format: 127.0.0.1 - frank [10/Oct/2000:13:55:36 -0700] "GET /apache_pb.gif HTTP/1.0" 200 2326
    _CLF_PATTERN = re.compile(
        r'^\S+\s+\S+\s+\S+\s+\[.+?\]\s+"[A-Z]+\s+\S+\s+\S+"\s+\d{3}\s+'
    )

    # W3C: starts with #Fields: or #Version:
    _W3C_HEADER = re.compile(r"^#(Fields|Version|Date|Software):", re.MULTILINE)

    # Syslog RFC5424: <PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID
    _SYSLOG_RFC5424 = re.compile(
        r"^<\d{1,3}>\d+\s+\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}"
    )

    # Syslog BSD: <PRI> or "Feb 12 10:30:00 hostname ..."
    _SYSLOG_BSD = re.compile(
        r"^(?:<\d{1,3}>)?[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+"
    )

    # KV: at least 3 key=value pairs
    _KV_PAIRS = re.compile(r'(\w+)=(?:"[^"]*?"|\S+)')

    def detect(self, text: str) -> tuple[LogFormat, float]:
        """
        Detect log format. Returns (LogFormat, confidence 0.0-1.0).
        """
        text = text.strip()
        if not text:
            return LogFormat.UNSTRUCTURED, 0.1

        # JSON
        if text.startswith("{") or text.startswith("["):
            try:
                json.loads(text)
                return LogFormat.JSON, 0.99
            except json.JSONDecodeError:
                pass

        # XML
        if text.startswith("<?xml") or text.startswith("<Event") or text.startswith("<event") or text.startswith("<log"):
            try:
                ET.fromstring(text)
                return LogFormat.XML, 0.95
            except ET.ParseError:
                if text.startswith("<"):
                    return LogFormat.XML, 0.6

        # CEF
        if "CEF:" in text[:200]:
            return LogFormat.CEF, 0.95

        # LEEF
        if "LEEF:" in text[:200]:
            return LogFormat.LEEF, 0.95

        # Syslog RFC5424
        if self._SYSLOG_RFC5424.match(text):
            return LogFormat.SYSLOG_RFC5424, 0.9

        # W3C (check for header lines)
        if self._W3C_HEADER.search(text):
            return LogFormat.W3C, 0.9

        # CLF (Apache/Nginx access logs)
        if self._CLF_PATTERN.match(text):
            return LogFormat.CLF, 0.9

        # Syslog BSD
        if self._SYSLOG_BSD.match(text):
            return LogFormat.SYSLOG_BSD, 0.85

        # CSV/TSV — check for consistent delimiters
        if self._looks_like_csv(text):
            return LogFormat.CSV, 0.7

        # Key-Value — at least 3 pairs
        kv_matches = self._KV_PAIRS.findall(text)
        if len(kv_matches) >= 3:
            return LogFormat.KEY_VALUE, 0.75

        # Fallback: unstructured
        return LogFormat.UNSTRUCTURED, 0.5

    def _looks_like_csv(self, text: str) -> bool:
        """Check if text looks like CSV/TSV."""
        lines = text.strip().split("\n")
        if len(lines) < 1:
            return False
        first_line = lines[0]
        # Check for consistent comma or tab counts across lines
        for delim in (",", "\t"):
            count = first_line.count(delim)
            if count >= 2:
                if len(lines) == 1:
                    return True
                # Check second line has similar delimiter count
                if len(lines) >= 2 and abs(lines[1].count(delim) - count) <= 1:
                    return True
        return False

    def detect_batch(self, texts: list[str]) -> LogFormat:
        """Detect format from a batch of logs (majority vote)."""
        if not texts:
            return LogFormat.UNSTRUCTURED
        votes: dict[LogFormat, float] = {}
        for text in texts[:20]:  # Sample up to 20
            fmt, conf = self.detect(text)
            votes[fmt] = votes.get(fmt, 0) + conf
        return max(votes, key=votes.get)


# ─── Main Parser ──────────────────────────────────────────

class LogParser:
    """
    Universal multi-format log parser.
    Auto-detects format and normalizes ANY log to NormalizedEvent.
    """

    def __init__(self) -> None:
        self._detector = FormatDetector()
        self._extractor = GenericFieldExtractor()
        self._format_stats: dict[str, int] = {}  # Track format distribution

    @property
    def format_stats(self) -> dict[str, int]:
        """Returns count of logs parsed per format."""
        return dict(self._format_stats)

    def parse(self, raw: RawLog) -> NormalizedEvent:
        """Parse a RawLog into a NormalizedEvent. Accepts ANY format."""

        if isinstance(raw.raw, dict):
            self._track("json")
            return self._parse_json(raw.raw, raw.source)

        text: str = raw.raw.strip()
        if not text:
            return self._fallback("", raw.source)

        # Auto-detect format
        fmt, confidence = self._detector.detect(text)
        self._track(fmt.value)

        # Dispatch to appropriate parser
        dispatch = {
            LogFormat.JSON: lambda: self._parse_json(json.loads(text), raw.source),
            LogFormat.CEF: lambda: self._parse_cef(text, raw.source),
            LogFormat.LEEF: lambda: self._parse_leef(text, raw.source),
            LogFormat.XML: lambda: self._parse_xml(text, raw.source),
            LogFormat.CSV: lambda: self._parse_csv(text, raw.source),
            LogFormat.W3C: lambda: self._parse_w3c(text, raw.source),
            LogFormat.CLF: lambda: self._parse_clf(text, raw.source),
            LogFormat.SYSLOG_BSD: lambda: self._parse_syslog(text, raw.source),
            LogFormat.SYSLOG_RFC5424: lambda: self._parse_syslog_rfc5424(text, raw.source),
            LogFormat.KEY_VALUE: lambda: self._parse_kv(text, raw.source),
            LogFormat.UNSTRUCTURED: lambda: self._parse_unstructured(text, raw.source),
        }

        parser_fn = dispatch.get(fmt, lambda: self._parse_unstructured(text, raw.source))

        try:
            return parser_fn()
        except Exception:
            # If the detected parser fails, fall back to unstructured
            return self._parse_unstructured(text, raw.source)

    def parse_batch(self, raws: list[RawLog]) -> list[NormalizedEvent]:
        """Parse a batch of logs. Useful for bulk ingestion."""
        return [self.parse(r) for r in raws]

    def _track(self, fmt: str) -> None:
        self._format_stats[fmt] = self._format_stats.get(fmt, 0) + 1

    # ─── JSON ─────────────────────────────────────────────

    def _parse_json(self, data: dict[str, Any], source: LogSource) -> NormalizedEvent:
        """Parse a JSON log entry. Handles flat, nested, and vendor-specific schemas."""
        # Flatten nested structures for field extraction
        flat = self._flatten_json(data)

        timestamp = self._extract_timestamp(flat) or datetime.utcnow()

        def _str(*keys: str) -> Optional[str]:
            """Get the first string value from flat dict, skipping dicts."""
            for k in keys:
                v = flat.get(k)
                if isinstance(v, str) and v:
                    return v
            return None

        return NormalizedEvent(
            timestamp=timestamp,
            source=source,
            src_ip=_str("src_ip", "source_ip", "srcip", "source.ip",
                        "client_ip", "remote_addr", "sourceIPAddress"),
            dst_ip=_str("dst_ip", "dest_ip", "dstip", "destination.ip", "server_ip"),
            user=_str("user", "username", "user_name", "user.name",
                      "actor", "account_name", "userIdentity.userName", "principalName"),
            hostname=_str("hostname", "host", "computer_name", "host.name", "deviceHostname"),
            action=_str("action", "event_type", "activity", "eventName",
                        "event.action", "operation", "EventID") or "unknown",
            category=_str("category", "event_category", "event.category", "eventSource"),
            outcome=_str("outcome", "result", "status", "event.outcome",
                         "responseElements.ConsoleLogin"),
            source_severity=_str("severity", "priority", "event.severity", "level"),
            details=data,
            raw_log=json.dumps(data),
        )

    def _flatten_json(self, data: dict[str, Any], prefix: str = "") -> dict[str, Any]:
        """Flatten nested JSON: {'a': {'b': 1}} → {'a.b': 1}"""
        items: dict[str, Any] = {}
        for k, v in data.items():
            new_key = f"{prefix}{k}" if not prefix else f"{prefix}.{k}"
            if isinstance(v, dict):
                items.update(self._flatten_json(v, new_key))
            else:
                items[new_key] = v
        # Also keep top-level keys for backward compat
        items.update(data)
        return items

    # ─── CEF (Common Event Format) ────────────────────────

    def _parse_cef(self, text: str, source: LogSource) -> NormalizedEvent:
        """
        Parse CEF: CEF:0|Vendor|Product|Version|EventID|Name|Severity|Extensions
        """
        cef_match = re.match(
            r".*?CEF:(\d+)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|(.*)",
            text,
        )
        if not cef_match:
            return self._parse_unstructured(text, source)

        _, vendor, product, version, event_id, name, severity, extensions = cef_match.groups()
        ext = self._parse_cef_extensions(extensions)

        return NormalizedEvent(
            timestamp=(self._extract_timestamp(ext) if ext else None) or datetime.utcnow(),
            source=source,
            src_ip=ext.get("src"),
            dst_ip=ext.get("dst"),
            user=ext.get("suser") or ext.get("duser"),
            hostname=ext.get("shost") or ext.get("dhost"),
            action=name,
            category=product,
            outcome=ext.get("outcome"),
            source_severity=severity,
            details={"vendor": vendor, "product": product, "event_id": event_id, **ext},
            raw_log=text,
        )

    def _parse_cef_extensions(self, ext_str: str) -> dict[str, str]:
        result = {}
        pattern = r"(\w+)=(.*?)(?=\s+\w+=|$)"
        for match in re.finditer(pattern, ext_str):
            result[match.group(1)] = match.group(2).strip()
        return result

    # ─── LEEF (IBM QRadar) ────────────────────────────────

    def _parse_leef(self, text: str, source: LogSource) -> NormalizedEvent:
        """
        Parse LEEF: LEEF:Version|Vendor|Product|Version|EventID|Extensions
        Delimiter is tab by default, or specified in header.
        """
        leef_match = re.match(
            r".*?LEEF:(\S+)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|(.*)",
            text,
        )
        if not leef_match:
            return self._parse_unstructured(text, source)

        leef_ver, vendor, product, version, event_id, extensions = leef_match.groups()

        # LEEF 2.0 allows custom delimiter (first char of extensions)
        delim = "\t"
        if leef_ver.startswith("2"):
            if extensions:
                delim = extensions[0]
                extensions = extensions[1:]

        # Parse extensions
        ext: dict[str, str] = {}
        for pair in extensions.split(delim):
            if "=" in pair:
                k, _, v = pair.partition("=")
                ext[k.strip()] = v.strip()

        return NormalizedEvent(
            timestamp=(self._extract_timestamp(ext) if ext else None) or datetime.utcnow(),
            source=source,
            src_ip=ext.get("src") or ext.get("srcIP"),
            dst_ip=ext.get("dst") or ext.get("dstIP"),
            user=ext.get("usrName") or ext.get("identSrc"),
            hostname=ext.get("srcHostName") or ext.get("identHostName"),
            action=event_id,
            category=product,
            outcome=ext.get("action"),
            source_severity=ext.get("sev") or ext.get("severity"),
            details={"vendor": vendor, "product": product, "event_id": event_id, **ext},
            raw_log=text,
        )

    # ─── XML (Windows Event Log, generic) ─────────────────

    def _parse_xml(self, text: str, source: LogSource) -> NormalizedEvent:
        """Parse XML logs (Windows Event XML, generic XML)."""
        try:
            root = ET.fromstring(text)
        except ET.ParseError:
            return self._parse_unstructured(text, source)

        # Flatten XML to dict
        data = self._xml_to_dict(root)
        flat = self._flatten_json(data)

        # Try Windows Event Log structure
        ns = ""
        ns_match = re.match(r"\{(.+?)\}", root.tag)
        if ns_match:
            ns = f"{{{ns_match.group(1)}}}"

        # Windows Event Log specific
        system = root.find(f"{ns}System")
        event_data = root.find(f"{ns}EventData")

        if system is not None:
            return self._parse_windows_event_xml(system, event_data, ns, flat, text, source)

        # Generic XML: extract fields from flattened data
        timestamp = self._extract_timestamp(flat)
        extracted = self._extractor.extract(text)

        return NormalizedEvent(
            timestamp=timestamp if timestamp != datetime.utcnow() else (extracted.get("timestamp") or datetime.utcnow()),
            source=source,
            src_ip=flat.get("src_ip") or flat.get("SourceIP") or extracted.get("src_ip"),
            dst_ip=flat.get("dst_ip") or flat.get("DestinationIP") or extracted.get("dst_ip"),
            user=flat.get("user") or flat.get("User") or extracted.get("user"),
            hostname=flat.get("hostname") or flat.get("Computer") or extracted.get("hostname"),
            action=flat.get("action") or flat.get("EventType") or extracted.get("action") or "xml_event",
            category=flat.get("category") or "xml",
            details=data,
            raw_log=text,
        )

    def _parse_windows_event_xml(
        self, system: ET.Element, event_data: Optional[ET.Element],
        ns: str, flat: dict, text: str, source: LogSource,
    ) -> NormalizedEvent:
        """Parse Windows Event Log XML specifically."""
        # Extract System fields
        event_id_el = system.find(f"{ns}EventID")
        computer_el = system.find(f"{ns}Computer")
        time_el = system.find(f"{ns}TimeCreated")
        channel_el = system.find(f"{ns}Channel")
        level_el = system.find(f"{ns}Level")
        provider_el = system.find(f"{ns}Provider")

        event_id = event_id_el.text if event_id_el is not None else "unknown"
        computer = computer_el.text if computer_el is not None else None
        channel = channel_el.text if channel_el is not None else None
        provider = provider_el.get("Name") if provider_el is not None else None

        timestamp = datetime.utcnow()
        if time_el is not None:
            ts_str = time_el.get("SystemTime", "")
            try:
                timestamp = datetime.strptime(ts_str[:19], "%Y-%m-%dT%H:%M:%S")
            except ValueError:
                pass

        # Windows severity levels: 1=Critical, 2=Error, 3=Warning, 4=Info
        severity_map = {"1": "critical", "2": "high", "3": "medium", "4": "low", "5": "low"}
        level_text = level_el.text if level_el is not None else None
        severity = severity_map.get(level_text, level_text)

        # Extract EventData
        details: dict[str, Any] = {"EventID": event_id, "Channel": channel, "Provider": provider}
        user = None
        src_ip = None
        if event_data is not None:
            for data_el in event_data:
                name = data_el.get("Name", data_el.tag.replace(ns, ""))
                val = data_el.text or ""
                details[name] = val
                # Common Windows Event field mapping
                if name in ("TargetUserName", "SubjectUserName"):
                    user = user or val
                if name in ("IpAddress", "SourceAddress"):
                    src_ip = src_ip or val

        return NormalizedEvent(
            timestamp=timestamp,
            source=source,
            src_ip=src_ip,
            hostname=computer,
            user=user,
            action=f"EventID_{event_id}",
            category=channel or "windows",
            source_severity=severity,
            details=details,
            raw_log=text,
        )

    def _xml_to_dict(self, element: ET.Element) -> dict[str, Any]:
        """Recursively convert XML element tree to dict."""
        result: dict[str, Any] = {}
        # Attributes
        if element.attrib:
            result.update(element.attrib)
        # Children
        for child in element:
            tag = child.tag.split("}")[-1]  # Remove namespace
            child_data = self._xml_to_dict(child)
            if child.text and child.text.strip():
                child_data["_text"] = child.text.strip()
            if tag in result:
                # Handle repeated tags as list
                if not isinstance(result[tag], list):
                    result[tag] = [result[tag]]
                result[tag].append(child_data)
            else:
                result[tag] = child_data
        # Text content
        if element.text and element.text.strip() and not result:
            return {"_text": element.text.strip()}
        return result

    # ─── CSV/TSV ──────────────────────────────────────────

    def _parse_csv(self, text: str, source: LogSource) -> NormalizedEvent:
        """Parse CSV/TSV log. Auto-detects headers vs headerless."""
        lines = text.strip().split("\n")
        # Skip comment lines
        data_lines = [l for l in lines if not l.startswith("#")]
        if not data_lines:
            return self._parse_unstructured(text, source)

        # Detect delimiter
        delim = ","
        if "\t" in data_lines[0]:
            delim = "\t"

        reader = csv.reader(io.StringIO("\n".join(data_lines)), delimiter=delim)
        rows = list(reader)
        if not rows:
            return self._parse_unstructured(text, source)

        # If first row looks like a header (has alphabetic values), use it
        if len(rows) >= 2 and all(not cell.replace(".", "").replace("-", "").replace(":", "").isdigit() for cell in rows[0] if cell):
            headers = [h.strip().lower() for h in rows[0]]
            data_row = rows[1] if len(rows) > 1 else rows[0]
            details = dict(zip(headers, data_row))
        else:
            # No header — positional
            row = rows[0]
            details = {f"field_{i}": v for i, v in enumerate(row)}

        # Also run generic extractor on the raw text
        extracted = self._extractor.extract(text)

        return NormalizedEvent(
            timestamp=self._extract_timestamp(details) or extracted.get("timestamp", datetime.utcnow()),
            source=source,
            src_ip=details.get("src_ip") or details.get("source_ip") or details.get("c-ip") or extracted.get("src_ip"),
            dst_ip=details.get("dst_ip") or details.get("dest_ip") or details.get("s-ip") or extracted.get("dst_ip"),
            user=details.get("user") or details.get("username") or details.get("cs-username") or extracted.get("user"),
            hostname=details.get("hostname") or details.get("host") or details.get("s-computername") or extracted.get("hostname"),
            action=details.get("action") or details.get("cs-method") or extracted.get("action") or "csv_event",
            category="csv",
            outcome=details.get("outcome") or details.get("sc-status") or extracted.get("outcome"),
            details=details,
            raw_log=text,
        )

    # ─── W3C Extended Log Format (IIS) ────────────────────

    def _parse_w3c(self, text: str, source: LogSource) -> NormalizedEvent:
        """Parse W3C Extended Log Format (IIS, Apache)."""
        lines = text.strip().split("\n")
        fields_line = None
        data_lines = []
        metadata: dict[str, str] = {}

        for line in lines:
            if line.startswith("#Fields:"):
                fields_line = line[len("#Fields:"):].strip()
            elif line.startswith("#"):
                key, _, val = line[1:].partition(":")
                metadata[key.strip().lower()] = val.strip()
            else:
                data_lines.append(line)

        if not fields_line or not data_lines:
            return self._parse_unstructured(text, source)

        headers = fields_line.split()
        row = data_lines[0].split()
        details = dict(zip(headers, row))

        # W3C field mapping
        timestamp = datetime.utcnow()
        date_str = details.get("date", "")
        time_str = details.get("time", "")
        if date_str and time_str:
            try:
                timestamp = datetime.strptime(f"{date_str} {time_str}", "%Y-%m-%d %H:%M:%S")
            except ValueError:
                pass

        return NormalizedEvent(
            timestamp=timestamp,
            source=source,
            src_ip=details.get("c-ip"),
            dst_ip=details.get("s-ip"),
            user=details.get("cs-username") or details.get("cs(User-Agent)"),
            hostname=details.get("s-computername") or details.get("s-sitename"),
            action=details.get("cs-method") or "w3c_event",
            category="w3c",
            outcome=details.get("sc-status"),
            source_severity=None,
            details=details,
            raw_log=text,
        )

    # ─── CLF / NCSA (Apache/Nginx access logs) ───────────

    _CLF_PATTERN = re.compile(
        r'^(\S+)\s+(\S+)\s+(\S+)\s+\[(.+?)\]\s+"(\S+)\s+(\S+)\s+(\S+)"\s+(\d{3})\s+(\S+)'
        r'(?:\s+"([^"]*?)"\s+"([^"]*?)")?'
    )

    def _parse_clf(self, text: str, source: LogSource) -> NormalizedEvent:
        """Parse NCSA Common/Combined Log Format (Apache, Nginx)."""
        match = self._CLF_PATTERN.match(text.strip())
        if not match:
            return self._parse_unstructured(text, source)

        groups = match.groups()
        ip = groups[0]
        ident = groups[1]
        user = groups[2] if groups[2] != "-" else None
        ts_str = groups[3]
        method = groups[4]
        path = groups[5]
        protocol = groups[6]
        status = groups[7]
        size = groups[8]
        referer = groups[9] if len(groups) > 9 else None
        user_agent = groups[10] if len(groups) > 10 else None

        # Parse timestamp: 10/Oct/2000:13:55:36 -0700
        timestamp = datetime.utcnow()
        try:
            timestamp = datetime.strptime(ts_str.split()[0], "%d/%b/%Y:%H:%M:%S")
        except ValueError:
            pass

        details: dict[str, Any] = {
            "method": method, "path": path, "protocol": protocol,
            "status_code": status, "bytes": size,
        }
        if referer and referer != "-":
            details["referer"] = referer
        if user_agent and user_agent != "-":
            details["user_agent"] = user_agent

        return NormalizedEvent(
            timestamp=timestamp,
            source=source,
            src_ip=ip if ip != "-" else None,
            user=user,
            action=method,
            category="web_access",
            outcome="success" if status.startswith("2") else ("failure" if status.startswith(("4", "5")) else status),
            details=details,
            raw_log=text,
        )

    # ─── Syslog BSD (RFC 3164) ────────────────────────────

    def _parse_syslog(self, text: str, source: LogSource) -> NormalizedEvent:
        """Parse BSD syslog (RFC 3164)."""
        # Strip optional PRI
        stripped = re.sub(r"^<\d{1,3}>", "", text)

        match = re.match(
            r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(\S+?)(?:\[(\d+)\])?:\s*(.*)",
            stripped,
        )
        if not match:
            return self._parse_unstructured(text, source)

        timestamp_str, hostname, program, pid, message = match.groups()
        timestamp_str = f"{datetime.utcnow().year} {timestamp_str}"
        try:
            timestamp = datetime.strptime(timestamp_str, "%Y %b %d %H:%M:%S")
        except ValueError:
            timestamp = datetime.utcnow()

        # Extract structured data from message
        details = self._extract_kv_from_message(message)
        details["program"] = program
        if pid:
            details["pid"] = pid

        # Also run generic extractor on the message
        extracted = self._extractor.extract(message)

        return NormalizedEvent(
            timestamp=timestamp,
            source=source,
            hostname=hostname,
            user=details.get("user") or extracted.get("user"),
            src_ip=details.get("src") or details.get("from") or extracted.get("src_ip"),
            dst_ip=extracted.get("dst_ip"),
            action=extracted.get("action") or program,
            category="syslog",
            outcome=extracted.get("outcome"),
            details={**details, "message": message},
            raw_log=text,
        )

    # ─── Syslog RFC 5424 ─────────────────────────────────

    def _parse_syslog_rfc5424(self, text: str, source: LogSource) -> NormalizedEvent:
        """
        Parse RFC 5424 syslog:
        <PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID STRUCTURED-DATA MSG
        """
        match = re.match(
            r"^<(\d{1,3})>(\d+)\s+"                      # PRI, VERSION
            r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\S*)\s+"  # TIMESTAMP
            r"(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+"          # HOST, APP, PROCID, MSGID
            r"(?:\[([^\]]*)\]\s*)?"                       # STRUCTURED-DATA
            r"(.*)",                                      # MSG
            text,
        )
        if not match:
            return self._parse_syslog(text, source)

        pri, version, ts_str, hostname, app, procid, msgid, sd, message = match.groups()

        # Parse timestamp
        try:
            timestamp = datetime.strptime(ts_str[:19], "%Y-%m-%dT%H:%M:%S")
        except ValueError:
            timestamp = datetime.utcnow()

        # Parse structured data
        details: dict[str, Any] = {"app": app, "procid": procid, "msgid": msgid}
        if sd:
            sd_pairs = re.findall(r'(\w+)="([^"]*)"', sd)
            for k, v in sd_pairs:
                details[k] = v

        # Also extract from message
        msg_kv = self._extract_kv_from_message(message or "")
        details.update(msg_kv)

        extracted = self._extractor.extract(message or "")

        # Calculate severity from PRI
        try:
            pri_val = int(pri)
            severity_val = pri_val % 8
            sev_map = {0: "critical", 1: "critical", 2: "critical", 3: "high",
                       4: "medium", 5: "medium", 6: "low", 7: "low"}
            severity = sev_map.get(severity_val, "low")
        except (ValueError, KeyError):
            severity = None

        return NormalizedEvent(
            timestamp=timestamp,
            source=source,
            hostname=hostname if hostname != "-" else None,
            user=details.get("user") or extracted.get("user"),
            src_ip=details.get("src") or extracted.get("src_ip"),
            dst_ip=details.get("dst") or extracted.get("dst_ip"),
            action=extracted.get("action") or app,
            category="syslog",
            outcome=extracted.get("outcome"),
            source_severity=severity,
            details={**details, "message": message},
            raw_log=text,
        )

    # ─── Key-Value ────────────────────────────────────────

    def _parse_kv(self, text: str, source: LogSource) -> NormalizedEvent:
        """Parse key=value formatted logs."""
        details = self._extract_kv_from_message(text)

        # Also run generic extractor for fields KV might miss
        extracted = self._extractor.extract(text)

        return NormalizedEvent(
            timestamp=self._extract_timestamp(details) or extracted.get("timestamp", datetime.utcnow()),
            source=source,
            src_ip=details.get("src_ip") or details.get("src") or extracted.get("src_ip"),
            dst_ip=details.get("dst_ip") or details.get("dst") or extracted.get("dst_ip"),
            user=details.get("user") or details.get("username") or extracted.get("user"),
            hostname=details.get("hostname") or details.get("host") or extracted.get("hostname"),
            action=details.get("action") or details.get("event") or extracted.get("action") or "unknown",
            category=details.get("category"),
            outcome=details.get("outcome") or details.get("result") or extracted.get("outcome"),
            details=details,
            raw_log=text,
        )

    # ─── Unstructured / Free-Text ─────────────────────────

    def _parse_unstructured(self, text: str, source: LogSource) -> NormalizedEvent:
        """
        Parse completely unstructured text using GenericFieldExtractor.
        This is the fallback that handles ANY text — application logs,
        custom formats, firewall output, stack traces, etc.
        """
        extracted = self._extractor.extract(text)

        # Try KV extraction too, as fallback enrichment
        kv_data = self._extract_kv_from_message(text)

        # Merge: extracted fields take priority, KV fills gaps
        details: dict[str, Any] = {"raw_message": text}
        details.update(kv_data)
        if extracted.get("detected_ips"):
            details["detected_ips"] = extracted["detected_ips"]
        if extracted.get("detected_ports"):
            details["detected_ports"] = extracted["detected_ports"]
        if extracted.get("urls"):
            details["urls"] = extracted["urls"]
        if extracted.get("file_paths"):
            details["file_paths"] = extracted["file_paths"]

        return NormalizedEvent(
            timestamp=extracted.get("timestamp") or self._extract_timestamp(kv_data) or datetime.utcnow(),
            source=source,
            src_ip=extracted.get("src_ip") or kv_data.get("src_ip") or kv_data.get("src"),
            dst_ip=extracted.get("dst_ip") or kv_data.get("dst_ip") or kv_data.get("dst"),
            user=extracted.get("user") or kv_data.get("user"),
            hostname=extracted.get("hostname") or kv_data.get("hostname"),
            action=extracted.get("action") or kv_data.get("action") or "unstructured_event",
            category="unstructured",
            outcome=extracted.get("outcome"),
            source_severity=extracted.get("severity"),
            details=details,
            raw_log=text,
        )

    # ─── Helpers ──────────────────────────────────────────

    def _extract_kv_from_message(self, message: str) -> dict[str, str]:
        """Extract key=value pairs from a message string."""
        result = {}
        for match in re.finditer(r'(\w+)=(?:"([^"]*?)"|(\S+))', message):
            key = match.group(1)
            value = match.group(2) if match.group(2) is not None else match.group(3)
            result[key] = value
        return result

    def _extract_timestamp(self, data: dict[str, Any]) -> Optional[datetime]:
        """Try to find a timestamp in a dict."""
        for key in ("timestamp", "@timestamp", "time", "datetime", "date", "rt",
                     "start", "eventTime", "TimeGenerated", "CreationTime", "devTime"):
            val = data.get(key)
            if val is None:
                continue
            if isinstance(val, datetime):
                return val
            if isinstance(val, (int, float)):
                try:
                    return datetime.utcfromtimestamp(val)
                except (ValueError, OSError):
                    continue
            if isinstance(val, str):
                for fmt in (
                    "%Y-%m-%dT%H:%M:%S.%fZ",
                    "%Y-%m-%dT%H:%M:%SZ",
                    "%Y-%m-%dT%H:%M:%S",
                    "%Y-%m-%d %H:%M:%S",
                    "%Y/%m/%d %H:%M:%S",
                    "%m/%d/%Y %H:%M:%S",
                    "%b %d %H:%M:%S",
                    "%d/%b/%Y:%H:%M:%S",
                ):
                    try:
                        return datetime.strptime(val, fmt)
                    except ValueError:
                        continue
        return None

    def _fallback(self, text: str, source: LogSource) -> NormalizedEvent:
        """Fallback parser for empty/unrecognized formats."""
        return NormalizedEvent(
            timestamp=datetime.utcnow(),
            source=source,
            action="unknown",
            details={"raw_message": text},
            raw_log=text,
        )
