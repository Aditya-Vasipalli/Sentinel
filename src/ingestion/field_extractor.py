"""
Generic field extractor.

Pulls common security-relevant fields (IPs, timestamps, usernames,
hostnames, ports, protocols, URLs, file paths) from ANY text using
regex-based heuristics. This is the backbone of unstructured log parsing.
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any, Optional


# ─── Compiled Patterns ──────────────────────────────────────

_IPV4 = re.compile(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b")
_IPV6 = re.compile(r"\b([0-9a-fA-F:]{3,39})\b")  # simplified

_PORT = re.compile(r"\bport[:\s=]+(\d{1,5})\b", re.IGNORECASE)

_EMAIL = re.compile(r"\b([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})\b")

_URL = re.compile(r"(https?://[^\s\"'>]+)")

# Common username patterns in logs
_USER_PATTERNS = [
    re.compile(r"\buser(?:name)?[=:\s]+['\"]?([a-zA-Z0-9._@\\-]+)", re.IGNORECASE),
    re.compile(r"\baccount[=:\s]+['\"]?([a-zA-Z0-9._@\\-]+)", re.IGNORECASE),
    re.compile(r"\blogin[=:\s]+['\"]?([a-zA-Z0-9._@\\-]+)", re.IGNORECASE),
    re.compile(r"\buid[=:\s]+['\"]?([a-zA-Z0-9._@\\-]+)", re.IGNORECASE),
    re.compile(r"(?:User|Account)\s+['\"]?([a-zA-Z0-9._@\\-]+)['\"]?\s+(?:logged|failed|authenticated|denied)", re.IGNORECASE),
]

_HOSTNAME_PATTERNS = [
    re.compile(r"\bhost(?:name)?[=:\s]+['\"]?([a-zA-Z0-9._-]+)", re.IGNORECASE),
    re.compile(r"\bserver[=:\s]+['\"]?([a-zA-Z0-9._-]+)", re.IGNORECASE),
    re.compile(r"\bcomputer[=:\s]+['\"]?([a-zA-Z0-9._-]+)", re.IGNORECASE),
]

# Action / event-type keywords
_ACTION_PATTERNS = [
    re.compile(r"\b(login[_ ]?fail(?:ed|ure)?)\b", re.IGNORECASE),
    re.compile(r"\b(login[_ ]?success(?:ful)?)\b", re.IGNORECASE),
    re.compile(r"\b(authentication[_ ]?fail(?:ed|ure)?)\b", re.IGNORECASE),
    re.compile(r"\b(authentication[_ ]?success(?:ful)?)\b", re.IGNORECASE),
    re.compile(r"\b(access[_ ]?denied)\b", re.IGNORECASE),
    re.compile(r"\b(access[_ ]?granted)\b", re.IGNORECASE),
    re.compile(r"\b(connection[_ ]?(?:accepted|refused|closed|dropped|denied|timeout))\b", re.IGNORECASE),
    re.compile(r"\b(file[_ ]?(?:created|deleted|modified|accessed|copied|moved))\b", re.IGNORECASE),
    re.compile(r"\b(process[_ ]?(?:started|stopped|created|terminated|killed))\b", re.IGNORECASE),
    re.compile(r"\b(permission[_ ]?denied)\b", re.IGNORECASE),
    re.compile(r"\b(privilege[_ ]?escalation)\b", re.IGNORECASE),
    re.compile(r"\b(data[_ ]?(?:transfer|exfiltration|upload|download))\b", re.IGNORECASE),
    re.compile(r"\b(port[_ ]?scan(?:ning)?)\b", re.IGNORECASE),
    re.compile(r"\b(brute[_ ]?force)\b", re.IGNORECASE),
    re.compile(r"\b(malware[_ ]?(?:detected|found|blocked))\b", re.IGNORECASE),
    re.compile(r"\b(firewall[_ ]?(?:allow|deny|drop|block|accept|reject))\b", re.IGNORECASE),
    re.compile(r"\b(intrusion[_ ]?detected)\b", re.IGNORECASE),
]

_OUTCOME_INDICATORS = {
    "success": ["success", "accepted", "allowed", "permit", "granted", "pass", "ok", "200"],
    "failure": ["fail", "denied", "rejected", "refused", "blocked", "dropped", "error", "denied", "403", "401", "500"],
}

# Severity indicators
_SEVERITY_KEYWORDS = {
    "critical": ["critical", "crit", "emergency", "emerg", "fatal"],
    "high": ["high", "alert", "error", "err"],
    "medium": ["medium", "warning", "warn", "notice"],
    "low": ["low", "info", "informational", "debug"],
}

# Timestamp formats - ordered by specificity
_TIMESTAMP_FORMATS = [
    # ISO 8601
    (re.compile(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"), "%Y-%m-%dT%H:%M:%S"),
    # Standard datetime
    (re.compile(r"(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})"), "%Y-%m-%d %H:%M:%S"),
    # Syslog-style
    (re.compile(r"([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"), "%b %d %H:%M:%S"),
    # US-style
    (re.compile(r"(\d{2}/\d{2}/\d{4}\s+\d{2}:\d{2}:\d{2})"), "%m/%d/%Y %H:%M:%S"),
    # EU-style
    (re.compile(r"(\d{2}-\d{2}-\d{4}\s+\d{2}:\d{2}:\d{2})"), "%d-%m-%Y %H:%M:%S"),
    # Unix epoch (10 or 13 digits)
    (re.compile(r"\b(\d{10}(?:\d{3})?)\b"), "epoch"),
    # Windows FILETIME / other
    (re.compile(r"(\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2})"), "%Y/%m/%d %H:%M:%S"),
]

# File paths
_FILE_PATH_UNIX = re.compile(r"(/(?:[a-zA-Z0-9._-]+/)*[a-zA-Z0-9._-]+)")
_FILE_PATH_WIN = re.compile(r"([A-Z]:\\(?:[a-zA-Z0-9._\s-]+\\)*[a-zA-Z0-9._\s-]+)")

# HTTP methods
_HTTP_METHOD = re.compile(r"\b(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|CONNECT|TRACE)\b")

# Protocol
_PROTOCOL = re.compile(r"\b(TCP|UDP|ICMP|HTTP|HTTPS|SSH|FTP|DNS|SMTP|RDP|SMB|TLS|SSL)\b", re.IGNORECASE)


class GenericFieldExtractor:
    """
    Extracts security-relevant fields from ANY text using regex heuristics.
    Returns a dict of extracted fields. Callers decide which to use.
    """

    def extract(self, text: str) -> dict[str, Any]:
        """Extract all detectable fields from text."""
        result: dict[str, Any] = {}

        # IPs
        ips = _IPV4.findall(text)
        valid_ips = [ip for ip in ips if self._is_valid_ipv4(ip)]
        if valid_ips:
            result["detected_ips"] = valid_ips
            # First IP is often source, second is destination — heuristic
            if len(valid_ips) >= 2:
                result["src_ip"] = valid_ips[0]
                result["dst_ip"] = valid_ips[1]
            elif len(valid_ips) == 1:
                result["src_ip"] = valid_ips[0]

        # Ports
        ports = _PORT.findall(text)
        if ports:
            result["detected_ports"] = [int(p) for p in ports]

        # Timestamp
        ts = self._extract_timestamp(text)
        if ts:
            result["timestamp"] = ts

        # Users
        user = self._extract_first_match(text, _USER_PATTERNS)
        if user:
            result["user"] = user

        # Hostname
        hostname = self._extract_first_match(text, _HOSTNAME_PATTERNS)
        if hostname:
            result["hostname"] = hostname

        # Action
        action = self._detect_action(text)
        if action:
            result["action"] = action

        # Outcome
        outcome = self._detect_outcome(text)
        if outcome:
            result["outcome"] = outcome

        # Severity
        severity = self._detect_severity(text)
        if severity:
            result["severity"] = severity

        # URLs
        urls = _URL.findall(text)
        if urls:
            result["urls"] = urls

        # Email
        emails = _EMAIL.findall(text)
        if emails:
            result["emails"] = emails

        # HTTP method
        methods = _HTTP_METHOD.findall(text)
        if methods:
            result["http_method"] = methods[0]

        # Protocol
        protocols = _PROTOCOL.findall(text)
        if protocols:
            result["protocol"] = protocols[0].upper()

        # File paths
        paths = _FILE_PATH_UNIX.findall(text) + _FILE_PATH_WIN.findall(text)
        if paths:
            result["file_paths"] = paths

        return result

    # ─── Internal helpers ────────────────────────────────

    @staticmethod
    def _is_valid_ipv4(ip: str) -> bool:
        """Validate IPv4 octets are in range."""
        try:
            parts = ip.split(".")
            return all(0 <= int(p) <= 255 for p in parts)
        except (ValueError, IndexError):
            return False

    @staticmethod
    def _extract_first_match(text: str, patterns: list[re.Pattern]) -> Optional[str]:
        """Return the first match from a list of patterns."""
        for pattern in patterns:
            m = pattern.search(text)
            if m:
                return m.group(1)
        return None

    def _extract_timestamp(self, text: str) -> Optional[datetime]:
        """Try to extract a timestamp from text."""
        for pattern, fmt in _TIMESTAMP_FORMATS:
            m = pattern.search(text)
            if m:
                ts_str = m.group(1)
                if fmt == "epoch":
                    try:
                        val = int(ts_str)
                        if val > 1e12:  # milliseconds
                            val = val / 1000
                        return datetime.utcfromtimestamp(val)
                    except (ValueError, OSError):
                        continue
                else:
                    try:
                        dt = datetime.strptime(ts_str.rstrip("Z"), fmt)
                        # Add year for syslog format
                        if dt.year == 1900:
                            dt = dt.replace(year=datetime.utcnow().year)
                        return dt
                    except ValueError:
                        continue
        return None

    def _detect_action(self, text: str) -> Optional[str]:
        """Detect the security action/event from text."""
        text_lower = text.lower()
        for pattern in _ACTION_PATTERNS:
            m = pattern.search(text)
            if m:
                return m.group(1).lower().replace(" ", "_")
        return None

    def _detect_outcome(self, text: str) -> Optional[str]:
        """Detect whether the event was a success or failure."""
        text_lower = text.lower()
        for outcome, keywords in _OUTCOME_INDICATORS.items():
            for kw in keywords:
                if kw in text_lower:
                    return outcome
        return None

    def _detect_severity(self, text: str) -> Optional[str]:
        """Detect severity level from text."""
        text_lower = text.lower()
        for sev, keywords in _SEVERITY_KEYWORDS.items():
            for kw in keywords:
                # Look for severity-like context
                if re.search(rf"\b{re.escape(kw)}\b", text_lower):
                    return sev
        return None
