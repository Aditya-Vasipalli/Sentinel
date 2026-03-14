"""
Noisy / adversarial test data.

Real SIEM data is messy:
  - VPN logins that look like impossible travel
  - Legitimate after-hours work by shift workers / on-call engineers
  - Large backup transfers that look like data exfiltration
  - Password manager failures that look like brute force
  - Partial/missing log fields
  - Interleaved benign + malicious activity
  - Ambiguous signals that could go either way

These scenarios stress-test the dual-model pipeline's ability to
distinguish true threats from noisy false positives.
"""

from __future__ import annotations

import random
from datetime import datetime, timedelta


# ═══════════════════════════════════════════════════════════
# SCENARIO 1: VPN → Impossible Travel (FALSE POSITIVE)
#
# User logs in from NYC office, then 5 minutes later from
# a Frankfurt VPN exit node. Looks like impossible travel,
# but it's actually a VPN connection — the fast analyzer
# should flag it, but the slow analyzer should catch the FP.
# ═══════════════════════════════════════════════════════════

def generate_vpn_false_positive() -> dict:
    """VPN login that looks like impossible travel but is benign."""
    base_time = datetime.utcnow() - timedelta(minutes=15)
    return {
        "name": "VPN False Positive (Impossible Travel)",
        "expected_fast_severity": "high",  # Fast should flag this
        "expected_slow_fp": True,  # Slow should catch the FP
        "events": [
            # Normal office login
            {
                "event_id": "NOISE-VPN-001",
                "timestamp": base_time.isoformat() + "Z",
                "source": "siem",
                "user": "sarah.chen",
                "src_ip": "10.0.1.25",
                "dst_ip": "10.0.0.1",
                "hostname": "WORKSTATION-03",
                "action": "login_success",
                "outcome": "success",
                "category": "authentication",
                "details": json.dumps({
                    "auth_method": "SSO",
                    "location": "New York, US",
                    "device_id": "DEV-SC-001",
                }),
            },
            # VPN connection from same device — different external IP
            {
                "event_id": "NOISE-VPN-002",
                "timestamp": (base_time + timedelta(minutes=5)).isoformat() + "Z",
                "source": "siem",
                "user": "sarah.chen",
                "src_ip": "185.73.44.12",  # Frankfurt VPN exit
                "dst_ip": "10.0.0.1",
                "hostname": "WORKSTATION-03",  # SAME hostname = VPN clue
                "action": "login_success",
                "outcome": "success",
                "category": "authentication",
                "details": json.dumps({
                    "auth_method": "VPN",
                    "vpn_gateway": "vpn-eu-01.corp.net",
                    "location": "Frankfurt, DE",
                    "device_id": "DEV-SC-001",  # SAME device = VPN clue
                }),
            },
        ],
        "baseline": generate_user_baseline("sarah.chen", ips=["10.0.1.25", "10.0.1.26"]),
    }


# ═══════════════════════════════════════════════════════════
# SCENARIO 2: After-Hours Work — On-Call Engineer (FALSE POSITIVE)
#
# Engineer does legitimate work at 2 AM during incident response.
# Off-hours rule fires, but this is a known on-call person.
# ═══════════════════════════════════════════════════════════

def generate_oncall_false_positive() -> dict:
    """After-hours access by on-call engineer during legit incident."""
    base_time = datetime.utcnow().replace(hour=2, minute=15)
    return {
        "name": "On-Call Engineer After-Hours (False Positive)",
        "expected_fast_severity": "medium",
        "expected_slow_fp": True,
        "events": [
            {
                "event_id": "NOISE-ONCALL-001",
                "timestamp": base_time.isoformat() + "Z",
                "source": "siem",
                "user": "mike.ops",
                "src_ip": "10.0.5.101",
                "dst_ip": "10.0.0.50",
                "hostname": "ONCALL-LAPTOP-02",
                "action": "login_success",
                "outcome": "success",
                "category": "authentication",
                "details": json.dumps({
                    "auth_method": "MFA",
                    "role": "sre-oncall",
                    "ticket": "INC-2024-0847",  # Linked to incident ticket
                }),
            },
            {
                "event_id": "NOISE-ONCALL-002",
                "timestamp": (base_time + timedelta(minutes=3)).isoformat() + "Z",
                "source": "siem",
                "user": "mike.ops",
                "src_ip": "10.0.5.101",
                "dst_ip": "10.0.0.50",
                "hostname": "ONCALL-LAPTOP-02",
                "action": "file_access",
                "outcome": "success",
                "category": "activity",
                "details": json.dumps({
                    "file_path": "/var/log/application.log",
                    "access_type": "read",
                }),
            },
        ],
        "baseline": generate_user_baseline(
            "mike.ops",
            ips=["10.0.5.101", "10.0.5.102"],
            include_off_hours=True,  # On-call people work odd hours
        ),
    }


# ═══════════════════════════════════════════════════════════
# SCENARIO 3: Backup Transfer — Looks Like Exfil (FALSE POSITIVE)
#
# Scheduled backup job transfers 2GB to backup server.
# Data exfil rules fire on the volume, but it's a known
# backup process running as a service account.
# ═══════════════════════════════════════════════════════════

def generate_backup_false_positive() -> dict:
    """Large backup transfer that triggers data exfil rules."""
    base_time = datetime.utcnow().replace(hour=3, minute=0)
    return {
        "name": "Scheduled Backup (Looks Like Exfil)",
        "expected_fast_severity": "high",
        "expected_slow_fp": True,
        "events": [
            {
                "event_id": "NOISE-BACKUP-001",
                "timestamp": base_time.isoformat() + "Z",
                "source": "dlp",
                "user": "svc.backup",  # Service account
                "src_ip": "10.0.2.100",
                "dst_ip": "10.0.99.5",  # Internal backup server
                "hostname": "DB-PROD-01",
                "action": "file_upload",
                "outcome": "success",
                "category": "data_access",
                "details": json.dumps({
                    "bytes_transferred": 2147483648,  # 2 GB
                    "destination": "backup-vault.corp.internal",
                    "file_count": 847,
                    "protocol": "rsync",
                    "scheduled_job": "nightly-db-backup",
                }),
            },
        ],
        "baseline": generate_user_baseline(
            "svc.backup",
            ips=["10.0.2.100"],
            is_service_account=True,
        ),
    }


# ═══════════════════════════════════════════════════════════
# SCENARIO 4: Password Manager Failures (FALSE POSITIVE)
#
# User's password manager auto-fills wrong password 4x before
# updating cached credential. Looks like brute force.
# ═══════════════════════════════════════════════════════════

def generate_password_manager_false_positive() -> dict:
    """Password manager auto-fill failures that look like brute force."""
    base_time = datetime.utcnow() - timedelta(minutes=5)
    return {
        "name": "Password Manager Failures (Brute Force FP)",
        "expected_fast_severity": "high",  # Brute force rule fires
        "expected_slow_fp": True,
        "events": [
            # 4 rapid failures...
            *[
                {
                    "event_id": f"NOISE-PWM-{i:03d}",
                    "timestamp": (base_time + timedelta(seconds=i * 2)).isoformat() + "Z",
                    "source": "siem",
                    "user": "alice.dev",
                    "src_ip": "10.0.1.42",  # Same internal IP every time
                    "dst_ip": "10.0.0.1",
                    "hostname": "WORKSTATION-07",  # Same workstation
                    "action": "login_failure",
                    "outcome": "failure",
                    "category": "authentication",
                    "details": json.dumps({
                        "failure_reason": "invalid_password",
                        "user_agent": "Mozilla/5.0 (KeePassXC)",
                        "attempt_number": i + 1,
                    }),
                }
                for i in range(4)
            ],
            # ...then success (password manager updated)
            {
                "event_id": "NOISE-PWM-005",
                "timestamp": (base_time + timedelta(seconds=12)).isoformat() + "Z",
                "source": "siem",
                "user": "alice.dev",
                "src_ip": "10.0.1.42",
                "dst_ip": "10.0.0.1",
                "hostname": "WORKSTATION-07",
                "action": "login_success",
                "outcome": "success",
                "category": "authentication",
                "details": json.dumps({
                    "auth_method": "password",
                    "user_agent": "Mozilla/5.0 (KeePassXC)",
                }),
            },
        ],
        "baseline": generate_user_baseline("alice.dev", ips=["10.0.1.42"]),
    }


# ═══════════════════════════════════════════════════════════
# SCENARIO 5: REAL Brute Force + Lateral Movement (TRUE POSITIVE)
#
# Same as clean brute force but with partial log fields,
# interleaved normal user activity, and the attacker
# does lateral movement after account compromise.
# This is the hard version — can the system still detect it?
# ═══════════════════════════════════════════════════════════

def generate_noisy_brute_force_real() -> dict:
    """Real brute force attack buried in noise — TRUE POSITIVE."""
    base_time = datetime.utcnow() - timedelta(minutes=30)
    attacker_ip = "203.0.113.77"
    target_user = "david.finance"

    events = []

    # Normal user activity interspersed (noise)
    for i in range(5):
        events.append({
            "event_id": f"NOISE-REAL-NORM-{i:03d}",
            "timestamp": (base_time + timedelta(minutes=i * 3)).isoformat() + "Z",
            "source": "siem",
            "user": "other.user",
            "src_ip": "10.0.1.33",
            "dst_ip": "10.0.0.1",
            "hostname": "WORKSTATION-12",
            "action": random.choice(["file_access", "email_access", "app_launch"]),
            "outcome": "success",
            "category": "activity",
        })

    # Brute force attempts — some with MISSING fields
    for i in range(8):
        evt = {
            "event_id": f"NOISE-REAL-BF-{i:03d}",
            "timestamp": (base_time + timedelta(minutes=10, seconds=i * 15)).isoformat() + "Z",
            "source": "siem",
            "user": target_user,
            "src_ip": attacker_ip,
            "action": "login_failure",
            "outcome": "failure",
            "category": "authentication",
        }
        # Partial fields — some logs missing hostname / dst_ip
        if i % 3 != 0:
            evt["hostname"] = None
        if i % 2 == 0:
            evt["dst_ip"] = "10.0.0.1"
        events.append(evt)

    # Successful compromise
    events.append({
        "event_id": "NOISE-REAL-BF-SUCC",
        "timestamp": (base_time + timedelta(minutes=12)).isoformat() + "Z",
        "source": "siem",
        "user": target_user,
        "src_ip": attacker_ip,
        "dst_ip": "10.0.0.1",
        "hostname": None,  # Missing field
        "action": "login_success",
        "outcome": "success",
        "category": "authentication",
        "details": json.dumps({
            "recent_failed_logins": 8,
        }),
    })

    # Lateral movement — attacker pivots to internal systems
    for i, target in enumerate(["10.0.2.50", "10.0.3.100", "10.0.4.200"]):
        events.append({
            "event_id": f"NOISE-REAL-LATERAL-{i:03d}",
            "timestamp": (base_time + timedelta(minutes=15 + i * 2)).isoformat() + "Z",
            "source": "edr",
            "user": target_user,
            "src_ip": "10.0.0.1",  # Now inside the network
            "dst_ip": target,
            "hostname": "UNKNOWN",
            "action": "login_success",
            "outcome": "success",
            "category": "authentication",
            "details": json.dumps({
                "auth_method": "pass_the_hash",
                "lateral_movement": True,
            }),
        })

    return {
        "name": "Noisy Brute Force + Lateral Movement (Real Attack)",
        "expected_fast_severity": "high",
        "expected_slow_fp": False,  # Should NOT be false positive
        "events": events,
        "baseline": generate_user_baseline(target_user, ips=["10.0.1.55"]),
    }


# ═══════════════════════════════════════════════════════════
# SCENARIO 6: Slow Exfil via DNS (TRUE POSITIVE)
#
# Attacker uses DNS tunneling to exfiltrate data in small chunks.
# Each event looks innocent — just DNS queries. But the frequency
# and entropy of the subdomain strings is suspicious.
# The fast analyzer might miss this (low per-event anomaly),
# but the slow analyzer should catch the pattern.
# ═══════════════════════════════════════════════════════════

def generate_dns_exfil_real() -> dict:
    """Slow data exfiltration via DNS tunneling — hard to detect."""
    base_time = datetime.utcnow() - timedelta(hours=2)
    events = []

    # High-entropy DNS queries = suspicious
    suspicious_domains = [
        "aGVsbG8gd29ybGQ.evil-c2.com",
        "c2VjcmV0IGRhdGE.evil-c2.com",
        "cGFzc3dvcmQxMjM.evil-c2.com",
        "Y3JlZGVudGlhbHM.evil-c2.com",
        "ZXhmaWx0cmF0ZWQ.evil-c2.com",
    ]

    for i, domain in enumerate(suspicious_domains):
        events.append({
            "event_id": f"NOISE-DNS-{i:03d}",
            "timestamp": (base_time + timedelta(minutes=i * 15)).isoformat() + "Z",
            "source": "dns_logs",
            "user": "compromised.user",
            "src_ip": "10.0.1.88",
            "dst_ip": "8.8.8.8",
            "hostname": "WORKSTATION-22",
            "action": "dns_query",
            "outcome": "success",
            "category": "network",
            "details": json.dumps({
                "query": domain,
                "query_type": "TXT",
                "response_size": random.randint(200, 500),
                "entropy": 4.2 + random.random(),  # High entropy = encoded data
            }),
        })

    return {
        "name": "DNS Tunneling Exfiltration (Low & Slow)",
        "expected_fast_severity": "medium",  # Might not trigger standard rules
        "expected_slow_fp": False,
        "events": events,
        "baseline": generate_user_baseline("compromised.user", ips=["10.0.1.88"]),
    }


# ═══════════════════════════════════════════════════════════
# SCENARIO 7: Incomplete/Garbled Logs (AMBIGUOUS)
#
# Partially corrupted log entries with missing fields,
# truncated data, and encoding issues. Tests graceful
# degradation — the system should handle this without crashing.
# ═══════════════════════════════════════════════════════════

def generate_garbled_logs() -> dict:
    """Logs with missing/garbled fields — tests graceful degradation."""
    base_time = datetime.utcnow() - timedelta(minutes=5)
    return {
        "name": "Garbled/Incomplete Logs (Graceful Degradation)",
        "expected_fast_severity": "medium",  # Unknown = medium
        "expected_slow_fp": None,  # Ambiguous
        "events": [
            {
                "event_id": "NOISE-GARBLE-001",
                "timestamp": base_time.isoformat() + "Z",
                "source": "siem",
                "user": None,  # Missing user
                "src_ip": "192.168.1.1",
                "dst_ip": None,  # Missing dest
                "hostname": None,  # Missing hostname
                "action": "login_failure",
                "outcome": "failure",
                "category": "authentication",
            },
            {
                "event_id": "NOISE-GARBLE-002",
                "timestamp": (base_time + timedelta(seconds=30)).isoformat() + "Z",
                "source": "unknown",  # Unknown source
                "user": "",  # Empty string user
                "src_ip": "",  # Empty IP
                "dst_ip": "10.0.0.1",
                "hostname": "",
                "action": "file_access",
                "outcome": "unknown",
                "category": "activity",
            },
        ],
        "baseline": [],  # No baseline data at all
    }


# ═══════════════════════════════════════════════════════════
# SCENARIO 8: Legit Admin with Suspicious Pattern (AMBIGUOUS)
#
# Admin does real work that looks suspicious:
# - Elevates privileges (legit — they're admin)
# - Accesses sensitive files (legit — doing audit)
# - Works at unusual hours (legit — timezone difference)
# But the pattern matches a priv-esc + data-theft attack chain.
# ═══════════════════════════════════════════════════════════

def generate_ambiguous_admin() -> dict:
    """Legitimate admin work that mimics attack patterns."""
    base_time = datetime.utcnow().replace(hour=23, minute=30)
    return {
        "name": "Admin Work Mimicking Attack (Ambiguous)",
        "expected_fast_severity": "high",  # Rules will fire
        "expected_slow_fp": True,  # Slow should see admin context
        "events": [
            # Privilege elevation
            {
                "event_id": "NOISE-ADMIN-001",
                "timestamp": base_time.isoformat() + "Z",
                "source": "siem",
                "user": "admin.jessica",
                "src_ip": "10.0.1.5",
                "dst_ip": "10.0.0.1",
                "hostname": "ADMIN-WS-01",
                "action": "privilege_escalation",
                "outcome": "success",
                "category": "authentication",
                "details": json.dumps({
                    "from_role": "admin",
                    "to_role": "domain_admin",
                    "justification": "Quarterly security audit — JIRA-SEC-2024-103",
                    "approved_by": "ciso@corp.com",
                    "mfa_verified": True,
                }),
            },
            # Sensitive file access
            {
                "event_id": "NOISE-ADMIN-002",
                "timestamp": (base_time + timedelta(minutes=10)).isoformat() + "Z",
                "source": "dlp",
                "user": "admin.jessica",
                "src_ip": "10.0.1.5",
                "dst_ip": "10.0.2.200",
                "hostname": "ADMIN-WS-01",
                "action": "file_access",
                "outcome": "success",
                "category": "data_access",
                "details": json.dumps({
                    "file_path": "/sensitive/employee_records.csv",
                    "classification": "confidential",
                    "access_type": "read",
                    "audit_ticket": "JIRA-SEC-2024-103",
                }),
            },
            # Large download (audit report)
            {
                "event_id": "NOISE-ADMIN-003",
                "timestamp": (base_time + timedelta(minutes=20)).isoformat() + "Z",
                "source": "dlp",
                "user": "admin.jessica",
                "src_ip": "10.0.1.5",
                "dst_ip": "10.0.99.10",
                "hostname": "ADMIN-WS-01",
                "action": "file_upload",
                "outcome": "success",
                "category": "data_access",
                "details": json.dumps({
                    "bytes_transferred": 524288000,  # 500 MB
                    "destination": "audit-share.corp.internal",
                    "file_count": 12,
                    "audit_ticket": "JIRA-SEC-2024-103",
                }),
            },
        ],
        "baseline": generate_user_baseline(
            "admin.jessica",
            ips=["10.0.1.5"],
            include_off_hours=True,
            is_admin=True,
        ),
    }


# ═══════════════════════════════════════════════════════════
# Helper: Generate user baselines with configurable profiles
# ═══════════════════════════════════════════════════════════

def generate_user_baseline(
    user: str,
    ips: list[str] = None,
    days: int = 7,
    events_per_day: int = 15,
    include_off_hours: bool = False,
    is_service_account: bool = False,
    is_admin: bool = False,
) -> list[dict]:
    """Generate realistic baseline data for a user profile."""
    events = []
    base_time = datetime.utcnow() - timedelta(days=days)
    ips = ips or ["10.0.1.10"]

    if is_service_account:
        actions = ["file_upload", "file_access", "data_sync"]
        hours = list(range(0, 24))  # Service accounts run 24/7
    elif is_admin:
        actions = ["login_success", "file_access", "privilege_escalation", "audit_access", "config_change"]
        hours = [8, 9, 10, 11, 13, 14, 15, 16, 17, 22, 23]
    else:
        actions = ["login_success", "file_access", "email_access", "app_launch"]
        hours = [8, 9, 10, 11, 13, 14, 15, 16, 17]

    if include_off_hours:
        hours.extend([0, 1, 2, 3, 22, 23])

    for day in range(days):
        for _ in range(events_per_day):
            hour = random.choice(hours)
            minute = random.randint(0, 59)
            ts = base_time + timedelta(days=day, hours=hour, minutes=minute)

            events.append({
                "timestamp": ts.isoformat() + "Z",
                "source": "siem",
                "user": user,
                "src_ip": random.choice(ips),
                "hostname": f"WS-{user.split('.')[0].upper()}-01",
                "action": random.choice(actions),
                "outcome": "success",
                "category": "activity",
            })

    return events


import json


# ═══════════════════════════════════════════════════════════
# Get all noisy scenarios
# ═══════════════════════════════════════════════════════════

def get_all_noisy_scenarios() -> list[dict]:
    """Return all noisy/adversarial test scenarios."""
    return [
        generate_vpn_false_positive(),
        generate_oncall_false_positive(),
        generate_backup_false_positive(),
        generate_password_manager_false_positive(),
        generate_noisy_brute_force_real(),
        generate_dns_exfil_real(),
        generate_garbled_logs(),
        generate_ambiguous_admin(),
    ]


def get_false_positive_scenarios() -> list[dict]:
    """Return only the expected false positive scenarios."""
    return [
        generate_vpn_false_positive(),
        generate_oncall_false_positive(),
        generate_backup_false_positive(),
        generate_password_manager_false_positive(),
        generate_ambiguous_admin(),
    ]


def get_true_positive_scenarios() -> list[dict]:
    """Return only the expected true positive scenarios."""
    return [
        generate_noisy_brute_force_real(),
        generate_dns_exfil_real(),
    ]
