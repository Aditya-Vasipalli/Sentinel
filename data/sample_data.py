"""
Sample log data for testing and demo.

Generates realistic security logs with both normal
activity and injected attack scenarios.
"""

from __future__ import annotations

import json
import random
from datetime import datetime, timedelta


def generate_normal_activity(user: str, days: int = 7, events_per_day: int = 20) -> list[dict]:
    """Generate normal baseline activity for a user."""
    events = []
    base_time = datetime.utcnow() - timedelta(days=days)

    normal_ips = [f"10.0.1.{random.randint(10, 50)}" for _ in range(3)]
    normal_hosts = [f"WORKSTATION-{random.randint(1, 5):02d}"]
    normal_actions = ["login_success", "file_access", "email_access", "app_launch"]

    for day in range(days):
        for _ in range(events_per_day):
            hour = random.choice([8, 9, 10, 11, 13, 14, 15, 16, 17])
            minute = random.randint(0, 59)
            ts = base_time + timedelta(days=day, hours=hour, minutes=minute)

            events.append({
                "timestamp": ts.isoformat() + "Z",
                "source": "siem",
                "user": user,
                "src_ip": random.choice(normal_ips),
                "hostname": random.choice(normal_hosts),
                "action": random.choice(normal_actions),
                "outcome": "success",
                "category": "authentication" if "login" in random.choice(normal_actions) else "activity",
            })

    return events


def generate_brute_force_scenario() -> list[dict]:
    """Generate a brute force attack scenario."""
    events = []
    base_time = datetime.utcnow() - timedelta(minutes=10)
    attacker_ip = "185.234.72.19"
    target_user = "john.smith"

    # 15 failed login attempts in 5 minutes
    for i in range(15):
        ts = base_time + timedelta(seconds=i * 20)
        events.append({
            "timestamp": ts.isoformat() + "Z",
            "source": "siem",
            "user": target_user,
            "src_ip": attacker_ip,
            "hostname": "DC-01",
            "action": "login_failed",
            "outcome": "failure",
            "category": "authentication",
            "severity": "medium",
            "details": {"reason": "invalid_password", "attempt": i + 1},
        })

    # Then a successful login
    events.append({
        "timestamp": (base_time + timedelta(minutes=6)).isoformat() + "Z",
        "source": "siem",
        "user": target_user,
        "src_ip": attacker_ip,
        "hostname": "DC-01",
        "action": "login_success",
        "outcome": "success",
        "category": "authentication",
        "severity": "high",
    })

    return events


def generate_data_exfil_scenario() -> list[dict]:
    """Generate a data exfiltration scenario."""
    events = []
    base_time = datetime.utcnow() - timedelta(minutes=30)
    user = "sarah.jones"
    host = "WORKSTATION-47"

    # 1. Unusual file access pattern
    for i in range(50):
        ts = base_time + timedelta(seconds=i * 3)
        events.append({
            "timestamp": ts.isoformat() + "Z",
            "source": "edr",
            "user": user,
            "hostname": host,
            "src_ip": "10.0.1.47",
            "action": "file_access",
            "outcome": "success",
            "category": "file",
            "details": {
                "file_path": f"/finance/reports/Q4_report_{i}.xlsx",
                "access_type": "read",
            },
        })

    # 2. USB device mounted
    events.append({
        "timestamp": (base_time + timedelta(minutes=5)).isoformat() + "Z",
        "source": "edr",
        "user": user,
        "hostname": host,
        "src_ip": "10.0.1.47",
        "action": "usb_mount",
        "outcome": "success",
        "category": "endpoint",
        "details": {"device_type": "mass_storage", "vendor": "SanDisk"},
    })

    # 3. Large data transfer
    events.append({
        "timestamp": (base_time + timedelta(minutes=8)).isoformat() + "Z",
        "source": "edr",
        "user": user,
        "hostname": host,
        "src_ip": "10.0.1.47",
        "action": "usb_copy",
        "outcome": "success",
        "category": "file",
        "details": {"bytes": 250_000_000, "file_count": 50},
    })

    return events


def generate_impossible_travel_scenario() -> list[dict]:
    """Generate an impossible travel scenario."""
    events = []
    base_time = datetime.utcnow() - timedelta(minutes=50)
    user = "mike.chen"

    # Login from Mumbai
    events.append({
        "timestamp": base_time.isoformat() + "Z",
        "source": "siem",
        "user": user,
        "src_ip": "49.36.128.100",
        "hostname": "VPN-GATEWAY-01",
        "action": "login_success",
        "outcome": "success",
        "category": "authentication",
        "details": {"geo_city": "Mumbai", "geo_country": "India"},
    })

    # Login from London 45 min later
    events.append({
        "timestamp": (base_time + timedelta(minutes=45)).isoformat() + "Z",
        "source": "siem",
        "user": user,
        "src_ip": "82.132.248.55",
        "hostname": "VPN-GATEWAY-02",
        "action": "login_success",
        "outcome": "success",
        "category": "authentication",
        "details": {"geo_city": "London", "geo_country": "UK"},
    })

    # Accessing sensitive systems from London IP
    events.append({
        "timestamp": (base_time + timedelta(minutes=48)).isoformat() + "Z",
        "source": "siem",
        "user": user,
        "src_ip": "82.132.248.55",
        "hostname": "FINANCE-DB-01",
        "action": "database_access",
        "outcome": "success",
        "category": "data_access",
        "details": {"database": "financial_records", "query_type": "SELECT"},
    })

    return events


def generate_privilege_escalation_scenario() -> list[dict]:
    """Generate a privilege escalation scenario."""
    events = []
    base_time = datetime.utcnow() - timedelta(minutes=15)
    user = "temp.contractor"

    # Normal login
    events.append({
        "timestamp": base_time.isoformat() + "Z",
        "source": "siem",
        "user": user,
        "src_ip": "10.0.2.101",
        "hostname": "WORKSTATION-99",
        "action": "login_success",
        "outcome": "success",
        "category": "authentication",
    })

    # Runs PowerShell
    events.append({
        "timestamp": (base_time + timedelta(minutes=3)).isoformat() + "Z",
        "source": "edr",
        "user": user,
        "src_ip": "10.0.2.101",
        "hostname": "WORKSTATION-99",
        "action": "process_start",
        "outcome": "success",
        "category": "endpoint",
        "details": {"process_name": "powershell.exe", "command_line": "powershell -ep bypass"},
    })

    # Attempts privilege escalation
    events.append({
        "timestamp": (base_time + timedelta(minutes=5)).isoformat() + "Z",
        "source": "edr",
        "user": user,
        "src_ip": "10.0.2.101",
        "hostname": "WORKSTATION-99",
        "action": "privilege_escalation",
        "outcome": "success",
        "category": "endpoint",
        "details": {"new_privileges": "SYSTEM", "method": "token_manipulation"},
    })

    return events


def get_all_scenarios() -> dict[str, list[dict]]:
    """Get all test scenarios."""
    return {
        "brute_force": generate_brute_force_scenario(),
        "data_exfiltration": generate_data_exfil_scenario(),
        "impossible_travel": generate_impossible_travel_scenario(),
        "privilege_escalation": generate_privilege_escalation_scenario(),
    }
