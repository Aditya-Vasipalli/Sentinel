"""
Playbook Generator — NIST SP 800-61 / CISA Compliant.

Creates step-by-step incident response playbooks organized by
the 6 NIST IR lifecycle phases:
1. Preparation
2. Detection & Analysis
3. Containment
4. Eradication
5. Recovery
6. Post-Incident Activity

Uses:
1. Phase-structured templates (deterministic)
2. LLM customization with temperature=0 (context-aware, reproducible)
3. Historical similarity (knowledge layer)
"""

from __future__ import annotations

from typing import Any, Optional

from src.models.incident import AnalysisResult, GovernorDecision, Incident
from src.models.playbook import Playbook, PlaybookStep, IRPhase
from src.agent.llm import llm_invoke_json


# ─── NIST-Phase Playbook Templates ───────────────────────

PLAYBOOK_TEMPLATES: dict[str, dict[str, Any]] = {
    "brute_force_response": {
        "title": "Brute Force Attack Response Playbook",
        "mitre_ids": ["T1110"],
        "steps": [
            # Phase 1: Preparation
            {"order": 1, "phase": "preparation", "action": "identify_assets", "description": "Identify targeted accounts and systems involved in the brute force attempt", "automated": True},
            {"order": 2, "phase": "preparation", "action": "gather_tools", "description": "Ensure access to authentication logs, SIEM dashboards, and account management tools", "automated": False},
            # Phase 2: Detection & Analysis
            {"order": 3, "phase": "detection_and_analysis", "action": "confirm_attack", "description": "Verify brute force pattern: count failed login attempts, check source IPs, confirm attack velocity", "automated": True},
            {"order": 4, "phase": "detection_and_analysis", "action": "assess_scope", "description": "Determine if attack targeted single account or multiple accounts (password spraying)", "automated": True},
            {"order": 5, "phase": "detection_and_analysis", "action": "check_success", "description": "Check if any login attempts succeeded — if so, escalate to credential compromise playbook", "automated": True},
            # Phase 3: Containment
            {"order": 6, "phase": "containment", "action": "block_source_ip", "description": "Block attacking source IP(s) at firewall/WAF", "automated": True},
            {"order": 7, "phase": "containment", "action": "lock_account", "description": "Temporarily lock targeted account(s) to prevent unauthorized access", "automated": True},
            {"order": 8, "phase": "containment", "action": "enable_mfa", "description": "If not already enabled, enforce MFA on targeted accounts", "automated": False},
            # Phase 4: Eradication
            {"order": 9, "phase": "eradication", "action": "reset_credentials", "description": "Force password reset for all targeted accounts", "automated": True},
            {"order": 10, "phase": "eradication", "action": "revoke_sessions", "description": "Revoke all active sessions and API tokens for affected accounts", "automated": True},
            # Phase 5: Recovery
            {"order": 11, "phase": "recovery", "action": "unlock_accounts", "description": "Unlock accounts after password reset is confirmed", "automated": True},
            {"order": 12, "phase": "recovery", "action": "verify_access", "description": "Verify legitimate user can access their account with new credentials", "automated": False},
            {"order": 13, "phase": "recovery", "action": "notify_user", "description": "Notify affected users of the incident and credential reset", "automated": True},
            # Phase 6: Post-Incident
            {"order": 14, "phase": "post_incident_activity", "action": "update_rules", "description": "Update rate-limiting and account lockout policies based on attack pattern", "automated": False},
            {"order": 15, "phase": "post_incident_activity", "action": "document_incident", "description": "Document timeline, indicators of compromise, and response actions taken", "automated": False},
        ],
        "estimated_minutes": 15,
    },
    "impossible_travel_response": {
        "title": "Impossible Travel / Credential Theft Response Playbook",
        "mitre_ids": ["T1078"],
        "steps": [
            {"order": 1, "phase": "preparation", "action": "identify_user", "description": "Identify the compromised user account and all associated sessions", "automated": True},
            {"order": 2, "phase": "preparation", "action": "gather_context", "description": "Collect geo-IP data, login timestamps, and device fingerprints for both locations", "automated": True},
            {"order": 3, "phase": "detection_and_analysis", "action": "verify_travel", "description": "Confirm impossible travel: validate geo-IP accuracy, check VPN/proxy usage, verify with user", "automated": False},
            {"order": 4, "phase": "detection_and_analysis", "action": "assess_damage", "description": "Review all actions performed from the suspicious location — data accessed, changes made", "automated": True},
            {"order": 5, "phase": "containment", "action": "disable_account", "description": "Disable user account immediately to prevent further unauthorized access", "automated": True},
            {"order": 6, "phase": "containment", "action": "terminate_sessions", "description": "Terminate all active sessions across all systems for this user", "automated": True},
            {"order": 7, "phase": "eradication", "action": "reset_credentials", "description": "Reset password and revoke all MFA tokens, OAuth grants, and API keys", "automated": True},
            {"order": 8, "phase": "eradication", "action": "check_persistence", "description": "Check for mail forwarding rules, delegated access, or other persistence mechanisms", "automated": False},
            {"order": 9, "phase": "recovery", "action": "re_enable_account", "description": "Re-enable account after identity verification via secondary channel", "automated": False},
            {"order": 10, "phase": "recovery", "action": "enhanced_monitoring", "description": "Enable enhanced monitoring on user account for 30 days", "automated": True},
            {"order": 11, "phase": "post_incident_activity", "action": "document_iocs", "description": "Document source IPs, timestamps, and accessed resources as IOCs", "automated": False},
            {"order": 12, "phase": "post_incident_activity", "action": "review_detection", "description": "Review and tune impossible travel detection thresholds", "automated": False},
        ],
        "estimated_minutes": 20,
    },
    "data_exfiltration_response": {
        "title": "Data Exfiltration Response Playbook",
        "mitre_ids": ["T1041", "T1052", "T1567"],
        "steps": [
            {"order": 1, "phase": "preparation", "action": "identify_scope", "description": "Identify affected endpoint(s), user(s), and data classification of accessed files", "automated": True},
            {"order": 2, "phase": "preparation", "action": "assemble_team", "description": "Notify incident response team, legal, and data protection officer if sensitive data involved", "automated": False},
            {"order": 3, "phase": "detection_and_analysis", "action": "confirm_exfil", "description": "Confirm data exfiltration: verify transfer volume, destination, and method (USB/cloud/network)", "automated": True},
            {"order": 4, "phase": "detection_and_analysis", "action": "classify_data", "description": "Determine sensitivity and classification of exfiltrated data", "automated": False},
            {"order": 5, "phase": "detection_and_analysis", "action": "timeline_reconstruction", "description": "Reconstruct full timeline: initial access → file access → staging → exfiltration", "automated": True},
            {"order": 6, "phase": "containment", "action": "isolate_endpoint", "description": "Network-isolate the affected endpoint to prevent further data transfer", "automated": True},
            {"order": 7, "phase": "containment", "action": "block_channels", "description": "Block data transfer channels: USB ports, cloud upload URLs, external email", "automated": True},
            {"order": 8, "phase": "containment", "action": "disable_account", "description": "Disable user account pending investigation", "automated": True},
            {"order": 9, "phase": "eradication", "action": "preserve_evidence", "description": "Capture full disk image and memory dump for forensic analysis", "automated": True},
            {"order": 10, "phase": "eradication", "action": "remove_tools", "description": "Remove any unauthorized tools or scripts used for data staging/transfer", "automated": False},
            {"order": 11, "phase": "recovery", "action": "restore_controls", "description": "Re-enable endpoint with enhanced DLP policies and monitoring", "automated": False},
            {"order": 12, "phase": "recovery", "action": "verify_no_ongoing", "description": "Verify no ongoing exfiltration from other endpoints or accounts", "automated": True},
            {"order": 13, "phase": "post_incident_activity", "action": "compliance_report", "description": "Generate regulatory compliance report (GDPR/SOX/HIPAA as applicable)", "automated": True},
            {"order": 14, "phase": "post_incident_activity", "action": "update_dlp", "description": "Update DLP rules and file access policies based on findings", "automated": False},
            {"order": 15, "phase": "post_incident_activity", "action": "lessons_learned", "description": "Conduct lessons-learned session and update detection rules", "automated": False},
        ],
        "estimated_minutes": 30,
    },
    "privilege_escalation_response": {
        "title": "Privilege Escalation Response Playbook",
        "mitre_ids": ["T1548", "T1134"],
        "steps": [
            {"order": 1, "phase": "preparation", "action": "identify_target", "description": "Identify the user, method of escalation, and systems with elevated access", "automated": True},
            {"order": 2, "phase": "detection_and_analysis", "action": "confirm_escalation", "description": "Confirm unauthorized privilege escalation — review audit logs and token manipulation evidence", "automated": True},
            {"order": 3, "phase": "detection_and_analysis", "action": "assess_impact", "description": "Determine what actions were performed with elevated privileges", "automated": True},
            {"order": 4, "phase": "containment", "action": "revoke_privileges", "description": "Immediately revoke all elevated privileges and access tokens", "automated": True},
            {"order": 5, "phase": "containment", "action": "isolate_system", "description": "Isolate affected system from network to prevent lateral movement", "automated": True},
            {"order": 6, "phase": "eradication", "action": "remove_persistence", "description": "Check and remove any persistence mechanisms (scheduled tasks, services, registry keys)", "automated": False},
            {"order": 7, "phase": "eradication", "action": "scan_malware", "description": "Run full malware and rootkit scan on affected systems", "automated": True},
            {"order": 8, "phase": "recovery", "action": "restore_permissions", "description": "Restore proper permission levels and verify principle of least privilege", "automated": False},
            {"order": 9, "phase": "recovery", "action": "reconnect_system", "description": "Reconnect system to network after verification", "automated": False},
            {"order": 10, "phase": "post_incident_activity", "action": "audit_access", "description": "Audit all privileged access across environment for similar patterns", "automated": False},
            {"order": 11, "phase": "post_incident_activity", "action": "update_policies", "description": "Update privilege access management policies and monitoring rules", "automated": False},
        ],
        "estimated_minutes": 25,
    },
    "suspicious_process_response": {
        "title": "Suspicious Process Execution Response Playbook",
        "mitre_ids": ["T1059", "T1204"],
        "steps": [
            {"order": 1, "phase": "preparation", "action": "identify_process", "description": "Identify the suspicious process: name, PID, parent process, command line arguments", "automated": True},
            {"order": 2, "phase": "detection_and_analysis", "action": "analyze_behavior", "description": "Analyze process behavior: network connections, file writes, registry modifications", "automated": True},
            {"order": 3, "phase": "detection_and_analysis", "action": "check_hash", "description": "Check process hash against known malware databases and allowlists", "automated": True},
            {"order": 4, "phase": "containment", "action": "kill_process", "description": "Terminate the suspicious process and all child processes", "automated": True},
            {"order": 5, "phase": "containment", "action": "quarantine_binary", "description": "Quarantine the executable file for analysis", "automated": True},
            {"order": 6, "phase": "eradication", "action": "scan_endpoint", "description": "Full endpoint scan for additional malicious files or processes", "automated": True},
            {"order": 7, "phase": "eradication", "action": "clean_persistence", "description": "Remove any persistence mechanisms created by the process", "automated": False},
            {"order": 8, "phase": "recovery", "action": "restore_files", "description": "Restore any modified or deleted files from backup", "automated": False},
            {"order": 9, "phase": "recovery", "action": "verify_clean", "description": "Verify endpoint is clean and functioning normally", "automated": True},
            {"order": 10, "phase": "post_incident_activity", "action": "update_detection", "description": "Add process hash and behaviors to detection rules", "automated": False},
            {"order": 11, "phase": "post_incident_activity", "action": "share_iocs", "description": "Share indicators of compromise with security team", "automated": False},
        ],
        "estimated_minutes": 20,
    },
    "generic_high_severity_response": {
        "title": "High Severity Incident Response Playbook",
        "mitre_ids": [],
        "steps": [
            {"order": 1, "phase": "preparation", "action": "assess_situation", "description": "Assess situation: identify affected assets, users, and scope of incident", "automated": True},
            {"order": 2, "phase": "preparation", "action": "notify_team", "description": "Notify incident response team and relevant stakeholders", "automated": False},
            {"order": 3, "phase": "detection_and_analysis", "action": "investigate", "description": "Conduct thorough investigation: collect logs, correlate events, identify root cause", "automated": False},
            {"order": 4, "phase": "containment", "action": "isolate", "description": "Isolate affected systems to prevent spread", "automated": True},
            {"order": 5, "phase": "containment", "action": "preserve_evidence", "description": "Preserve forensic evidence — disk images, memory dumps, network captures", "automated": True},
            {"order": 6, "phase": "eradication", "action": "remediate", "description": "Remove threat actors, malware, and unauthorized access", "automated": False},
            {"order": 7, "phase": "recovery", "action": "restore", "description": "Restore systems to known good state from verified backups", "automated": False},
            {"order": 8, "phase": "recovery", "action": "verify", "description": "Verify system integrity and functionality before returning to production", "automated": False},
            {"order": 9, "phase": "post_incident_activity", "action": "report", "description": "Generate comprehensive incident report with timeline and IOCs", "automated": False},
            {"order": 10, "phase": "post_incident_activity", "action": "lessons_learned", "description": "Conduct post-incident review and update security controls", "automated": False},
        ],
        "estimated_minutes": 45,
    },
    "generic_investigation": {
        "title": "General Investigation Playbook",
        "mitre_ids": [],
        "steps": [
            {"order": 1, "phase": "preparation", "action": "triage", "description": "Triage the alert: review source data and initial severity assessment", "automated": True},
            {"order": 2, "phase": "detection_and_analysis", "action": "collect_logs", "description": "Collect and centralize all relevant logs for analysis", "automated": True},
            {"order": 3, "phase": "detection_and_analysis", "action": "analyze", "description": "Analyze collected evidence — determine if this is a true positive", "automated": False},
            {"order": 4, "phase": "post_incident_activity", "action": "document", "description": "Document findings and close or escalate accordingly", "automated": False},
        ],
        "estimated_minutes": 30,
    },
    "off_hours_access_response": {
        "title": "Off-Hours Access Investigation Playbook",
        "mitre_ids": ["T1078"],
        "steps": [
            {"order": 1, "phase": "preparation", "action": "identify_user", "description": "Identify user and system accessed outside normal business hours", "automated": True},
            {"order": 2, "phase": "detection_and_analysis", "action": "verify_legitimacy", "description": "Check if user has approved after-hours access or known overtime schedule", "automated": False},
            {"order": 3, "phase": "detection_and_analysis", "action": "review_activity", "description": "Review all actions performed during off-hours session", "automated": True},
            {"order": 4, "phase": "containment", "action": "flag_review", "description": "Flag for manager review during next business day if unverified", "automated": True},
            {"order": 5, "phase": "post_incident_activity", "action": "update_policy", "description": "Update off-hours access policy if pattern is legitimate", "automated": False},
        ],
        "estimated_minutes": 10,
    },
}


class PlaybookGenerator:
    """Generates NIST-compliant incident response playbooks."""

    def __init__(self, use_llm: bool = True):
        self.use_llm = use_llm

    def generate(
        self,
        incident: Incident,
        similar_incidents: list[dict] = None,
    ) -> Playbook:
        """
        Generate a NIST-compliant playbook for an incident.

        1. Select template matching incident type
        2. Build phase-structured steps
        3. LLM customizes based on incident specifics (temperature=0)
        4. Adapt from similar past incidents if available
        """
        playbook_type = "generic_investigation"
        if incident.decision and incident.decision.playbook_type:
            playbook_type = incident.decision.playbook_type

        # Get template
        template = PLAYBOOK_TEMPLATES.get(playbook_type, PLAYBOOK_TEMPLATES["generic_investigation"])

        # Build steps with IR phase tags
        steps = [
            PlaybookStep(
                order=s["order"],
                phase=IRPhase(s["phase"]),
                action=s["action"],
                description=s["description"],
                automated=s.get("automated", False),
            )
            for s in template["steps"]
        ]

        # Add target info from incident
        steps = self._add_targets(steps, incident)

        # Extract MITRE IDs
        mitre_ids = list(template.get("mitre_ids", []))
        if incident.analysis:
            for rule in incident.analysis.matched_rules:
                if rule.mitre_id and rule.mitre_id not in mitre_ids:
                    mitre_ids.append(rule.mitre_id)

        playbook = Playbook(
            incident_id=incident.incident_id,
            title=template["title"],
            playbook_type=playbook_type,
            incident_summary=incident.analysis.evidence_summary if incident.analysis else None,
            severity=incident.analysis.severity.value if incident.analysis else None,
            mitre_ids=mitre_ids,
            steps=steps,
            estimated_containment_minutes=template.get("estimated_minutes"),
        )

        # Customize with LLM (temperature=0 for deterministic output)
        if self.use_llm and incident.analysis:
            playbook = self._llm_customize(playbook, incident)

        # Adapt from similar incidents
        if similar_incidents:
            playbook = self._adapt_from_history(playbook, similar_incidents)

        return playbook

    def _add_targets(self, steps: list[PlaybookStep], incident: Incident) -> list[PlaybookStep]:
        """Add target information from incident context."""
        if not incident.analysis:
            return steps

        evidence = incident.analysis.evidence_summary.lower()

        for step in steps:
            action_lower = step.action.lower()
            if any(kw in action_lower for kw in ("user", "account", "credential", "session")):
                # Try to extract user from evidence
                if "user" in evidence:
                    # Simple extraction
                    for word in evidence.split("'"):
                        if word and not word.startswith(" ") and "." in word:
                            step.target = f"user:{word}"
                            break
            if any(kw in action_lower for kw in ("endpoint", "isolate", "system", "host")):
                step.target = "host:affected_endpoint"

        return steps

    def _llm_customize(self, playbook: Playbook, incident: Incident) -> Playbook:
        """Use LLM (temperature=0) to customize playbook with incident-specific context."""
        try:
            prompt = f"""You are a cybersecurity incident response expert. 
Your task: customize this NIST SP 800-61 compliant playbook for the specific incident below.

INCIDENT DETAILS:
- Evidence: {incident.analysis.evidence_summary}
- Severity: {incident.analysis.severity.value}
- Anomaly indicators: {', '.join(incident.analysis.anomaly_labels)}
- Matched rules: {', '.join(r.rule_name for r in incident.analysis.matched_rules)}
- MITRE ATT&CK: {', '.join(playbook.mitre_ids)}
- Correlation: {incident.analysis.correlation_summary or 'none'}
- UEBA features: {incident.analysis.ueba_features}

CURRENT PLAYBOOK: {playbook.title}
EXISTING PHASES AND STEPS:
{chr(10).join(f"  [{s.phase.value}] {s.description}" for s in playbook.steps)}

Respond ONLY in this exact JSON format:
{{
    "summary": "2-3 sentence incident summary describing what happened and the response plan",
    "additional_steps": [
        {{
            "phase": "containment",
            "description": "specific additional step for THIS incident",
            "automated": false
        }}
    ]
}}

Rules:
- phase must be one of: preparation, detection_and_analysis, containment, eradication, recovery, post_incident_activity
- Only add steps SPECIFIC to this incident context. Do not repeat existing steps.
- If no additional steps needed, return empty list.
- Keep descriptions actionable and specific."""

            result = llm_invoke_json(prompt)
            if not result.get("parse_error"):
                playbook.summary = result.get("summary", playbook.summary)
                for extra in result.get("additional_steps", []):
                    desc = extra.get("description", "")
                    phase_str = extra.get("phase", "post_incident_activity")
                    if desc:
                        try:
                            phase = IRPhase(phase_str)
                        except ValueError:
                            phase = IRPhase.POST_INCIDENT
                        # Create descriptive action name from description
                        action_name = desc.split(":")[0].split("—")[0].split("-")[0].strip()
                        action_name = "_".join(action_name.lower().split()[:4])
                        playbook.steps.append(
                            PlaybookStep(
                                order=len(playbook.steps) + 1,
                                phase=phase,
                                action=action_name,
                                description=desc,
                                automated=extra.get("automated", False),
                            )
                        )
        except Exception:
            pass  # LLM customization is best-effort

        # Re-order steps: group by phase order, then re-number sequentially
        phase_order = [
            IRPhase.PREPARATION, IRPhase.DETECTION_ANALYSIS, IRPhase.CONTAINMENT,
            IRPhase.ERADICATION, IRPhase.RECOVERY, IRPhase.POST_INCIDENT,
        ]
        phase_rank = {p: i for i, p in enumerate(phase_order)}
        playbook.steps.sort(key=lambda s: (phase_rank.get(s.phase, 99), s.order))
        for i, step in enumerate(playbook.steps, 1):
            step.order = i

        return playbook

    def _adapt_from_history(
        self, playbook: Playbook, similar_incidents: list[dict]
    ) -> Playbook:
        """Adapt playbook based on similar past incidents."""
        if not similar_incidents:
            return playbook

        best = similar_incidents[0]
        playbook.adapted_from = best.get("incident_id")

        # If past incident has feedback, add it as a lessons-learned step
        feedback = best.get("analyst_feedback") or best.get("document", "")
        if "feedback" in feedback.lower() or "false positive" in feedback.lower():
            playbook.steps.append(
                PlaybookStep(
                    order=len(playbook.steps) + 1,
                    phase=IRPhase.POST_INCIDENT,
                    action="historical_learning",
                    description=f"Lesson from similar past incident ({best.get('incident_id', 'unknown')}): {feedback[:200]}",
                    automated=False,
                )
            )

        return playbook
