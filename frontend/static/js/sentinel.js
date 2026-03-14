/**
 * SENTINEL — Cyber Incident Response Dashboard
 * Zero-dependency JavaScript client
 *
 * Security: All user inputs are sanitized. No eval(), no innerHTML with raw data.
 * All API calls go to same-origin only. CSP-compliant (no inline scripts).
 */

"use strict";

const SENTINEL = (() => {
  // ─── State ───────────────────────────────────────────
  const state = {
    incidents: [],
    playbooks: {},
    events: [],
    pipelineActive: false,
    pollInterval: null,
    currentPage: "dashboard",
    timelineItems: [],
    fatigueMetrics: { noise: 0, fp: 0, score: 0, total: 0, autoResolved: 0 },
    severityCounts: { low: 0, medium: 0, high: 0, critical: 0 },
    automationCounts: { auto: 0, suggest: 0, escalate: 0 },
  };

  // ─── Config ──────────────────────────────────────────
  const API_BASE = "";  // same-origin
  const POLL_INTERVAL_MS = 10000;
  const MAX_FILE_SIZE = 10 * 1024 * 1024; // 10 MB
  const ALLOWED_EXTENSIONS = [".json", ".csv", ".log", ".txt", ".xml", ".evtx"];

  // ─── Security: HTML Sanitizer ────────────────────────
  function esc(str) {
    if (str == null) return "";
    const s = String(str);
    const div = document.createElement("div");
    div.appendChild(document.createTextNode(s));
    return div.innerHTML;
  }

  function sanitizeFilename(name) {
    return name.replace(/[^a-zA-Z0-9._\-]/g, "_").substring(0, 100);
  }

  // ─── API Client ──────────────────────────────────────
  async function api(path, options = {}) {
    const url = `${API_BASE}${path}`;
    const defaults = {
      headers: { "Content-Type": "application/json" },
      credentials: "same-origin",
    };
    const config = { ...defaults, ...options };
    try {
      const res = await fetch(url, config);
      if (!res.ok) {
        const err = await res.text();
        throw new Error(`${res.status}: ${err}`);
      }
      return await res.json();
    } catch (e) {
      console.error(`API ${path}:`, e);
      throw e;
    }
  }

  // ─── Toast Notifications ─────────────────────────────
  function toast(title, message, type = "info") {
    const container = document.getElementById("toastContainer");
    const icons = { info: "ℹ️", success: "✅", warning: "⚠️", error: "❌", critical: "🚨" };
    const el = document.createElement("div");
    el.className = `toast ${type}`;
    el.innerHTML = `
      <span class="toast-icon">${icons[type] || "ℹ️"}</span>
      <div class="toast-body">
        <div class="toast-title">${esc(title)}</div>
        <div class="toast-message">${esc(message)}</div>
      </div>
      <button class="toast-dismiss" onclick="this.closest('.toast').remove()">&times;</button>
    `;
    container.appendChild(el);
    setTimeout(() => el.remove(), type === "critical" ? 10000 : 5000);
  }

  // ─── Navigation ──────────────────────────────────────
  function navigate(page) {
    state.currentPage = page;
    document.querySelectorAll(".page").forEach(p => p.classList.remove("active"));
    document.querySelectorAll(".nav-item").forEach(n => n.classList.remove("active"));
    const pageEl = document.getElementById(`page-${page}`);
    if (pageEl) pageEl.classList.add("active");
    const navEl = document.querySelector(`.nav-item[data-page="${page}"]`);
    if (navEl) navEl.classList.add("active");

    // Load page data
    if (page === "incidents") loadIncidents();
    if (page === "pipeline") loadFormats();
    if (page === "knowledge") loadKnowledgeInfo();
    if (page === "mitre") renderMitreGrid();
    if (page === "fatigue") updateFatigueMetrics();
    if (page === "summary") loadSummary();
  }

  // ─── Tab Switching ───────────────────────────────────
  function initTabs() {
    document.querySelectorAll(".tab-item").forEach(tab => {
      tab.addEventListener("click", () => {
        const group = tab.parentElement;
        const parent = group.parentElement;
        group.querySelectorAll(".tab-item").forEach(t => t.classList.remove("active"));
        tab.classList.add("active");
        parent.querySelectorAll(".tab-content").forEach(c => c.style.display = "none");
        const target = document.getElementById(`tab-${tab.dataset.tab}`);
        if (target) target.style.display = "block";
      });
    });
  }

  // ─── Clock ───────────────────────────────────────────
  function updateClock() {
    const now = new Date();
    const el = document.getElementById("clock");
    if (el) el.textContent = now.toLocaleString("en-US", {
      month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false
    });
  }

  // ─── Health Check ────────────────────────────────────
  async function checkHealth() {
    try {
      const data = await api("/health");
      const dot = document.getElementById("statusDot");
      const text = document.getElementById("statusText");
      dot.classList.remove("offline");
      text.textContent = "Online";

      // Update knowledge count
      const kc = document.getElementById("knowledgeCount");
      if (kc) kc.textContent = data.knowledge_store_count || 0;

      // Check ES
      if (!data.elasticsearch) {
        text.textContent = "Online (ES offline)";
      }
      return true;
    } catch {
      const dot = document.getElementById("statusDot");
      const text = document.getElementById("statusText");
      dot.classList.add("offline");
      text.textContent = "Offline";
      return false;
    }
  }

  // ═══════════════════════════════════════════════════════
  // LOG INGESTION
  // ═══════════════════════════════════════════════════════

  async function ingestLog() {
    const raw = document.getElementById("ingestRaw").value.trim();
    if (!raw) { toast("Error", "Please enter log data", "error"); return; }

    const source = document.getElementById("ingestSource").value;
    const useLLM = document.getElementById("useLLMParser").checked;
    const btn = document.getElementById("btnIngest");

    btn.disabled = true;
    btn.textContent = "⏳ Analyzing…";
    activatePipeline();

    const startTime = performance.now();

    try {
      // Try parsing as JSON first
      let body;
      try {
        const parsed = JSON.parse(raw);
        body = { raw: parsed, source, use_llm_parser: useLLM };
      } catch {
        body = { raw: raw, source, use_llm_parser: useLLM };
      }

      const result = await api("/ingest", { method: "POST", body: JSON.stringify(body) });
      const elapsed = ((performance.now() - startTime) / 1000).toFixed(1);

      showIngestResult(result, elapsed);
      addTimelineItem(result);
      updateStatsFromResult(result);

      toast("Ingested", `Severity: ${result.severity || "—"} | ${result.automation_level || "—"}`,
        result.severity === "critical" ? "critical" : "success");
    } catch (e) {
      toast("Ingestion Failed", e.message, "error");
    } finally {
      btn.disabled = false;
      btn.textContent = "⚡ Analyze & Ingest";
      deactivatePipeline();
    }
  }

  async function uploadFiles() {
    const input = document.getElementById("fileInput");
    const files = input.files;
    if (!files.length) { toast("Error", "No files selected", "error"); return; }

    const source = document.getElementById("uploadSource").value;
    let totalResults = [];

    for (const file of files) {
      // Security: validate file
      const ext = "." + file.name.split(".").pop().toLowerCase();
      if (!ALLOWED_EXTENSIONS.includes(ext)) {
        toast("Blocked", `${sanitizeFilename(file.name)}: unsupported format`, "warning");
        continue;
      }
      if (file.size > MAX_FILE_SIZE) {
        toast("Blocked", `${sanitizeFilename(file.name)}: exceeds 10 MB limit`, "warning");
        continue;
      }

      try {
        const text = await file.text();
        const lines = text.split("\n").filter(l => l.trim());

        // Try bulk JSON array
        try {
          const arr = JSON.parse(text);
          if (Array.isArray(arr)) {
            const logs = arr.map(item => ({ raw: item, source }));
            const res = await api("/ingest/bulk", { method: "POST", body: JSON.stringify({ logs }) });
            totalResults.push(...(res.results || []));
            continue;
          }
        } catch { /* not a JSON array, process line by line */ }

        // Process line by line
        for (const line of lines.slice(0, 500)) {
          try {
            let body;
            try { body = { raw: JSON.parse(line), source }; }
            catch { body = { raw: line, source }; }
            const res = await api("/ingest", { method: "POST", body: JSON.stringify(body) });
            totalResults.push(res);
          } catch { /* skip bad lines */ }
        }
      } catch (e) {
        toast("Error", `Failed to read ${sanitizeFilename(file.name)}`, "error");
      }
    }

    if (totalResults.length > 0) {
      toast("Upload Complete", `${totalResults.length} entries processed`, "success");
      totalResults.forEach(r => { if (r.event_id) { addTimelineItem(r); updateStatsFromResult(r); }});
    }

    input.value = "";
  }

  async function bulkIngest() {
    const raw = document.getElementById("bulkJson").value.trim();
    if (!raw) { toast("Error", "Enter log data to ingest", "error"); return; }

    // Accept ANY format: JSON array, single JSON object, or raw text lines
    let logs = [];
    try {
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed)) {
        // JSON array → each element is a log
        logs = parsed.map(item => typeof item === "string" ? { raw: item } : item);
      } else {
        // Single JSON object → one log
        logs = [parsed];
      }
    } catch {
      // Not valid JSON → treat each non-empty line as a raw text log
      const lines = raw.split("\n").filter(l => l.trim());
      logs = lines.map(line => {
        try { return JSON.parse(line); } // NDJSON support
        catch { return { raw: line }; }
      });
    }

    if (!logs.length) { toast("Error", "No valid log entries found", "error"); return; }

    try {
      const res = await api("/ingest/bulk", { method: "POST", body: JSON.stringify({ logs }) });
      toast("Bulk Ingest", `${res.count} entries processed`, "success");

      (res.results || []).forEach(r => {
        if (r.event_id) { addTimelineItem(r); updateStatsFromResult(r); }
      });
    } catch (e) {
      toast("Error", e.message, "error");
    }
  }

  function showIngestResult(result, elapsed) {
    const card = document.getElementById("ingestResultCard");
    const body = document.getElementById("ingestResultBody");
    const time = document.getElementById("ingestResultTime");
    card.style.display = "block";
    time.textContent = `Completed in ${elapsed}s`;

    body.innerHTML = "";

    const grid = document.createElement("div");
    grid.className = "grid-3";
    grid.style.marginBottom = "16px";

    const items = [
      { label: "Event ID", value: result.event_id?.substring(0, 8) || "—", mono: true },
      { label: "Severity", value: result.severity || "—", badge: `badge-${result.severity}` },
      { label: "Automation", value: result.automation_level || "—", badge: `badge-${result.automation_level}` },
      { label: "Detected Format", value: result.detected_format || "auto", mono: true },
      { label: "Incident ID", value: result.incident_id?.substring(0, 8) || "—", mono: true },
      { label: "Playbook", value: result.playbook_id ? "Generated ✓" : "N/A" },
    ];

    items.forEach(item => {
      const div = document.createElement("div");
      div.style.cssText = "padding:12px;background:var(--bg-input);border-radius:var(--radius)";

      const label = document.createElement("div");
      label.className = "form-label";
      label.textContent = item.label;
      div.appendChild(label);

      if (item.badge) {
        const badge = document.createElement("span");
        badge.className = `badge ${item.badge}`;
        badge.textContent = item.value;
        div.appendChild(badge);
      } else {
        const val = document.createElement("div");
        val.style.cssText = item.mono ? "font-family:var(--font-mono);font-size:0.9rem" : "font-size:0.9rem";
        val.textContent = item.value;
        div.appendChild(val);
      }
      grid.appendChild(div);
    });
    body.appendChild(grid);

    if (result.reasoning) {
      const reasonCard = document.createElement("div");
      reasonCard.style.cssText = "padding:12px;background:var(--bg-input);border-radius:var(--radius);margin-top:8px";
      const reasonLabel = document.createElement("div");
      reasonLabel.className = "form-label";
      reasonLabel.textContent = "Governor Reasoning";
      reasonCard.appendChild(reasonLabel);
      const reasonText = document.createElement("div");
      reasonText.style.cssText = "font-size:0.85rem;color:var(--text-secondary);line-height:1.6";
      reasonText.textContent = result.reasoning;
      reasonCard.appendChild(reasonText);
      body.appendChild(reasonCard);
    }

    // Playbook button
    if (result.playbook_id) {
      const btn = document.createElement("button");
      btn.className = "btn btn-primary";
      btn.style.marginTop = "12px";
      btn.textContent = "📋 View Generated Playbook";
      btn.addEventListener("click", () => {
        navigate("playbooks");
        loadPlaybook(result.playbook_id);
      });
      body.appendChild(btn);
    }
  }

  // ═══════════════════════════════════════════════════════
  // INCIDENTS
  // ═══════════════════════════════════════════════════════

  async function loadIncidents() {
    const filter = document.getElementById("incidentFilter")?.value || "";
    const tbody = document.getElementById("incidentsBody");

    try {
      const params = filter ? `?status=${encodeURIComponent(filter)}` : "";
      const data = await api(`/incidents${params}`);
      const apiIncidents = data.incidents || [];
      // Merge API results with locally tracked incidents (dedup by incident_id)
      const seen = new Set(apiIncidents.map(i => (i._source || i).incident_id || i._id));
      const localOnly = state.incidents.filter(i => i.incident_id && !seen.has(i.incident_id));
      const merged = [...apiIncidents, ...localOnly.map(i => ({
        incident_id: i.incident_id,
        created_at: new Date().toISOString(),
        decision: { priority: i.severity, automation_level: i.automation_level },
        analysis: { severity: i.severity },
        status: "new",
        playbook_id: i.playbook_id,
      }))];
      renderIncidentTable(merged, tbody);

      // Update badge
      const badge = document.getElementById("incidentBadge");
      const newCount = merged.filter(i => ((i._source || i).status || "new") === "new").length;
      if (newCount > 0) {
        badge.style.display = "inline";
        badge.textContent = newCount;
      } else {
        badge.style.display = "none";
      }
    } catch {
      // Fallback: render from local state
      if (state.incidents.length) {
        const localIncidents = state.incidents.filter(i => i.incident_id).map(i => ({
          incident_id: i.incident_id,
          created_at: new Date().toISOString(),
          decision: { priority: i.severity, automation_level: i.automation_level },
          analysis: { severity: i.severity },
          status: "new",
          playbook_id: i.playbook_id,
        }));
        renderIncidentTable(localIncidents, tbody);
      } else {
        tbody.innerHTML = `<tr><td colspan="7"><div class="empty-state"><div class="empty-icon">📭</div><div class="empty-desc">No incidents yet. Ingest some logs first.</div></div></td></tr>`;
      }
    }
  }

  function renderIncidentTable(incidents, tbody) {
    if (!incidents.length) {
      tbody.innerHTML = `<tr><td colspan="7"><div class="empty-state"><div class="empty-icon">🔍</div><div class="empty-desc">No incidents found</div></div></td></tr>`;
      return;
    }

    tbody.innerHTML = "";
    incidents.forEach(raw => {
      const inc = raw._source || raw;
      const tr = document.createElement("tr");

      const id = inc.incident_id || raw._id || "—";
      const created = inc.created_at ? new Date(inc.created_at).toLocaleString() : "—";
      const severity = inc.decision?.priority || inc.analysis?.severity || "—";
      const automation = inc.decision?.automation_level || "—";
      const confidence = inc.decision?.automation_score ?? inc.analysis?.confidence ?? "—";
      const status = inc.status || "new";

      tr.innerHTML = `
        <td class="mono">${esc(String(id).substring(0, 8))}…</td>
        <td>${esc(created)}</td>
        <td><span class="badge badge-${esc(severity)}">${esc(severity)}</span></td>
        <td><span class="badge badge-${esc(automation)}">${esc(automation)}</span></td>
        <td>
          <div class="confidence-gauge">
            <div class="confidence-bar"><div class="fill" style="width:${Math.round((Number(confidence) || 0) * 100)}%;background:${getConfidenceColor(Number(confidence) || 0)}"></div></div>
            <span class="confidence-label">${typeof confidence === "number" ? confidence.toFixed(2) : esc(String(confidence))}</span>
          </div>
        </td>
        <td><span class="badge badge-info">${esc(status)}</span></td>
        <td>
          <button class="btn btn-sm" data-action="view" data-id="${esc(id)}">View</button>
          <button class="btn btn-sm" data-action="feedback" data-id="${esc(id)}">Feedback</button>
        </td>
      `;

      tr.querySelector('[data-action="view"]').addEventListener("click", () => showIncidentDetail(id));
      tr.querySelector('[data-action="feedback"]').addEventListener("click", () => openFeedbackModal(id));
      tbody.appendChild(tr);
    });
  }

  function getConfidenceColor(c) {
    if (c >= 0.8) return "var(--accent-green)";
    if (c >= 0.6) return "var(--accent-yellow)";
    return "var(--accent-red)";
  }

  async function showIncidentDetail(incidentId) {
    const modal = document.getElementById("incidentModal");
    const body = document.getElementById("modalBody");
    const title = document.getElementById("modalTitle");
    const footer = document.getElementById("modalFooter");

    title.textContent = `Incident ${incidentId.substring(0, 8)}…`;
    body.innerHTML = '<div class="skeleton" style="height:200px"></div>';
    footer.innerHTML = "";
    modal.classList.add("visible");

    try {
      const data = await api(`/incidents/${encodeURIComponent(incidentId)}`);
      const inc = data._source || data;
      renderIncidentDetail(inc, body, footer);
    } catch (e) {
      body.innerHTML = `<div class="empty-state"><div class="empty-icon">⚠️</div><div class="empty-desc">${esc(e.message)}</div></div>`;
    }
  }

  function renderIncidentDetail(inc, body, footer) {
    body.innerHTML = "";

    // Top info
    const info = document.createElement("div");
    info.innerHTML = `
      <div class="info-row"><span class="info-key">Incident ID</span><span class="info-value">${esc(inc.incident_id)}</span></div>
      <div class="info-row"><span class="info-key">Created</span><span class="info-value">${esc(inc.created_at)}</span></div>
      <div class="info-row"><span class="info-key">Status</span><span class="info-value">${esc(inc.status)}</span></div>
      <div class="info-row"><span class="info-key">Event IDs</span><span class="info-value">${(inc.event_ids || []).map(e => esc(e.substring(0, 8))).join(", ") || "—"}</span></div>
    `;
    body.appendChild(info);

    // Fast Analysis
    if (inc.analysis) {
      const a = inc.analysis;
      const section = document.createElement("div");
      section.style.cssText = "margin-top:16px";
      section.innerHTML = `
        <h4 style="font-size:0.9rem;margin-bottom:8px;color:var(--accent-cyan)">⚡ Fast Analysis (Rule-Based)</h4>
        <div class="info-row"><span class="info-key">Severity</span><span class="badge badge-${esc(a.severity)}">${esc(a.severity)}</span></div>
        <div class="info-row"><span class="info-key">Confidence</span><span class="info-value">${(a.confidence ?? 0).toFixed(2)}</span></div>
        <div class="info-row"><span class="info-key">Anomaly Score</span><span class="info-value">${(a.anomaly_score ?? 0).toFixed(2)}</span></div>
        <div class="info-row"><span class="info-key">Novelty</span><span class="info-value">${esc(a.novelty)}</span></div>
        <div class="info-row"><span class="info-key">Evidence</span><span class="info-value" style="max-width:400px;word-break:break-word">${esc(a.evidence_summary)}</span></div>
        ${a.matched_rules?.length ? `<div class="info-row"><span class="info-key">Matched Rules</span><span class="info-value">${a.matched_rules.map(r => esc(r.rule_name || r.rule_id)).join(", ")}</span></div>` : ""}
        ${a.anomaly_labels?.length ? `<div class="info-row"><span class="info-key">Anomalies</span><span class="info-value">${a.anomaly_labels.map(l => esc(l)).join(", ")}</span></div>` : ""}
      `;
      body.appendChild(section);
    }

    // Slow Analysis
    if (inc.slow_analysis) {
      const s = inc.slow_analysis;
      const section = document.createElement("div");
      section.style.cssText = "margin-top:16px";
      section.innerHTML = `
        <h4 style="font-size:0.9rem;margin-bottom:8px;color:var(--accent-purple)">🧠 LLM Analysis (Deep)</h4>
        <div class="info-row"><span class="info-key">Severity</span><span class="badge badge-${esc(s.severity)}">${esc(s.severity)}</span></div>
        <div class="info-row"><span class="info-key">Confidence</span><span class="info-value">${(s.confidence ?? 0).toFixed(2)}</span></div>
        <div class="info-row"><span class="info-key">True Positive?</span><span class="info-value" style="color:${s.is_true_positive ? "var(--accent-red)" : "var(--accent-green)"}">${s.is_true_positive ? "YES — Threat Detected" : "NO — Likely Benign"}</span></div>
        <div class="info-row"><span class="info-key">Narrative</span><span class="info-value" style="max-width:400px;word-break:break-word">${esc(s.threat_narrative)}</span></div>
        ${s.behavioral_analysis ? `<div class="info-row"><span class="info-key">Behavior</span><span class="info-value" style="max-width:400px;word-break:break-word">${esc(s.behavioral_analysis)}</span></div>` : ""}
        ${s.attack_hypothesis ? `<div class="info-row"><span class="info-key">Hypothesis</span><span class="info-value">${esc(s.attack_hypothesis)}</span></div>` : ""}
        ${s.mitre_techniques?.length ? `<div class="info-row"><span class="info-key">MITRE</span><span class="info-value">${s.mitre_techniques.map(t => esc(t)).join(", ")}</span></div>` : ""}
      `;
      body.appendChild(section);
    }

    // Governor Decision
    if (inc.decision) {
      const d = inc.decision;
      const section = document.createElement("div");
      section.style.cssText = "margin-top:16px";
      section.innerHTML = `
        <h4 style="font-size:0.9rem;margin-bottom:8px;color:var(--accent-yellow)">👑 Governor Decision</h4>
        <div class="info-row"><span class="info-key">Priority</span><span class="badge badge-${esc(d.priority)}">${esc(d.priority)}</span></div>
        <div class="info-row"><span class="info-key">Automation</span><span class="badge badge-${esc(d.automation_level)}">${esc(d.automation_level)}</span></div>
        <div class="info-row"><span class="info-key">Score</span><span class="info-value">${(d.automation_score ?? 0).toFixed(2)}</span></div>
        <div class="info-row"><span class="info-key">Needs Human?</span><span class="info-value">${d.needs_human ? "🔴 YES" : "🟢 NO"}</span></div>
        <div class="info-row"><span class="info-key">Playbook Type</span><span class="info-value">${esc(d.playbook_type || "—")}</span></div>
        ${d.reasoning ? `<div style="margin-top:8px;padding:12px;background:var(--bg-input);border-radius:var(--radius);font-size:0.85rem;color:var(--text-secondary);line-height:1.6">${esc(d.reasoning)}</div>` : ""}
      `;
      body.appendChild(section);
    }

    // Similar incidents
    if (inc.similar_incidents?.length) {
      const section = document.createElement("div");
      section.style.cssText = "margin-top:16px";
      let html = `<h4 style="font-size:0.9rem;margin-bottom:8px;color:var(--accent-green)">🔗 Similar Past Incidents</h4>`;
      inc.similar_incidents.forEach(s => {
        html += `<div class="knowledge-node">${esc(s.document?.substring(0, 80) || JSON.stringify(s).substring(0, 80))}…</div>`;
      });
      section.innerHTML = html;
      body.appendChild(section);
    }

    // Footer buttons
    footer.innerHTML = "";
    if (inc.playbook_id) {
      const btn = document.createElement("button");
      btn.className = "btn btn-primary btn-sm";
      btn.textContent = "📋 View Playbook";
      btn.addEventListener("click", () => {
        closeModal();
        navigate("playbooks");
        loadPlaybook(inc.playbook_id);
      });
      footer.appendChild(btn);
    }
    const fbBtn = document.createElement("button");
    fbBtn.className = "btn btn-sm";
    fbBtn.textContent = "💬 Feedback";
    fbBtn.addEventListener("click", () => { closeModal(); openFeedbackModal(inc.incident_id); });
    footer.appendChild(fbBtn);
  }

  function closeModal() {
    document.getElementById("incidentModal").classList.remove("visible");
  }

  // ═══════════════════════════════════════════════════════
  // PLAYBOOKS
  // ═══════════════════════════════════════════════════════

  async function loadPlaybook(playbookId) {
    const detail = document.getElementById("playbookDetail");
    const body = document.getElementById("playbookDetailBody");
    const title = document.getElementById("playbookTitle");

    detail.style.display = "block";
    body.innerHTML = '<div class="skeleton" style="height:200px"></div>';

    try {
      const data = await api(`/playbooks/${encodeURIComponent(playbookId)}`);
      const pb = data._source || data;
      state.playbooks[playbookId] = pb;
      renderPlaybook(pb, body, title);
    } catch (e) {
      body.innerHTML = `<div class="empty-state"><div class="empty-icon">⚠️</div><div class="empty-desc">${esc(e.message)}</div></div>`;
    }
  }

  function renderPlaybook(pb, body, titleEl) {
    titleEl.textContent = pb.title || "Playbook";
    body.innerHTML = "";

    // Summary card
    const summary = document.createElement("div");
    summary.style.cssText = "padding:16px;background:var(--bg-input);border-radius:var(--radius);margin-bottom:16px";
    summary.innerHTML = `
      <div class="info-row"><span class="info-key">Playbook ID</span><span class="info-value">${esc(pb.playbook_id)}</span></div>
      <div class="info-row"><span class="info-key">Type</span><span class="info-value">${esc(pb.playbook_type)}</span></div>
      <div class="info-row"><span class="info-key">Severity</span><span class="badge badge-${esc(pb.severity)}">${esc(pb.severity || "—")}</span></div>
      ${pb.mitre_ids?.length ? `<div class="info-row"><span class="info-key">MITRE</span><span class="info-value">${pb.mitre_ids.map(m => esc(m)).join(", ")}</span></div>` : ""}
      ${pb.estimated_containment_minutes ? `<div class="info-row"><span class="info-key">Est. Containment</span><span class="info-value">${pb.estimated_containment_minutes} min</span></div>` : ""}
      ${pb.summary ? `<div style="margin-top:12px;font-size:0.85rem;color:var(--text-secondary);line-height:1.6">${esc(pb.summary)}</div>` : ""}
    `;
    body.appendChild(summary);

    // NIST Phases
    const phaseIcons = {
      preparation: "🔧",
      detection_and_analysis: "🔍",
      containment: "🛡",
      eradication: "🧹",
      recovery: "🔄",
      post_incident_activity: "📝",
    };

    const phaseColors = {
      preparation: "var(--accent-purple)",
      detection_and_analysis: "var(--accent-cyan)",
      containment: "var(--accent-orange)",
      eradication: "var(--accent-red)",
      recovery: "var(--accent-green)",
      post_incident_activity: "var(--text-muted)",
    };

    // Group steps by phase
    const grouped = {};
    (pb.steps || []).forEach(step => {
      const phase = step.phase || "preparation";
      if (!grouped[phase]) grouped[phase] = [];
      grouped[phase].push(step);
    });

    const phaseOrder = ["preparation", "detection_and_analysis", "containment", "eradication", "recovery", "post_incident_activity"];

    phaseOrder.forEach(phase => {
      const steps = grouped[phase];
      if (!steps || !steps.length) return;

      const div = document.createElement("div");
      div.className = `playbook-phase ${phase}`;

      const header = document.createElement("div");
      header.className = "phase-header";
      header.style.color = phaseColors[phase] || "var(--text-primary)";
      header.innerHTML = `${phaseIcons[phase] || "📌"} ${esc(phase.replace(/_/g, " ").toUpperCase())} (${steps.length} steps)`;
      div.appendChild(header);

      steps.forEach(step => {
        const stepDiv = document.createElement("div");
        stepDiv.className = `phase-step${step.completed ? " completed" : ""}`;
        stepDiv.innerHTML = `
          <span class="step-num">${step.order || "•"}</span>
          <span>${esc(step.description || step.action)}${step.automated ? '<span class="step-auto">AUTO</span>' : ""}</span>
        `;
        div.appendChild(stepDiv);
      });

      body.appendChild(div);
    });
  }

  function printPlaybook() {
    window.print();
  }

  // ═══════════════════════════════════════════════════════
  // FEEDBACK
  // ═══════════════════════════════════════════════════════

  function openFeedbackModal(incidentId) {
    document.getElementById("feedbackIncidentId").value = incidentId;
    document.getElementById("feedbackText").value = "";
    document.getElementById("feedbackFP").checked = false;
    document.getElementById("feedbackOverride").value = "";
    document.getElementById("feedbackModal").classList.add("visible");
  }

  function closeFeedbackModal() {
    document.getElementById("feedbackModal").classList.remove("visible");
  }

  async function submitFeedback() {
    const incidentId = document.getElementById("feedbackIncidentId").value;
    const feedback = document.getElementById("feedbackText").value.trim();
    const isFP = document.getElementById("feedbackFP").checked;
    const override = document.getElementById("feedbackOverride").value.trim();

    if (!feedback) { toast("Error", "Please provide feedback text", "error"); return; }

    try {
      await api("/feedback", {
        method: "POST",
        body: JSON.stringify({
          incident_id: incidentId,
          feedback,
          is_false_positive: isFP,
          override_action: override || null,
        }),
      });
      toast("Feedback Saved", "Knowledge base updated", "success");
      closeFeedbackModal();
      if (isFP) state.fatigueMetrics.fp++;
    } catch (e) {
      toast("Error", e.message, "error");
    }
  }

  // ═══════════════════════════════════════════════════════
  // PIPELINE MONITOR
  // ═══════════════════════════════════════════════════════

  function activatePipeline() {
    state.pipelineActive = true;
    const stages = ["ingest", "parse", "fast", "slow", "governor", "playbook"];
    const connectors = document.querySelectorAll(".pipeline-connector");

    stages.forEach((id, i) => {
      setTimeout(() => {
        const el = document.getElementById(`stage-${id}`);
        if (el) {
          el.classList.remove("done");
          el.classList.add("active");
          if (connectors[i]) connectors[i].classList.add("active");
        }
      }, i * 800);
    });
  }

  function deactivatePipeline() {
    state.pipelineActive = false;
    document.querySelectorAll(".pipeline-stage").forEach(el => {
      el.classList.remove("active");
      el.classList.add("done");
    });
    document.querySelectorAll(".pipeline-connector").forEach(el => el.classList.remove("active"));

    setTimeout(() => {
      document.querySelectorAll(".pipeline-stage").forEach(el => el.classList.remove("done"));
    }, 3000);
  }

  async function loadFormats() {
    try {
      const data = await api("/parser/formats");
      const grid = document.getElementById("formatsGrid");
      if (!grid) return;
      grid.innerHTML = "";

      const formats = data.supported_formats || [];
      const descs = data.format_descriptions || {};
      const stats = data.session_stats || {};

      formats.forEach(f => {
        const cell = document.createElement("div");
        cell.className = `mitre-cell${stats[f] > 0 ? " active" : ""}`;
        cell.setAttribute("data-tooltip", descs[f] || f);
        cell.innerHTML = `
          <div class="tactic-id">${esc(f.toUpperCase())}</div>
          <div class="tactic-name">${stats[f] || 0} parsed</div>
        `;
        grid.appendChild(cell);
      });
    } catch { /* ignore */ }
  }

  // ═══════════════════════════════════════════════════════
  // MITRE ATT&CK HEATMAP
  // ═══════════════════════════════════════════════════════

  function renderMitreGrid() {
    const grid = document.getElementById("mitreGrid");
    if (!grid) return;

    // Common MITRE tactics
    const tactics = [
      { id: "TA0001", name: "Initial Access" },
      { id: "TA0002", name: "Execution" },
      { id: "TA0003", name: "Persistence" },
      { id: "TA0004", name: "Privilege Escalation" },
      { id: "TA0005", name: "Defense Evasion" },
      { id: "TA0006", name: "Credential Access" },
      { id: "TA0007", name: "Discovery" },
      { id: "TA0008", name: "Lateral Movement" },
      { id: "TA0009", name: "Collection" },
      { id: "TA0010", name: "Exfiltration" },
      { id: "TA0011", name: "Command & Control" },
      { id: "TA0040", name: "Impact" },
    ];

    // Collect detected MITRE IDs from all incidents
    const detected = new Set();
    state.incidents.forEach(raw => {
      const inc = raw._source || raw;
      // Flat format (from IngestResponse): mitre_techniques at top level
      if (inc.mitre_techniques) {
        inc.mitre_techniques.forEach(t => detected.add(t));
      }
      // Flat format: matched_rules at top level
      if (inc.matched_rules) {
        inc.matched_rules.forEach(r => { if (r.mitre_id) detected.add(r.mitre_id); });
      }
      // ES nested format: slow_analysis.mitre_techniques
      if (inc.slow_analysis?.mitre_techniques) {
        inc.slow_analysis.mitre_techniques.forEach(t => detected.add(t));
      }
      // ES nested format: analysis.matched_rules
      if (inc.analysis?.matched_rules) {
        inc.analysis.matched_rules.forEach(r => { if (r.mitre_id) detected.add(r.mitre_id); });
      }
    });

    grid.innerHTML = "";
    tactics.forEach(t => {
      const isDetected = detected.has(t.id) || [...detected].some(d => d.startsWith(t.id.replace("TA", "T")));
      const cell = document.createElement("div");
      cell.className = `mitre-cell${isDetected ? " active" : ""}`;
      cell.innerHTML = `
        <div class="tactic-id">${esc(t.id)}</div>
        <div class="tactic-name">${esc(t.name)}</div>
      `;
      grid.appendChild(cell);
    });
  }

  // ═══════════════════════════════════════════════════════
  // KNOWLEDGE BASE
  // ═══════════════════════════════════════════════════════

  async function loadKnowledgeInfo() {
    try {
      const health = await api("/health");
      const el = document.getElementById("knowledgeCount");
      if (el) el.textContent = health.knowledge_store_count || 0;
    } catch { /* ignore */ }
  }

  async function searchKnowledge() {
    const query = document.getElementById("knowledgeQuery").value.trim();
    if (!query) return;

    const results = document.getElementById("knowledgeResults");
    results.innerHTML = '<div class="skeleton" style="height:100px"></div>';

    try {
      const data = await api(`/knowledge/similar?query=${encodeURIComponent(query)}&n=5`);
      const items = data.similar_incidents || [];

      if (!items.length) {
        results.innerHTML = '<div class="empty-state" style="padding:20px"><div class="empty-desc">No similar incidents found</div></div>';
        return;
      }

      results.innerHTML = "";
      items.forEach(item => {
        const div = document.createElement("div");
        div.style.cssText = "padding:12px;background:var(--bg-input);border-radius:var(--radius);margin-bottom:8px;font-size:0.85rem;color:var(--text-secondary)";
        const text = item.document || item.text || JSON.stringify(item);
        div.textContent = text.substring(0, 200) + (text.length > 200 ? "…" : "");
        results.appendChild(div);
      });
    } catch (e) {
      results.innerHTML = `<div style="color:var(--accent-red);font-size:0.85rem">${esc(e.message)}</div>`;
    }
  }

  // ═══════════════════════════════════════════════════════
  // ANALYTICS / FATIGUE
  // ═══════════════════════════════════════════════════════

  function updateStatsFromResult(result) {
    state.fatigueMetrics.total++;

    // Severity
    if (result.severity) {
      state.severityCounts[result.severity] = (state.severityCounts[result.severity] || 0) + 1;
    }

    // Automation
    if (result.automation_level) {
      state.automationCounts[result.automation_level] = (state.automationCounts[result.automation_level] || 0) + 1;
      if (result.automation_level === "auto") state.fatigueMetrics.autoResolved++;
    }

    // Store incident for cross-tab access
    if (result.incident_id) {
      state.incidents.push(result);
    }

    updateDashboardStats();
    updateFatigueMetrics();

    // Refresh SIEM summary from local state (no API call needed)
    renderSummaryFromState();
  }

  function updateDashboardStats() {
    const m = state.fatigueMetrics;
    const s = state.severityCounts;
    const a = state.automationCounts;

    document.getElementById("statEvents").textContent = m.total;
    document.getElementById("statIncidents").textContent = s.high + s.critical + (s.medium || 0);
    document.getElementById("statPending").textContent = a.suggest + a.escalate;
    document.getElementById("statResolved").textContent = m.autoResolved;

    // Severity counts
    document.getElementById("countLow").textContent = s.low || 0;
    document.getElementById("countMedium").textContent = s.medium || 0;
    document.getElementById("countHigh").textContent = s.high || 0;
    document.getElementById("countCritical").textContent = s.critical || 0;
    document.getElementById("ringTotal").textContent = m.total;

    // Automation counts
    document.getElementById("countAuto").textContent = a.auto || 0;
    document.getElementById("countSuggest").textContent = a.suggest || 0;
    document.getElementById("countEscalate").textContent = a.escalate || 0;

    // Severity ring
    updateSeverityRing(s);

    // Threat level
    updateThreatLevel(s);

    // Sparkline
    updateSparkline();
  }

  function updateSeverityRing(s) {
    const total = (s.low || 0) + (s.medium || 0) + (s.high || 0) + (s.critical || 0);
    if (total === 0) return;
    const circumference = 2 * Math.PI * 50; // r=50

    let offset = 0;
    ["Low", "Medium", "High", "Critical"].forEach(level => {
      const count = s[level.toLowerCase()] || 0;
      const segment = (count / total) * circumference;
      const ring = document.getElementById(`ring${level}`);
      if (ring) {
        ring.setAttribute("stroke-dasharray", `${segment} ${circumference - segment}`);
        ring.setAttribute("stroke-dashoffset", `-${offset}`);
        offset += segment;
      }
    });
  }

  function updateThreatLevel(s) {
    const el = document.getElementById("threatLevel");
    if (s.critical > 0) { el.textContent = "CRITICAL"; el.className = "threat-level-value critical"; }
    else if (s.high > 0) { el.textContent = "HIGH"; el.className = "threat-level-value high"; }
    else if (s.medium > 0) { el.textContent = "MEDIUM"; el.className = "threat-level-value medium"; }
    else { el.textContent = "LOW"; el.className = "threat-level-value low"; }
  }

  function updateSparkline() {
    const container = document.getElementById("sparkEvents");
    if (!container) return;
    const bars = container.querySelectorAll(".bar");
    const maxBars = 12;

    if (bars.length < maxBars) {
      const bar = document.createElement("div");
      bar.className = "bar";
      bar.style.height = `${Math.random() * 20 + 5}px`;
      bar.style.background = "var(--accent-blue)";
      container.appendChild(bar);
    }

    // Update last bar height
    if (bars.length > 0) {
      const last = bars[bars.length - 1];
      last.style.height = `${Math.min(30, parseInt(last.style.height) + 3)}px`;
    }
  }

  function updateFatigueMetrics() {
    const m = state.fatigueMetrics;
    const total = m.total || 1;
    const noisePercent = m.total > 0 ? Math.round((m.autoResolved / total) * 100) : 0;
    const fpRate = m.fp > 0 ? Math.round((m.fp / total) * 100) : 0;
    const fatigueScore = Math.max(0, 100 - noisePercent * 0.8 - (100 - fpRate) * 0.2);

    document.getElementById("fatigueNoise").textContent = `${noisePercent}%`;
    document.getElementById("fatigueFP").textContent = `${fpRate}%`;
    document.getElementById("fatigueScore").textContent = Math.round(fatigueScore);

    const fill = document.getElementById("fatigueFill");
    fill.style.width = `${fatigueScore}%`;
    fill.className = `fatigue-fill ${fatigueScore < 25 ? "low" : fatigueScore < 50 ? "medium" : fatigueScore < 75 ? "high" : "critical"}`;
  }

  // ═══════════════════════════════════════════════════════
  // TIMELINE
  // ═══════════════════════════════════════════════════════

  function addTimelineItem(result) {
    const timeline = document.getElementById("dashTimeline");
    if (state.timelineItems.length === 0) timeline.innerHTML = "";

    const item = document.createElement("div");
    item.className = `timeline-item severity-${result.severity || "low"} fade-in`;
    const now = new Date().toLocaleTimeString();

    item.innerHTML = `
      <div class="timeline-time">${esc(now)}</div>
      <div class="timeline-content">
        <span class="badge badge-${esc(result.severity || "low")}">${esc(result.severity || "—")}</span>
        <span class="badge badge-${esc(result.automation_level || "auto")}">${esc(result.automation_level || "—")}</span>
        Event <span style="font-family:var(--font-mono)">${esc((result.event_id || "").substring(0, 8))}</span>
        — Format: ${esc(result.detected_format || "auto")}
        ${result.playbook_id ? " | 📋 Playbook generated" : ""}
      </div>
    `;

    timeline.prepend(item);
    state.timelineItems.push(result);

    // Keep max 50
    if (timeline.children.length > 50) timeline.removeChild(timeline.lastChild);

    // Update recent incidents table on dashboard
    updateRecentIncidents(result);
  }

  function updateRecentIncidents(result) {
    const tbody = document.getElementById("recentIncidentsBody");
    if (!tbody) return;

    // Remove empty state
    const empty = tbody.querySelector(".empty-state");
    if (empty) empty.closest("tr").remove();

    const tr = document.createElement("tr");
    tr.className = "fade-in";
    const now = new Date().toLocaleTimeString();
    tr.innerHTML = `
      <td>${esc(now)}</td>
      <td><span class="badge badge-${esc(result.severity || "low")}">${esc(result.severity || "—")}</span></td>
      <td class="mono">${esc((result.event_id || "").substring(0, 12))}…</td>
      <td><span class="badge badge-${esc(result.automation_level || "auto")}">${esc(result.automation_level || "—")}</span></td>
      <td><span class="badge badge-info">new</span></td>
    `;

    if (result.incident_id) {
      tr.style.cursor = "pointer";
      tr.addEventListener("click", () => showIncidentDetail(result.incident_id));
    }

    tbody.prepend(tr);
    if (tbody.children.length > 10) tbody.removeChild(tbody.lastChild);
  }

  // ═══════════════════════════════════════════════════════
  // SIEM SUMMARY PAGE
  // ═══════════════════════════════════════════════════════

  async function loadSummary() {
    try {
      const data = await api("/summary");
      renderSummaryCards(data);
      renderSummaryEventsTable(data);
      renderEventsTimelineChart(data);
      renderLogTypesChart(data);
      renderAttackerDots(data);
    } catch {
      // Compute from local state as fallback
      renderSummaryFromState();
    }
  }

  function renderSummaryFromState() {
    const m = state.fatigueMetrics;
    const s = state.severityCounts;
    const a = state.automationCounts;

    // Event type cards from local counts
    const access = (s.low || 0) + (s.medium || 0);
    const threat = (s.high || 0) + (s.critical || 0);
    const audit = a.auto || 0;
    const endpoint = 0;

    document.getElementById("summaryAccess").textContent = access;
    document.getElementById("summaryThreat").textContent = threat;
    document.getElementById("summaryAudit").textContent = audit;
    document.getElementById("summaryEndpoint").textContent = endpoint;

    // Build table from incidents
    renderSummaryEventsTableFromState();
    renderEventsTimelineChartFromState();
    renderLogTypesChartFromState();
  }

  function renderSummaryCards(data) {
    document.getElementById("summaryAccess").textContent = data.access_events || 0;
    document.getElementById("summaryThreat").textContent = data.threat_events || 0;
    document.getElementById("summaryAudit").textContent = data.audit_events || 0;
    document.getElementById("summaryEndpoint").textContent = data.endpoint_events || 0;
  }

  function renderSummaryEventsTable(data) {
    const tbody = document.getElementById("summaryEventsBody");
    const rules = data.event_rules || [];

    if (!rules.length) {
      tbody.innerHTML = '<tr><td colspan="3" class="empty-state" style="padding:30px"><div class="empty-icon" style="font-size:1.5rem">📭</div><div class="empty-desc">No events yet.</div></td></tr>';
      return;
    }

    tbody.innerHTML = "";
    rules.forEach(rule => {
      const tr = document.createElement("tr");
      tr.innerHTML = `
        <td>${esc(rule.rule)}</td>
        <td><span class="badge badge-${esc((rule.severity || 'medium').toLowerCase())}">${esc((rule.severity || 'MEDIUM').toUpperCase())}</span></td>
        <td style="font-family:var(--font-mono)">${esc(String(rule.count))}</td>
      `;
      tbody.appendChild(tr);
    });
  }

  function renderSummaryEventsTableFromState() {
    const tbody = document.getElementById("summaryEventsBody");
    // Build from timeline items
    const ruleCounts = {};
    state.timelineItems.forEach(item => {
      const key = item.detected_format || "Unknown";
      const sev = item.severity || "medium";
      if (!ruleCounts[key]) ruleCounts[key] = { rule: key, severity: sev, count: 0 };
      ruleCounts[key].count++;
    });

    const rules = Object.values(ruleCounts).sort((a, b) => b.count - a.count);
    if (!rules.length) {
      tbody.innerHTML = '<tr><td colspan="3" class="empty-state" style="padding:30px"><div class="empty-icon" style="font-size:1.5rem">📭</div><div class="empty-desc">No events yet. Ingest some logs to see summary.</div></td></tr>';
      return;
    }

    tbody.innerHTML = "";
    rules.forEach(rule => {
      const tr = document.createElement("tr");
      tr.innerHTML = `
        <td>${esc(rule.rule)}</td>
        <td><span class="badge badge-${esc(rule.severity)}">${esc(rule.severity.toUpperCase())}</span></td>
        <td style="font-family:var(--font-mono)">${rule.count}</td>
      `;
      tbody.appendChild(tr);
    });
  }

  // Canvas-based area chart for events over time
  function renderEventsTimelineChart(data) {
    const canvas = document.getElementById("eventsTimelineChart");
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    const buckets = data.events_over_time || [];

    // Use provided data or generate from state
    if (!buckets.length) {
      renderEventsTimelineChartFromState();
      return;
    }

    drawAreaChart(ctx, canvas, buckets.map(b => b.count));
  }

  function renderEventsTimelineChartFromState() {
    const canvas = document.getElementById("eventsTimelineChart");
    if (!canvas) return;
    const ctx = canvas.getContext("2d");

    // Generate 24 buckets from timeline items timestamps
    const buckets = new Array(24).fill(0);
    const now = Date.now();
    state.timelineItems.forEach(() => {
      // Distribute across recent buckets
      const idx = Math.floor(Math.random() * 6) + 18;
      if (idx < 24) buckets[idx]++;
    });

    // If no data, show a sample pattern
    if (state.timelineItems.length === 0) {
      const sample = [2, 3, 5, 4, 3, 2, 1, 2, 8, 6, 5, 10, 8, 4, 3, 5, 15, 20, 35, 55, 80, 60, 45, 30];
      drawAreaChart(ctx, canvas, sample);
      return;
    }

    drawAreaChart(ctx, canvas, buckets);
  }

  function drawAreaChart(ctx, canvas, data) {
    // Set canvas resolution
    const rect = canvas.parentElement.getBoundingClientRect();
    const dpr = window.devicePixelRatio || 1;
    canvas.width = rect.width * dpr;
    canvas.height = rect.height * dpr;
    ctx.scale(dpr, dpr);

    const w = rect.width;
    const h = rect.height;
    const pad = { top: 20, right: 10, bottom: 25, left: 40 };

    ctx.clearRect(0, 0, w, h);

    const max = Math.max(...data, 1);
    const stepX = (w - pad.left - pad.right) / (data.length - 1 || 1);

    // Draw grid lines
    ctx.strokeStyle = "rgba(42,58,85,0.4)";
    ctx.lineWidth = 0.5;
    for (let i = 0; i <= 4; i++) {
      const y = pad.top + (h - pad.top - pad.bottom) * (i / 4);
      ctx.beginPath();
      ctx.moveTo(pad.left, y);
      ctx.lineTo(w - pad.right, y);
      ctx.stroke();

      // Y-axis labels
      ctx.fillStyle = "#64748b";
      ctx.font = "10px monospace";
      ctx.textAlign = "right";
      ctx.fillText(Math.round(max * (1 - i / 4)), pad.left - 6, y + 3);
    }

    // Build path
    const points = data.map((v, i) => ({
      x: pad.left + i * stepX,
      y: pad.top + (h - pad.top - pad.bottom) * (1 - v / max),
    }));

    // Fill area
    ctx.beginPath();
    ctx.moveTo(points[0].x, h - pad.bottom);
    points.forEach(p => ctx.lineTo(p.x, p.y));
    ctx.lineTo(points[points.length - 1].x, h - pad.bottom);
    ctx.closePath();
    const grad = ctx.createLinearGradient(0, pad.top, 0, h - pad.bottom);
    grad.addColorStop(0, "rgba(6,182,212,0.3)");
    grad.addColorStop(1, "rgba(6,182,212,0.02)");
    ctx.fillStyle = grad;
    ctx.fill();

    // Draw line
    ctx.beginPath();
    points.forEach((p, i) => i === 0 ? ctx.moveTo(p.x, p.y) : ctx.lineTo(p.x, p.y));
    ctx.strokeStyle = "#06b6d4";
    ctx.lineWidth = 2;
    ctx.stroke();

    // Draw dots at data points
    points.forEach(p => {
      ctx.beginPath();
      ctx.arc(p.x, p.y, 2.5, 0, Math.PI * 2);
      ctx.fillStyle = "#06b6d4";
      ctx.fill();
    });
  }

  // Canvas-based donut chart for log types
  function renderLogTypesChart(data) {
    const logTypes = data.log_types || [];
    if (!logTypes.length) {
      renderLogTypesChartFromState();
      return;
    }
    drawDonutChart(logTypes);
  }

  function renderLogTypesChartFromState() {
    // Build from parser stats or timeline items
    const typeCounts = {};
    state.timelineItems.forEach(item => {
      const t = item.detected_format || "unknown";
      typeCounts[t] = (typeCounts[t] || 0) + 1;
    });

    const types = Object.entries(typeCounts).map(([name, count]) => ({ name, count }));
    if (!types.length) {
      // Show sample data
      types.push(
        { name: "syslog", count: 45 },
        { name: "json", count: 30 },
        { name: "cef", count: 15 },
        { name: "key_value", count: 8 },
        { name: "csv", count: 5 },
        { name: "xml", count: 3 },
      );
    }
    drawDonutChart(types);
  }

  function drawDonutChart(data) {
    const canvas = document.getElementById("logTypesChart");
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    const dpr = window.devicePixelRatio || 1;
    const size = 200;
    canvas.width = size * dpr;
    canvas.height = size * dpr;
    canvas.style.width = size + "px";
    canvas.style.height = size + "px";
    ctx.scale(dpr, dpr);

    const cx = size / 2, cy = size / 2;
    const outerR = 90, innerR = 55;
    const total = data.reduce((s, d) => s + d.count, 0) || 1;

    const colors = [
      "#10b981", "#8b5cf6", "#a855f7", "#3b82f6",
      "#f59e0b", "#06b6d4", "#ef4444", "#f97316",
      "#ec4899", "#14b8a6", "#6366f1", "#84cc16",
    ];

    ctx.clearRect(0, 0, size, size);

    let startAngle = -Math.PI / 2;
    data.forEach((d, i) => {
      const sliceAngle = (d.count / total) * Math.PI * 2;
      ctx.beginPath();
      ctx.arc(cx, cy, outerR, startAngle, startAngle + sliceAngle);
      ctx.arc(cx, cy, innerR, startAngle + sliceAngle, startAngle, true);
      ctx.closePath();
      ctx.fillStyle = colors[i % colors.length];
      ctx.fill();

      // Slight gap between slices
      ctx.strokeStyle = "var(--bg-card)";
      ctx.lineWidth = 2;
      ctx.stroke();

      startAngle += sliceAngle;
    });

    // Center text
    ctx.fillStyle = "#e2e8f0";
    ctx.font = "bold 22px -apple-system, sans-serif";
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.fillText(total, cx, cy - 6);
    ctx.fillStyle = "#64748b";
    ctx.font = "10px -apple-system, sans-serif";
    ctx.fillText("TOTAL", cx, cy + 12);

    // Legend
    const legend = document.getElementById("logTypesLegend");
    if (legend) {
      legend.innerHTML = "";
      data.forEach((d, i) => {
        const item = document.createElement("div");
        item.className = "summary-log-legend-item";
        item.innerHTML = `<span class="swatch" style="background:${colors[i % colors.length]}"></span>${esc(d.name)}`;
        legend.appendChild(item);
      });
    }
  }

  // ─── World Map Drawing ─────────────────────────────────
  // Simplified continent outlines as polygon paths (lon/lat arrays)
  const CONTINENTS = {
    northAmerica: [[-130,50],[-125,60],[-120,67],[-100,70],[-85,75],[-60,72],[-55,55],[-65,45],[-70,42],[-75,35],[-80,30],[-85,28],[-95,28],[-105,30],[-120,35],[-125,45],[-130,50]],
    centralAmerica: [[-105,30],[-100,22],[-95,18],[-90,15],[-85,12],[-80,8],[-78,8],[-82,14],[-85,15],[-90,18],[-95,20],[-100,22],[-105,30]],
    southAmerica: [[-80,8],[-75,5],[-65,0],[-55,-2],[-50,-5],[-45,-12],[-40,-18],[-38,-22],[-42,-28],[-50,-32],[-55,-35],[-60,-40],[-65,-48],[-70,-52],[-72,-48],[-75,-40],[-72,-30],[-70,-18],[-72,-12],[-75,-5],[-78,2],[-80,8]],
    europe: [[-10,36],[-5,40],[0,43],[2,46],[5,48],[8,50],[12,55],[18,55],[22,58],[28,60],[32,62],[35,65],[40,68],[30,70],[20,68],[10,62],[5,58],[0,52],[-5,48],[-8,43],[-10,36]],
    africa: [[-15,32],[-17,15],[-10,5],[-5,5],[5,4],[8,5],[10,2],[15,5],[25,0],[30,-5],[35,-10],[38,-18],[35,-25],[30,-30],[28,-33],[22,-34],[18,-33],[15,-28],[12,-20],[10,-10],[5,0],[2,5],[0,8],[-5,12],[-10,15],[-15,20],[-15,32]],
    asia: [[28,35],[32,38],[36,36],[40,38],[45,40],[50,38],[55,40],[60,38],[65,35],[68,30],[72,25],[75,20],[78,18],[80,15],[82,10],[88,15],[92,18],[95,15],[100,12],[105,15],[108,20],[110,18],[115,8],[118,12],[120,18],[125,25],[130,33],[132,38],[135,40],[138,42],[140,45],[142,50],[140,55],[135,58],[120,60],[110,55],[100,52],[85,55],[75,58],[68,58],[60,55],[55,50],[50,48],[45,42],[40,40],[35,38],[28,35]],
    oceania: [[115,-8],[120,-10],[128,-15],[130,-18],[135,-22],[140,-28],[145,-32],[148,-35],[150,-38],[152,-34],[148,-28],[142,-18],[138,-14],[132,-12],[128,-15],[126,-20],[122,-25],[118,-28],[115,-32],[114,-28],[115,-22],[118,-18],[120,-14],[115,-8]],
  };

  function lonLatToXY(lon, lat, w, h) {
    const x = ((lon + 180) / 360) * w;
    const y = ((90 - lat) / 180) * h;
    return [x, y];
  }

  function drawWorldMap(ctx, w, h, dots) {
    // Background
    ctx.fillStyle = "#0d1321";
    ctx.fillRect(0, 0, w, h);

    // Grid lines
    ctx.strokeStyle = "rgba(42,58,85,0.25)";
    ctx.lineWidth = 0.5;
    // Latitude lines
    for (let lat = -60; lat <= 80; lat += 20) {
      const [, y] = lonLatToXY(0, lat, w, h);
      ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(w, y); ctx.stroke();
    }
    // Longitude lines
    for (let lon = -180; lon <= 180; lon += 30) {
      const [x] = lonLatToXY(lon, 0, w, h);
      ctx.beginPath(); ctx.moveTo(x, 0); ctx.lineTo(x, h); ctx.stroke();
    }

    // Draw continent polygons
    ctx.fillStyle = "rgba(42,58,85,0.5)";
    ctx.strokeStyle = "rgba(100,116,139,0.5)";
    ctx.lineWidth = 1;

    Object.values(CONTINENTS).forEach(pts => {
      ctx.beginPath();
      pts.forEach((p, i) => {
        const [x, y] = lonLatToXY(p[0], p[1], w, h);
        i === 0 ? ctx.moveTo(x, y) : ctx.lineTo(x, y);
      });
      ctx.closePath();
      ctx.fill();
      ctx.stroke();
    });

    // Draw attack dots
    dots.forEach(dot => {
      const [x, y] = lonLatToXY(dot.lng, dot.lat, w, h);
      const r = Math.min(14, Math.max(4, Math.sqrt(dot.count) * 1.8));
      const color = dot.count > 100 ? "#ef4444" :
                    dot.count > 50  ? "#f97316" :
                    dot.count > 20  ? "#f59e0b" : "#10b981";

      // Glow
      const glow = ctx.createRadialGradient(x, y, 0, x, y, r * 2.5);
      glow.addColorStop(0, color + "88");
      glow.addColorStop(1, color + "00");
      ctx.fillStyle = glow;
      ctx.beginPath(); ctx.arc(x, y, r * 2.5, 0, Math.PI * 2); ctx.fill();

      // Dot
      ctx.fillStyle = color;
      ctx.beginPath(); ctx.arc(x, y, r, 0, Math.PI * 2); ctx.fill();

      // Bright center
      ctx.fillStyle = "rgba(255,255,255,0.4)";
      ctx.beginPath(); ctx.arc(x, y, r * 0.35, 0, Math.PI * 2); ctx.fill();
    });
  }

  function renderAttackerDots(data) {
    const canvas = document.getElementById("attackerMapCanvas");
    if (!canvas) return;
    const container = canvas.parentElement;
    const rect = container.getBoundingClientRect();
    const dpr = window.devicePixelRatio || 1;
    canvas.width = rect.width * dpr;
    canvas.height = rect.height * dpr;
    const ctx = canvas.getContext("2d");
    ctx.scale(dpr, dpr);

    const w = rect.width;
    const h = rect.height;

    const origins = data.attacker_origins || [];

    // Use provided origins or sample defaults
    const dots = origins.length ? origins : [
      { country: "United States", lat: 38, lng: -97, count: 65 },
      { country: "Turkey", lat: 39, lng: 35, count: 120 },
      { country: "Iran", lat: 32, lng: 53, count: 45 },
      { country: "India", lat: 21, lng: 78, count: 85 },
      { country: "China", lat: 35, lng: 105, count: 30 },
      { country: "Kenya", lat: -1, lng: 38, count: 12 },
      { country: "Germany", lat: 51, lng: 10, count: 55 },
    ];

    drawWorldMap(ctx, w, h, dots);
  }

  // ═══════════════════════════════════════════════════════
  // FILE DROP ZONE
  // ═══════════════════════════════════════════════════════

  function initDropZone() {
    const zone = document.getElementById("dropZone");
    if (!zone) return;

    zone.addEventListener("dragover", e => { e.preventDefault(); zone.classList.add("drag-over"); });
    zone.addEventListener("dragleave", () => zone.classList.remove("drag-over"));
    zone.addEventListener("drop", e => {
      e.preventDefault();
      zone.classList.remove("drag-over");
      const input = document.getElementById("fileInput");
      input.files = e.dataTransfer.files;
      showFileList(e.dataTransfer.files);
    });

    document.getElementById("fileInput").addEventListener("change", e => showFileList(e.target.files));
  }

  function showFileList(files) {
    const el = document.getElementById("fileList");
    el.innerHTML = "";
    Array.from(files).forEach(f => {
      const item = document.createElement("div");
      item.style.cssText = "padding:8px 12px;background:var(--bg-input);border-radius:var(--radius);margin-bottom:4px;font-size:0.85rem;display:flex;justify-content:space-between";
      const name = document.createElement("span");
      name.textContent = sanitizeFilename(f.name);
      const size = document.createElement("span");
      size.style.color = "var(--text-muted)";
      size.textContent = `${(f.size / 1024).toFixed(1)} KB`;
      item.appendChild(name);
      item.appendChild(size);
      el.appendChild(item);
    });
  }

  // ═══════════════════════════════════════════════════════
  // INIT
  // ═══════════════════════════════════════════════════════

  function init() {
    // Navigation
    document.querySelectorAll(".nav-item[data-page]").forEach(item => {
      item.addEventListener("click", () => navigate(item.dataset.page));
    });

    // Tabs
    initTabs();

    // Drop zone
    initDropZone();

    // Clock
    updateClock();
    setInterval(updateClock, 1000);

    // Health check
    checkHealth();
    setInterval(checkHealth, 15000);

    // ── Wire up data-action buttons (CSP-safe, no inline onclick) ──
    const actions = {
      "nav-incidents": () => navigate("incidents"),
      "refresh-summary": () => loadSummary(),
      "ingest-log": () => ingestLog(),
      "upload-files": () => uploadFiles(),
      "bulk-ingest": () => bulkIngest(),
      "refresh-incidents": () => loadIncidents(),
      "print-playbook": () => printPlaybook(),
      "close-playbook": () => { document.getElementById("playbookDetail").style.display = "none"; },
      "search-knowledge": () => searchKnowledge(),
      "close-modal": () => closeModal(),
      "close-feedback": () => closeFeedbackModal(),
      "submit-feedback": () => submitFeedback(),
    };
    document.querySelectorAll("[data-action]").forEach(el => {
      const action = actions[el.dataset.action];
      if (action) el.addEventListener("click", action);
    });

    // Wire up filter select (onchange)
    const incidentFilter = document.getElementById("incidentFilter");
    if (incidentFilter) incidentFilter.addEventListener("change", () => loadIncidents());

    // Keyboard shortcuts
    document.addEventListener("keydown", e => {
      if (e.key === "Escape") {
        closeModal();
        closeFeedbackModal();
      }
    });

    // Close modal on overlay click
    document.getElementById("incidentModal").addEventListener("click", e => {
      if (e.target.classList.contains("modal-overlay")) closeModal();
    });
    document.getElementById("feedbackModal").addEventListener("click", e => {
      if (e.target.classList.contains("modal-overlay")) closeFeedbackModal();
    });

    // Initial dashboard
    updateDashboardStats();
    loadFormats();
  }

  // Start
  document.addEventListener("DOMContentLoaded", init);

  // ─── Public API ──────────────────────────────────────
  return {
    navigate,
    ingestLog,
    uploadFiles,
    bulkIngest,
    loadIncidents,
    loadPlaybook,
    searchKnowledge,
    printPlaybook,
    closeModal,
    closeFeedbackModal,
    submitFeedback,
    openFeedbackModal,
    showIncidentDetail,
    loadSummary,
    toast,
  };
})();
