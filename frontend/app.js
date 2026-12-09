/* RADAR SOC Control Plane Frontend */

const state = {
  token: "",
  latest: null,
  currentReportIp: null,
  selectedNodeId: "host:local",
  scanningIp: null,
  ws: null,
  explanations: {},
  explainSeq: 0,
  threatGuide: null,
  library: null,
  libraryCat: "all",
  selectedLanIps: new Set(),
  topoNodesById: new Map(),
  learnerMode: localStorage.getItem("radar_learner_mode") !== "0",
  lastThreats: null,
  autoScan: {
    active: false,
    timer: null,
    inFlight: false,
  },
  topo: {
    yaw: -0.32,
    pitch: 0.34,
    zoom: 1.0,
    panX: 0,
    panY: 0,
    autoSpin: false,
    spinRaf: null,
    dragging: false,
    dragMode: "rotate",
    dragNodeId: null,
    hoverNodeId: null,
    moved: false,
    lastX: 0,
    lastY: 0,
    velYaw: 0,
    velPitch: 0,
    inertiaRaf: null,
    pinnedOffsets: new Map(), // nodeId -> { dx, dy, dz }
    groupOutboundByApp: true,
    showMyLabel: true,
    showLabels: true,
    showSublabels: false,
    // Presence filter: all | online | active | reachable | stale | offline (see LAN_PRESENCE_MODES)
    presence: ["all", "online", "active", "reachable", "stale", "offline"].includes(localStorage.getItem("radar_presence"))
      ? localStorage.getItem("radar_presence")
      : "all",
    presenceBaseline: null, // { mode, ids:Set, cls:Map, labels:Map, types:Map } from the previous live snapshot
    presenceSeenData: null,
    presenceLog: [], // [{ ts, kind: "join"|"leave"|"change", id, label, dtype, from?, to? }]
    popIn: new Map(), // node id -> ts it (re)appeared under the current presence filter
    layers: {
      lan: true,
      docker: true,
      outbound: true,
      inbound: true,
    },
  },
};

function escapeHtml(val) {
  return String(val ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function registerExplanation(exp) {
  if (!exp || !exp.title) return null;
  state.explainSeq = (state.explainSeq + 1) % 5000;
  const id = `exp_${state.explainSeq}`;
  state.explanations[id] = exp;
  return id;
}

function explainBtn(exp, label = "Explain") {
  const id = registerExplanation(exp);
  if (!id) return "";
  return `<button class="btn btn-explain" onclick="openExplainById('${id}')">${escapeHtml(label)}</button>`;
}

function learnerHint(exp) {
  if (!state.learnerMode || !exp || !exp.summary) return "";
  return `<div class="learner-hint">${escapeHtml(exp.summary)}</div>`;
}

function showToast(msg, kind = "info") {
  const container = document.getElementById("toast-container");
  if (!container) return;
  const el = document.createElement("div");
  el.className = `toast ${kind}`;
  el.textContent = msg;
  container.appendChild(el);
  setTimeout(() => {
    el.style.opacity = "0";
    el.style.transition = "opacity 0.25s";
    setTimeout(() => el.remove(), 260);
  }, 3800);
}

window.toggleRowMenu = function (menuId, ev) {
  if (ev) ev.stopPropagation();
  document.querySelectorAll(".row-action-menu").forEach((m) => {
    if (m.id !== menuId) m.classList.add("hidden");
  });
  document.getElementById(menuId)?.classList.toggle("hidden");
};

function renderPostureStrip(snap, threats) {
  if (!snap) return;
  const procs = snap.processes || {};
  const anomCount = (procs.anomalies || []).length;
  const hostDot = document.getElementById("posture-host-dot");
  const hostSub = document.getElementById("posture-host-sub");
  if (hostDot && hostSub) {
    hostDot.className = `posture-dot ${anomCount ? "crit" : ""}`;
    hostSub.textContent = anomCount ? `${anomCount} process anomaly(s)` : `${procs.total_processes ?? 0} procs · Clean`;
  }

  const dk = snap.docker || {};
  const ctrs = dk.containers || [];
  const riskyCtrs = ctrs.filter((c) => (c.security_flags || []).length > 0).length;
  const dkDot = document.getElementById("posture-docker-dot");
  const dkSub = document.getElementById("posture-docker-sub");
  if (dkDot && dkSub) {
    dkDot.className = `posture-dot ${riskyCtrs ? "warn" : ""}`;
    dkSub.textContent = !dk.available ? "Docker N/A" : riskyCtrs ? `${riskyCtrs} container flag(s)` : `${ctrs.length} container(s) · Isolated`;
  }

  const lanCount = (snap.lan?.devices || []).filter((d) => d.state !== "OFFLINE").length;
  const exposedCount = (snap.sockets?.listening || []).filter((l) => l.exposed_all_interfaces).length;
  const netDot = document.getElementById("posture-net-dot");
  const netSub = document.getElementById("posture-net-sub");
  if (netDot && netSub) {
    netDot.className = `posture-dot ${exposedCount ? "warn" : ""}`;
    netSub.textContent = `${lanCount} live LAN · ${exposedCount} 0.0.0.0 port(s)`;
  }

  const actors = threats?.actors || [];
  const alerts = threats?.alerts || snap.alerts || [];
  const hostile = actors.filter((a) => ["tarpitted", "jailed", "banned"].includes(a.status)).length;
  const unacked = alerts.filter((a) => !a.acked).length;
  const thDot = document.getElementById("posture-threat-dot");
  const thSub = document.getElementById("posture-threat-sub");
  if (thDot && thSub) {
    thDot.className = `posture-dot ${hostile ? "crit" : unacked ? "warn" : ""}`;
    thSub.textContent = hostile || unacked ? `${hostile} hostile · ${unacked} alert(s)` : "All clear";
  }
}

window.openExplainById = function (id) {
  const exp = state.explanations[id];
  if (!exp) return;
  document.getElementById("explain-title").textContent = exp.title || "Threat & Anomaly Breakdown";
  const steps = (exp.next_steps || []).map((s) => `<li>${escapeHtml(s)}</li>`).join("");
  const actions = exp.actions || [];
  const safeCount = actions.filter((a) => a.safe_auto).length;
  const actionBtns = actions
    .map(
      (a, idx) =>
        `<button class="btn btn-sm ${a.safe_auto ? "btn-cyan" : "btn-amber"}" onclick="runExplainAction('${id}', ${idx})">${escapeHtml(a.label)}</button>`
    )
    .join("");
  const autoBtn = safeCount
    ? `<button class="btn btn-sm btn-cyan" onclick="runSafeExplainActions('${id}')">Run All Safe Investigation Steps (${safeCount})</button>`
    : "";

  let payloadHtml = "";
  const pa = exp.payload_analysis;
  if (pa && pa.raw) {
    const layers = (pa.layers || []).length
      ? `<div class="muted" style="font-size:11px;margin-bottom:4px;">Deobfuscation layers: ${escapeHtml(pa.layers.join(" -> "))}</div>`
      : "";
    const toks = (pa.tokens || [])
      .map((t) => `<li><b>${escapeHtml(t.token)}</b> (<code>${escapeHtml(t.matched)}</code>) &mdash; ${escapeHtml(t.meaning)}</li>`)
      .join("");
    payloadHtml = `<div class="explain-section">
      <h4>Payload Deobfuscator &amp; Syntax Breakdown</h4>
      ${layers}
      <div style="font-size:11.5px;"><b>Decoded:</b> <code>${escapeHtml(pa.decoded)}</code></div>
      ${pa.was_obfuscated ? `<div class="muted" style="font-size:11px;margin-top:3px;"><b>Raw:</b> <code>${escapeHtml(pa.raw)}</code></div>` : ""}
      ${toks ? `<ul class="explain-steps">${toks}</ul>` : ""}
    </div>`;
  }

  let clientHtml = "";
  const cf = exp.client_fingerprint;
  if (cf && cf.inferred_client) {
    const spoofTag = cf.spoofed_ua_suspected ? ` <span class="badge badge-red">SPOOFED UA SUSPECTED</span>` : "";
    clientHtml = `<div class="explain-section">
      <h4>Client / Tool Fingerprint</h4>
      <p><b>Inferred Client:</b> ${escapeHtml(cf.inferred_client)} (${escapeHtml(cf.confidence || "low")} confidence)${spoofTag}</p>
      <p class="muted" style="font-size:11px;margin-top:3px;">User-Agent: ${escapeHtml(cf.user_agent || "-")}</p>
    </div>`;
  }

  document.getElementById("explain-body").innerHTML = `
    <div class="explain-meta">
      ${exp.tactic ? `<span class="badge badge-cyan">${escapeHtml(exp.tactic)}</span>` : ""}
      ${exp.exploit_type ? `<span class="badge badge-purple">${escapeHtml(exp.exploit_type)}</span>` : ""}
    </div>
    <div class="explain-section"><h4>Summary</h4><p>${escapeHtml(exp.summary || "")}</p></div>
    <div class="explain-section"><h4>Why RADAR Flagged This</h4><p>${escapeHtml(exp.why_flagged || "")}</p></div>
    <div class="explain-section"><h4>What It Was Doing</h4><p>${escapeHtml(exp.what_it_was_doing || "")}</p></div>
    ${payloadHtml}
    ${clientHtml}
    <div class="explain-section"><h4>Benign vs. Malicious</h4><p>${escapeHtml(exp.benign_vs_malicious || "")}</p></div>
    ${steps ? `<div class="explain-section"><h4>Recommended Next Steps</h4><ul class="explain-steps">${steps}</ul></div>` : ""}
    ${actions.length ? `<div class="explain-section"><h4>Execute Next Steps</h4><div class="row-gap" style="margin-top:0.35rem;">${autoBtn}${actionBtns}</div><div id="explain-action-status" class="muted" style="margin-top:0.4rem;font-size:11.5px;"></div></div>` : ""}
  `;
  document.getElementById("explain-modal").classList.remove("hidden");
};

window.runExplainAction = async function (expId, idx) {
  const exp = state.explanations[expId];
  const act = exp?.actions?.[idx];
  if (!act) return;
  const stEl = document.getElementById("explain-action-status");
  if (stEl) stEl.textContent = `Running: ${act.label}...`;
  if (act.action === "storyline") {
    await window.openActorStoryline(act.target);
  } else if (act.action === "rdap") {
    await window.enrichActor(act.target);
    if (stEl) stEl.textContent = `RDAP enrichment completed for ${act.target}.`;
  } else if (act.action === "device_profile") {
    await window.inspectDeviceProfile(act.target);
  } else if (act.action === "nmap") {
    await window.scanHostPorts(act.target);
    if (stEl) stEl.textContent = `Nmap scan completed for ${act.target}.`;
  } else if (act.action === "report") {
    document.getElementById("explain-modal").classList.add("hidden");
    await window.openReport(act.target);
  } else if (act.action === "actor_action") {
    await window.actorAction(act.target, act.arg || "jail");
    if (stEl) stEl.textContent = `Applied '${act.arg || "jail"}' to ${act.target}.`;
  } else if (act.action === "ack_alert") {
    await window.ackAlert(Number(act.target));
    if (stEl) stEl.textContent = `Alert #${act.target} acknowledged.`;
  } else if (act.action === "trivy") {
    await window.scanContainerCves(act.target);
  } else if (act.action === "docker_logs") {
    document.getElementById("explain-modal").classList.add("hidden");
    document.querySelector('.tab[data-tab="docker"]')?.click();
    await window.loadContainerLogs(act.target, act.arg || act.target);
  } else if (act.action === "tab") {
    document.getElementById("explain-modal").classList.add("hidden");
    document.querySelector(`.tab[data-tab="${act.target}"]`)?.click();
  }
};

window.runSafeExplainActions = async function (expId) {
  const exp = state.explanations[expId];
  const safe = (exp?.actions || []).filter((a) => a.safe_auto);
  const stEl = document.getElementById("explain-action-status");
  if (!safe.length) return;
  const done = [];
  for (const act of safe) {
    if (stEl) stEl.textContent = `Running safe step: ${act.label}...`;
    if (act.action === "rdap") {
      await window.enrichActor(act.target);
      done.push("RDAP enriched");
    } else if (act.action === "nmap") {
      await window.scanHostPorts(act.target);
      done.push("Nmap scanned");
    } else if (act.action === "storyline") {
      const sl = await apiFetch(`/api/threats/storyline/${encodeURIComponent(act.target)}`);
      done.push(`Storyline: ${(sl.stages || []).length} stage(s)`);
    } else if (act.action === "device_profile") {
      const pr = await apiFetch(`/api/network/device-profile/${encodeURIComponent(act.target)}`);
      done.push(`Profile: ${(pr.languages_spoken || []).length} protocol(s), ${(pr.software_detected || []).length} software item(s)`);
    } else if (act.action === "trivy") {
      await window.scanContainerCves(act.target);
      return;
    }
  }
  if (stEl) stEl.textContent = `Completed: ${done.join(" | ")}`;
};

window.inspectDeviceProfile = async function (ip) {
  document.getElementById("explain-title").textContent = `Device & Protocol Profile: ${ip}`;
  document.getElementById("explain-body").innerHTML = `<div class="muted">Probing banners, TLS, SSDP &amp; protocols for ${escapeHtml(ip)}...</div>`;
  document.getElementById("explain-modal").classList.remove("hidden");
  const prof = await apiFetch(`/api/network/device-profile/${encodeURIComponent(ip)}`);
  const sw = (prof.software_detected || []).map((s) => `<li>${escapeHtml(s)}</li>`).join("");
  const langs = (prof.languages_spoken || [])
    .map(
      (l) => `<li><b>${escapeHtml(l.protocol)}</b> (port ${escapeHtml(l.port)}) &mdash; <i>${escapeHtml(l.language)}</i><div class="muted" style="font-size:11px;">${escapeHtml(l.why_devices_speak_it)} Risk: <b>${escapeHtml(l.risk)}</b>. ${escapeHtml(l.guidance)}</div></li>`
    )
    .join("");
  document.getElementById("explain-body").innerHTML = `
    <div class="explain-meta">
      <span class="badge badge-cyan">${escapeHtml((prof.device_type || "unknown").toUpperCase())}</span>
      ${prof.vendor ? `<span class="badge badge-purple">${escapeHtml(prof.vendor)}</span>` : ""}
      ${prof.os_guess ? `<span class="badge badge-green">${escapeHtml(prof.os_guess)}</span>` : ""}
    </div>
    <div class="explain-section"><h4>Summary</h4><p>${escapeHtml(prof.summary || "")}</p></div>
    <div class="explain-section"><h4>Software &amp; Services Detected</h4>${sw ? `<ul class="explain-steps">${sw}</ul>` : `<p class="muted">None detected yet—run Nmap Service Scan first.</p>`}</div>
    <div class="explain-section"><h4>Languages &amp; Protocols Spoken</h4>${langs ? `<ul class="explain-steps">${langs}</ul>` : `<p class="muted">No open ports recorded yet.</p>`}</div>
  `;
};

window.scanContainerCves = async function (image) {
  document.getElementById("explain-title").textContent = `Container CVE Scan: ${image}`;
  document.getElementById("explain-body").innerHTML = `<div class="muted">Running Trivy CVE scan on ${escapeHtml(image)}...</div>`;
  document.getElementById("explain-modal").classList.remove("hidden");
  const res = await apiFetch("/api/tools/trivy", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ image }),
  });
  if (!res.ok) {
    document.getElementById("explain-body").innerHTML = `
      <div class="explain-section"><h4>Trivy Scanner Status</h4><p>${escapeHtml(res.error || "Scan unavailable")}</p>
      ${res.install_hint ? `<p class="muted" style="margin-top:4px;">Install: <code>${escapeHtml(res.install_hint)}</code></p>` : ""}</div>`;
    return;
  }
  const c = res.counts || {};
  showToast(`Trivy scan complete for ${image}: ${res.total || 0} CVE(s)`, (c.CRITICAL || c.HIGH) ? "warn" : "ok");
  const cves = (res.top_cves || [])
    .map((v) => `<li><span class="badge badge-red">${escapeHtml(v.severity)}</span> <b>${escapeHtml(v.id)}</b> in <code>${escapeHtml(v.pkg)}</code> (${escapeHtml(v.installed)} &rarr; fix: ${escapeHtml(v.fixed || "none")}) &mdash; ${escapeHtml(v.title)}</li>`)
    .join("");
  document.getElementById("explain-body").innerHTML = `
    <div class="explain-meta">
      <span class="badge badge-red">CRITICAL: ${c.CRITICAL || 0}</span>
      <span class="badge badge-amber">HIGH: ${c.HIGH || 0}</span>
      <span class="badge badge-cyan">MEDIUM: ${c.MEDIUM || 0}</span>
      <span class="badge">LOW: ${c.LOW || 0}</span>
    </div>
    <div class="explain-section"><h4>Top Critical / High CVEs (${res.total || 0} total)</h4>${cves ? `<ul class="explain-steps">${cves}</ul>` : `<p class="muted">No CRITICAL or HIGH CVEs found.</p>`}</div>
  `;
};

window.openActorStoryline = async function (ip) {
  document.getElementById("explain-title").textContent = `Attack Storyline: ${ip}`;
  document.getElementById("explain-body").innerHTML = `<div class="muted">Building kill-chain timeline for ${escapeHtml(ip)}...</div>`;
  document.getElementById("explain-modal").classList.remove("hidden");
  const st = await apiFetch(`/api/threats/storyline/${encodeURIComponent(ip)}`);
  const steps = (st.steps || [])
    .map((s) => `<li><span class="badge badge-cyan">${escapeHtml(s.stage)}</span> <b>${fmtTime(s.ts)}</b> &mdash; ${escapeHtml(s.summary)}</li>`)
    .join("");
  document.getElementById("explain-body").innerHTML = `
    <div class="explain-meta">
      ${statusBadge(st.status || "monitored")}
      <span class="badge">Score: ${st.score ?? 0}</span>
      ${(st.stages || []).map((g) => `<span class="badge badge-purple">${escapeHtml(g)}</span>`).join("")}
    </div>
    <div class="explain-section"><h4>Kill-Chain Narrative</h4><p>${escapeHtml(st.narrative || "")}</p></div>
    <div class="explain-section"><h4>Chronological Steps</h4>${steps ? `<ul class="explain-steps">${steps}</ul>` : `<p class="muted">No steps recorded.</p>`}</div>
  `;
};

async function loadLibrary(force = false) {
  if (!state.library || force) {
    state.library = await apiFetch("/api/library");
  }
  renderLibrary();
}

function renderLibrary() {
  const body = document.getElementById("library-body");
  if (!body || !state.library) return;
  const q = (document.getElementById("library-filter")?.value || "").trim().toLowerCase();
  const cat = state.libraryCat || "all";
  const cards = [];

  if (cat === "all" || cat === "services") {
    for (const s of state.library.services || []) {
      const hay = `${s.name} ${s.what_it_does} ${s.how_to_use} ${s.why_important}`.toLowerCase();
      if (q && !hay.includes(q)) continue;
      cards.push(`<div class="guide-card">
        <div style="display:flex;justify-content:space-between;align-items:center;">
          <h4>${escapeHtml(s.name)}</h4>
          <span class="badge badge-cyan">RADAR SERVICE</span>
        </div>
        <p style="margin:0.25rem 0;"><b>What it does:</b> ${escapeHtml(s.what_it_does)}</p>
        <p style="margin:0.25rem 0;"><b>How to use it:</b> ${escapeHtml(s.how_to_use)}</p>
        <p style="margin:0;"><b>Why it is important:</b> ${escapeHtml(s.why_important)}</p>
      </div>`);
    }
  }

  if (cat === "all" || cat === "protocols") {
    for (const p of state.library.protocols || []) {
      const hay = `${p.port} ${p.protocol} ${p.language} ${p.why_devices_speak_it} ${p.guidance}`.toLowerCase();
      if (q && !hay.includes(q)) continue;
      const riskCls = p.risk === "critical" || p.risk === "high" ? "badge-red" : p.risk === "medium" ? "badge-amber" : "badge-green";
      cards.push(`<div class="guide-card">
        <div style="display:flex;justify-content:space-between;align-items:center;">
          <h4>${escapeHtml(p.protocol)} <span class="muted">(Port ${escapeHtml(p.port)})</span></h4>
          <span class="badge ${riskCls}">PROTOCOL &middot; RISK: ${escapeHtml((p.risk || "info").toUpperCase())}</span>
        </div>
        <p style="margin:0.25rem 0;"><b>Language spoken:</b> ${escapeHtml(p.language)}</p>
        <p style="margin:0.25rem 0;"><b>Why devices speak it:</b> ${escapeHtml(p.why_devices_speak_it)}</p>
        <p style="margin:0;"><b>Security guidance:</b> ${escapeHtml(p.guidance)}</p>
      </div>`);
    }
  }

  if (cat === "all" || cat === "tools") {
    for (const t of state.library.tools || []) {
      const hay = `${t.name} ${t.role} ${t.how_to_use || ""} ${t.why_important || ""}`.toLowerCase();
      if (q && !hay.includes(q)) continue;
      cards.push(`<div class="guide-card">
        <div style="display:flex;justify-content:space-between;align-items:center;">
          <h4>${escapeHtml(t.name)}</h4>
          <span class="badge ${t.available ? "badge-green" : "badge-amber"}">${t.available ? "INSTALLED" : "OPTIONAL"}</span>
        </div>
        <p style="margin:0.25rem 0;"><b>What it does:</b> ${escapeHtml(t.role)}</p>
        ${t.how_to_use ? `<p style="margin:0.25rem 0;"><b>How to use it in RADAR:</b> ${escapeHtml(t.how_to_use)}</p>` : ""}
        ${t.why_important ? `<p style="margin:0.25rem 0;"><b>Why it is important:</b> ${escapeHtml(t.why_important)}</p>` : ""}
        <div class="muted" style="font-size:11px;">${t.available ? `Path: <code>${escapeHtml(t.path)}</code>` : `Install: <code>${escapeHtml(t.install_hint)}</code>`}</div>
      </div>`);
    }
  }

  if (cat === "all" || cat === "threats") {
    for (const th of state.library.threats || []) {
      const hay = `${th.key} ${th.title} ${th.tactic} ${th.exploit_type} ${th.summary}`.toLowerCase();
      if (q && !hay.includes(q)) continue;
      cards.push(`<div class="guide-card">
        <div style="display:flex;justify-content:space-between;align-items:center;">
          <h4>${escapeHtml(th.title)}</h4>
          <span class="badge badge-purple">THREAT RULE</span>
        </div>
        <div class="explain-meta" style="margin:0.25rem 0 0.4rem;">
          <span class="badge badge-cyan">${escapeHtml(th.tactic)}</span>
          <span class="badge">${escapeHtml(th.exploit_type)}</span>
        </div>
        <p style="margin:0.25rem 0;"><b>What it detects:</b> ${escapeHtml(th.summary)}</p>
        <p style="margin:0;"><b>Attacker goal:</b> ${escapeHtml(th.what_it_was_doing)}</p>
      </div>`);
    }
  }

  body.innerHTML = cards.join("") || `<div class="muted">No Library entries match your filter.</div>`;
}

async function openOssToolsModal() {
  document.getElementById("tools-body").innerHTML = `<div class="muted">Checking installed OSS tools...</div>`;
  document.getElementById("tools-modal").classList.remove("hidden");
  const res = await apiFetch("/api/tools/status");
  document.getElementById("tools-body").innerHTML = (res.tools || [])
    .map(
      (t) => `<div class="guide-card">
        <div style="display:flex;justify-content:space-between;align-items:center;">
          <h4>${escapeHtml(t.name)}</h4>
          <span class="badge ${t.available ? "badge-green" : "badge-amber"}">${t.available ? "INSTALLED" : "OPTIONAL / NOT INSTALLED"}</span>
        </div>
        <p style="margin:0.25rem 0;">${escapeHtml(t.role)}</p>
        <div class="muted" style="font-size:11px;">${t.available ? `Path: <code>${escapeHtml(t.path)}</code>` : `Install: <code>${escapeHtml(t.install_hint)}</code>`}</div>
      </div>`
    )
    .join("");
}

function renderGuideList(filterText = "") {
  const body = document.getElementById("guide-body");
  if (!body) return;
  const q = filterText.trim().toLowerCase();
  const items = (state.threatGuide || []).filter((item) => {
    if (!q) return true;
    const hay = `${item.key} ${item.title} ${item.tactic} ${item.exploit_type} ${item.summary} ${item.what_it_was_doing}`.toLowerCase();
    return hay.includes(q);
  });
  body.innerHTML = items
    .map((item) => {
      const steps = (item.next_steps || []).map((s) => `<li>${escapeHtml(s)}</li>`).join("");
      return `<div class="guide-card">
        <h4>${escapeHtml(item.title)}</h4>
        <div class="explain-meta" style="margin-bottom:0.45rem;">
          <span class="badge badge-cyan">${escapeHtml(item.tactic)}</span>
          <span class="badge badge-purple">${escapeHtml(item.exploit_type)}</span>
          <span class="badge">${escapeHtml(item.key)}</span>
        </div>
        <p style="margin:0 0 0.35rem;"><b>Summary:</b> ${escapeHtml(item.summary)}</p>
        <p style="margin:0 0 0.35rem;"><b>What it does:</b> ${escapeHtml(item.what_it_was_doing)}</p>
        <p style="margin:0 0 0.35rem;"><b>Benign vs. Malicious:</b> ${escapeHtml(item.benign_vs_malicious)}</p>
        ${steps ? `<ul class="explain-steps">${steps}</ul>` : ""}
      </div>`;
    })
    .join("") || `<div class="muted">No matching threat guide entries.</div>`;
}

async function openThreatGuide() {
  if (!state.threatGuide) {
    const res = await apiFetch("/api/threats/guide");
    state.threatGuide = res.guide || [];
  }
  const inp = document.getElementById("guide-filter");
  if (inp) inp.value = "";
  renderGuideList("");
  document.getElementById("guide-modal").classList.remove("hidden");
}

function fmtBytesPerSec(bps) {
  const n = Number(bps || 0);
  if (n > 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(2)} MB/s`;
  if (n > 1024) return `${(n / 1024).toFixed(1)} KB/s`;
  return `${n.toFixed(0)} B/s`;
}

function fmtTime(epochSec) {
  if (!epochSec) return "-";
  const d = new Date(epochSec * 1000);
  return d.toLocaleTimeString();
}

function fmtAge(epochSec) {
  if (!epochSec) return "-";
  const diff = Math.max(0, Math.floor(Date.now() / 1000 - epochSec));
  if (diff < 60) return `${diff}s ago`;
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
  if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
  return `${Math.floor(diff / 86400)}d ago`;
}

function initTokenFromUrl() {
  const params = new URLSearchParams(window.location.search);
  const urlTok = params.get("token");
  if (urlTok) {
    state.token = urlTok;
    localStorage.setItem("radar_token", urlTok);
    window.history.replaceState({}, document.title, window.location.pathname);
  } else {
    state.token = localStorage.getItem("radar_token") || "";
  }
}

async function apiFetch(path, opts = {}) {
  const headers = Object.assign({}, opts.headers || {});
  if (state.token) headers["X-Radar-Token"] = state.token;
  const hasContentType = Object.keys(headers).some((k) => k.toLowerCase() === "content-type");
  if (typeof opts.body === "string" && !hasContentType) {
    headers["Content-Type"] = "application/json";
  }
  const res = await fetch(path, Object.assign({}, opts, { headers, credentials: "same-origin" }));
  if (res.status === 401) {
    document.getElementById("auth-modal").classList.remove("hidden");
    throw new Error("Unauthorized");
  }
  if (!res.ok) {
    const errData = await res.json().catch(() => ({}));
    throw new Error(errData.detail || errData.error || `HTTP ${res.status}`);
  }
  return res.json();
}

function setupTabs() {
  document.querySelectorAll(".tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".tab").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".panel").forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      document.getElementById(`tab-${btn.dataset.tab}`).classList.add("active");
    });
  });
}

function renderSparkline(svgId, values, strokeColor, fixedMax = 100) {
  const svg = document.getElementById(svgId);
  if (!svg) return;
  const pts = (values || []).filter((v) => typeof v === "number" && !Number.isNaN(v));
  if (pts.length < 2) {
    svg.innerHTML = `<line x1="0" y1="24" x2="180" y2="24" stroke="#1c2736" stroke-width="1"/>`;
    return;
  }
  const w = 180;
  const h = 28;
  const maxV = fixedMax !== null ? fixedMax : Math.max(1024, ...pts);
  const coords = pts.map((val, i) => {
    const x = (i / Math.max(1, pts.length - 1)) * w;
    const norm = Math.max(0, Math.min(1, val / Math.max(1, maxV)));
    const y = h - 2 - norm * (h - 5);
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  });
  const area = `0,${h} ${coords.join(" ")} ${w},${h}`;
  svg.innerHTML = `
    <polygon points="${area}" fill="${strokeColor}" fill-opacity="0.12" />
    <polyline points="${coords.join(" ")}" fill="none" stroke="${strokeColor}" stroke-width="1.6" />
  `;
}

function renderSystem(data) {
  const sys = data.system || {};
  const gpu = data.gpu || {};
  const procs = data.processes || {};

  const upHrs = Math.floor((sys.uptime_seconds || 0) / 3600);
  document.getElementById("host-meta").textContent =
    `HOST: ${sys.hostname || "local"} | UPTIME: ${upHrs}h | LIVE TELEMETRY`;

  const cpu = sys.cpu || {};
  document.getElementById("kpi-cpu").textContent = `${cpu.total_percent ?? "--"}%`;
  document.getElementById("kpi-load").textContent =
    `Cores: ${cpu.core_count ?? "--"} | Load: ${(cpu.load_avg || []).join(" / ")}`;

  const coreWrap = document.getElementById("cpu-cores");
  coreWrap.innerHTML = (cpu.per_core || [])
    .map((pct) => `<div class="core-bar" style="height:${Math.max(8, Math.min(100, pct))}%" title="${pct}%"></div>`)
    .join("");

  const mem = sys.memory || {};
  document.getElementById("kpi-ram").textContent = `${mem.percent ?? "--"}%`;
  document.getElementById("kpi-ram-sub").textContent =
    `${mem.used_gb ?? "--"} / ${mem.total_gb ?? "--"} GB (Swap ${sys.swap?.percent ?? 0}%)`;
  document.getElementById("ram-bar").style.width = `${mem.percent || 0}%`;

  if (gpu.available && gpu.gpus && gpu.gpus.length) {
    const g = gpu.gpus[0];
    document.getElementById("kpi-gpu").textContent = `${g.util_gpu}%`;
    document.getElementById("kpi-gpu-sub").textContent =
      `${g.name} | ${g.mem_used_mb}/${g.mem_total_mb} MiB | ${g.temp_c}C | ${g.power_w}W`;
    document.getElementById("gpu-bar").style.width = `${g.util_gpu || 0}%`;
  } else {
    document.getElementById("kpi-gpu").textContent = "N/A";
    document.getElementById("kpi-gpu-sub").textContent = "No NVIDIA GPU metrics detected";
    document.getElementById("gpu-bar").style.width = "0%";
  }

  document.getElementById("kpi-procs").textContent =
    `${procs.total_processes ?? "--"} / ${procs.total_threads ?? "--"} thr`;
  document.getElementById("kpi-net").textContent =
    `RX ${fmtBytesPerSec(sys.network_io?.rx_bps)} | TX ${fmtBytesPerSec(sys.network_io?.tx_bps)}`;

  const hist = data.history || [];
  renderSparkline("spark-cpu", hist.map((h) => h.cpu), "#2ee59d", 100);
  renderSparkline("spark-ram", hist.map((h) => h.ram), "#38bdf8", 100);
  renderSparkline("spark-net", hist.map((h) => (h.rx_bps || 0) + (h.tx_bps || 0)), "#a78bfa", null);

  // Anomalies
  const anom = procs.anomalies || [];
  const anomBox = document.getElementById("proc-anomalies");
  if (!anom.length) {
    anomBox.innerHTML = `<span class="badge badge-green">&#10003; 0 anomalies</span> <span class="muted">No suspicious process anomalies detected.</span>`;
  } else {
    anomBox.innerHTML = anom
      .map(
        (a) =>
          `<div><span class="badge badge-red">${escapeHtml(a.flags.join(","))}</span> PID ${a.pid} <b>${escapeHtml(a.name)}</b> (parent: ${escapeHtml(a.parent_name)}) &mdash; ${escapeHtml(a.cmdline)} ${explainBtn(a.explanation)}</div>`
      )
      .join("");
  }

  // Disks + GPU compute apps
  const diskLines = (sys.disks || []).map(
    (d) => `<div><span class="badge">${escapeHtml(d.mountpoint)}</span> ${d.used_gb}/${d.total_gb} GB (${d.percent}%)</div>`
  );
  const gpuProcs = (gpu.processes || []).map(
    (gp) => `<div><span class="badge badge-cyan">GPU PID ${gp.pid}</span> ${escapeHtml(gp.name)} (${gp.used_mem_mb} MiB)</div>`
  );
  const temps = (sys.temperatures || []).slice(0, 4).map(
    (t) => `<span class="badge">${escapeHtml(t.label)}: ${t.current_c}C</span>`
  );
  document.getElementById("disk-gpu-box").innerHTML =
    diskLines.join("") + gpuProcs.join("") + (temps.length ? `<div class="row-gap" style="margin-top:4px">${temps.join("")}</div>` : "");

  // Process table (track newly spawned PIDs for 8s highlight)
  const nowTs = Date.now();
  if (!state.seenPids) {
    state.seenPids = new Map();
    for (const p of procs.processes || []) state.seenPids.set(p.pid, nowTs - 10000);
  }
  const filter = (document.getElementById("proc-filter").value || "").toLowerCase();
  const rows = (procs.processes || []).filter((p) => {
    if (!filter) return true;
    return `${p.pid} ${p.name} ${p.user} ${p.cmdline}`.toLowerCase().includes(filter);
  });
  document.getElementById("proc-tbody").innerHTML = rows
    .map((p) => {
      if (!state.seenPids.has(p.pid)) state.seenPids.set(p.pid, nowTs);
      const isNewProc = nowTs - (state.seenPids.get(p.pid) || 0) < 8000;
      const flagHtml = (p.flags || []).length
        ? p.flags.map((f) => `<span class="badge badge-red">${escapeHtml(f)}</span>`).join(" ")
        : `<span class="muted">-</span>`;
      return `<tr class="${isNewProc ? "row-new" : ""}">
        <td class="num">${p.pid}</td>
        <td><b>${escapeHtml(p.name)}</b></td>
        <td>${escapeHtml(p.parent_name || "-")}</td>
        <td>${escapeHtml(p.user)}</td>
        <td class="num">${p.cpu_percent}%</td>
        <td class="num">${p.rss_mb} MB</td>
        <td class="num">${p.threads}</td>
        <td>${flagHtml}</td>
        <td class="wrap">${escapeHtml(p.cmdline)}</td>
      </tr>`;
    })
    .join("");
}

function renderDocker(data) {
  const dk = data.docker || {};
  const tbody = document.getElementById("docker-tbody");
  if (!dk.available) {
    tbody.innerHTML = `<tr><td colspan="9" class="muted">${escapeHtml(dk.error || "Docker unavailable")}</td></tr>`;
    return;
  }
  const containers = dk.containers || [];
  if (!containers.length) {
    tbody.innerHTML = `<tr><td colspan="9" class="muted">No containers found.</td></tr>`;
    return;
  }
  tbody.innerHTML = containers
    .map((c) => {
      const stBadge = c.state === "running" ? "badge-green" : "badge-amber";
      const flags = (c.security_flags || []).length
        ? c.security_flags.map((f) => `<span class="badge badge-red">${escapeHtml(f)}</span>`).join(" ") + " " + explainBtn(c.explanation)
        : `<span class="badge badge-green">isolated</span>`;
      return `<tr>
        <td>${escapeHtml(c.id)}</td>
        <td><b>${escapeHtml(c.name)}</b></td>
        <td>${escapeHtml(c.image)}</td>
        <td><span class="badge ${stBadge}">${escapeHtml(c.state)}</span></td>
        <td>${escapeHtml(c.cpu_percent)}</td>
        <td>${escapeHtml(c.mem_usage)}</td>
        <td>${escapeHtml(c.net_io)}</td>
        <td>${flags}</td>
        <td><button class="btn btn-sm btn-cyan" onclick="loadContainerLogs('${escapeHtml(c.id)}', '${escapeHtml(c.name)}')">Logs</button> <button class="btn btn-sm" onclick="scanContainerCves('${escapeHtml(c.image)}')">CVEs</button></td>
      </tr>`;
    })
    .join("");
}

window.loadContainerLogs = async function (cid, name) {
  document.getElementById("docker-log-title").textContent = `Container Logs: ${name} (${cid})`;
  const pre = document.getElementById("docker-logs-pre");
  pre.textContent = "Fetching logs...";
  try {
    const res = await apiFetch(`/api/docker/${encodeURIComponent(cid)}/logs?tail=120`);
    pre.textContent = res.logs || res.error || "(no log output)";
  } catch (e) {
    pre.textContent = `Error: ${e.message}`;
  }
};

async function loadJournal() {
  const unit = document.getElementById("journal-unit").value.trim();
  const pre = document.getElementById("journal-pre");
  try {
    const q = unit ? `?unit=${encodeURIComponent(unit)}` : "";
    const res = await apiFetch(`/api/logs/journal${q}`);
    if (!res.available) {
      pre.textContent = res.error || "journalctl unavailable";
      return;
    }
    pre.textContent = (res.entries || [])
      .map((e) => `[${e.unit}] ${e.message}`)
      .join("\n") || "(no entries)";
  } catch (e) {
    pre.textContent = `Error: ${e.message}`;
  }
}

function roleColor(role) {
  switch (role) {
    case "gateway":
      return "#f59e0b";
    case "host":
      return "#2ee59d";
    case "lan":
      return "#38bdf8";
    case "docker_bridge":
    case "container":
      return "#a78bfa";
    case "inbound":
      return "#fb923c";
    case "threat":
      return "#ef4444";
    case "app_egress":
    default:
      return "#7f91a8";
  }
}

function deviceTypeMeta(dt) {
  switch ((dt || "unknown").toLowerCase()) {
    case "router":
      return { tag: "ROUTER", cls: "badge-amber" };
    case "pc":
      return { tag: "PC", cls: "badge-green" };
    case "phone":
      return { tag: "PHONE", cls: "badge-cyan" };
    case "tv":
      return { tag: "TV", cls: "badge-purple" };
    case "iot":
      return { tag: "IoT", cls: "badge-amber" };
    case "printer":
      return { tag: "PRINTER", cls: "badge-cyan" };
    case "network":
      return { tag: "NET", cls: "badge-amber" };
    default:
      return { tag: "DEVICE", cls: "" };
  }
}

function isRandomVendor(vendor) {
  return (vendor || "").toLowerCase().includes("randomized mac");
}

// Linux neighbor states the backend treats as "live" (mirrors storage.py active_states).
const LIVE_NEIGH_STATES = new Set(["REACHABLE", "DELAY", "PROBE", "PERMANENT", ""]);
// Presence classes, from most to least alive. Every LAN device is exactly one of these.
const PRESENCE_CLASSES = {
  reachable: { label: "REACHABLE", color: "#2ee59d", badge: "badge-green" },
  active: { label: "ACTIVE", color: "#38bdf8", badge: "badge-cyan" },
  stale: { label: "STALE", color: "#f59e0b", badge: "badge-amber" },
  offline: { label: "OFFLINE", color: "#64748b", badge: "badge-offline" },
};
// [key, label, tooltip, dot color or null]
const LAN_PRESENCE_MODES = [
  ["all", "All", "Every device RADAR has recorded, colored by presence: green reachable, cyan active, amber stale, gray offline", null],
  ["online", "Online", "Everything except OFFLINE (reachable + active + stale)", null],
  ["active", "Active", "Live neighbor entry right now: REACHABLE, DELAY, PROBE or PERMANENT", PRESENCE_CLASSES.active.color],
  ["reachable", "Reachable", "Strictest: confirmed REACHABLE in the last few seconds", PRESENCE_CLASSES.reachable.color],
  ["stale", "Stale", "Known neighbor not confirmed lately (STALE, FAILED, INCOMPLETE…) — may be asleep or gone", PRESENCE_CLASSES.stale.color],
  ["offline", "Offline", "Seen before, but not in the latest sweep", PRESENCE_CLASSES.offline.color],
];
const POP_IN_MS = 12000;
const PRESENCE_LOG_MAX = 6;

function presenceClass(n) {
  const st = String(n.state || "").toUpperCase();
  if (st === "OFFLINE") return "offline";
  if (st === "REACHABLE") return "reachable";
  if (LIVE_NEIGH_STATES.has(st)) return "active";
  return "stale";
}

function passesPresence(n, mode) {
  if (n.role !== "lan") return true; // host, router and non-LAN layers are never presence-filtered
  const c = presenceClass(n);
  switch (mode) {
    case "online":
      return c !== "offline";
    case "active":
      return c === "reachable" || c === "active";
    case "reachable":
      return c === "reachable";
    case "stale":
      return c === "stale";
    case "offline":
      return c === "offline";
    default:
      return true;
  }
}

function lanDeviceType(n) {
  return n.role === "gateway" ? "router" : (n.device_type || "unknown").toLowerCase();
}

function presenceLabel(n) {
  const name = n.label && n.label !== n.ip ? ` (${n.label})` : "";
  return `${n.ip || n.id}${name}`;
}

// Diff LAN devices between live snapshots. With a presence filter picked, devices that
// enter/leave it are logged as join/leave; under "All" every presence change is logged.
// Either way the device gets a short pulse on the map.
function trackPresence(data) {
  if (!data?.topology || data === state.topo.presenceSeenData) return;
  state.topo.presenceSeenData = data;
  const mode = state.topo.presence;
  const ids = new Set();
  const cls = new Map();
  const labels = new Map();
  const types = new Map();
  for (const n of data.topology.nodes || []) {
    if (n.role !== "lan") continue;
    labels.set(n.id, presenceLabel(n));
    types.set(n.id, lanDeviceType(n));
    cls.set(n.id, presenceClass(n));
    if (passesPresence(n, mode)) ids.add(n.id);
  }
  const prev = state.topo.presenceBaseline;
  state.topo.presenceBaseline = { mode, ids, cls, labels, types };
  if (!prev || prev.mode !== mode) return; // first snapshot or filter just changed: no events

  const now = Date.now();
  const log = state.topo.presenceLog;
  const evt = (kind, id, extra = {}) =>
    log.unshift({ ts: now, kind, id, label: labels.get(id) || prev.labels.get(id) || id, dtype: types.get(id) || prev.types.get(id) || "unknown", ...extra });

  if (mode === "all") {
    for (const [id, c] of cls) {
      const before = prev.cls.get(id);
      if (!before || before === c) continue;
      state.topo.popIn.set(id, now);
      evt("change", id, { from: before, to: c });
    }
  } else {
    for (const id of ids) {
      if (prev.ids.has(id)) continue;
      state.topo.popIn.set(id, now);
      evt("join", id, { to: cls.get(id) });
    }
    for (const id of prev.ids) {
      if (ids.has(id)) continue;
      state.topo.popIn.delete(id);
      evt("leave", id, { to: cls.get(id) });
    }
  }
  if (log.length > 50) log.length = 50;
  for (const [id, ts] of state.topo.popIn) if (now - ts > POP_IN_MS) state.topo.popIn.delete(id);
}

function setPresenceMode(mode) {
  if (state.topo.presence === mode) return;
  state.topo.presence = mode;
  localStorage.setItem("radar_presence", mode);
  state.topo.presenceBaseline = null;
  state.topo.presenceSeenData = null;
  state.topo.presenceLog = [];
  state.topo.popIn.clear();
  if (state.latest) renderNetwork(state.latest);
}

function presenceTag(c) {
  const meta = PRESENCE_CLASSES[c];
  return meta ? `<b style="color:${meta.color}">${meta.label}</b>` : "";
}

function renderPresenceBar(topology) {
  const bar = document.getElementById("presence-filter-bar");
  if (!bar) return;
  const lans = (topology?.nodes || []).filter((n) => n.role === "lan");
  bar.innerHTML = LAN_PRESENCE_MODES.map(([key, text, tip, dot]) => {
    const count = lans.filter((n) => passesPresence(n, key)).length;
    const active = state.topo.presence === key ? "active" : "";
    const dotHtml = dot ? `<span class="presence-dot" style="background:${dot}"></span>` : "";
    return `<button type="button" class="filter-pill presence-pill ${active}" data-presence="${key}" title="${escapeHtml(tip)}">${dotHtml}${escapeHtml(text)} (${count})</button>`;
  }).join("");
  bar.querySelectorAll("[data-presence]").forEach((btn) =>
    btn.addEventListener("click", () => setPresenceMode(btn.getAttribute("data-presence")))
  );

  const logEl = document.getElementById("presence-log");
  if (!logEl) return;
  const log = state.topo.presenceLog.slice(0, PRESENCE_LOG_MAX);
  if (!log.length) {
    logEl.innerHTML =
      state.topo.presence === "all"
        ? `<span class="muted">Watching for presence changes&hellip;</span>`
        : `<span class="muted">Watching for devices joining or leaving&hellip;</span>`;
    return;
  }
  logEl.innerHTML = log
    .map((e) => {
      const when = `<span class="muted">${fmtAge(e.ts / 1000)}</span>`;
      const title = escapeHtml(new Date(e.ts).toLocaleTimeString());
      if (e.kind === "change") {
        return `<span class="presence-evt" title="${title}">&#8645; ${escapeHtml(e.label)} ${presenceTag(e.from)}&rarr;${presenceTag(e.to)} ${when}</span>`;
      }
      return e.kind === "join"
        ? `<span class="presence-evt presence-join" title="${title}">&#9650; ${escapeHtml(e.label)} ${when}</span>`
        : `<span class="presence-evt presence-leave" title="${title}">&#9660; ${escapeHtml(e.label)} ${presenceTag(e.to)} ${when}</span>`;
    })
    .join("");
}

function getVisibleTopology(topology) {
  const allNodes = topology?.nodes || [];
  const allLinks = topology?.links || [];
  const { groupOutboundByApp, layers } = state.topo;
  const presence = state.topo.presence;
  const hideRandom = Boolean(document.getElementById("chk-hide-random")?.checked);

  const visibleNodes = allNodes.filter((n) => {
    if (n.role === "host") return true;
    if ((n.role === "gateway" || n.role === "lan") && !layers.lan) return false;
    if (n.role === "lan") {
      if (!passesPresence(n, presence)) return false;
      if (hideRandom && isRandomVendor(n.vendor)) return false;
    }
    if ((n.role === "docker_bridge" || n.role === "container") && !layers.docker) return false;
    if ((n.role === "app_egress" || n.role === "external") && !layers.outbound) return false;
    if ((n.role === "inbound" || n.role === "threat") && !layers.inbound) return false;
    if (groupOutboundByApp && n.role === "external") return false;
    if (!groupOutboundByApp && n.role === "app_egress") return false;
    return true;
  });
  const visibleIds = new Set(visibleNodes.map((n) => n.id));
  const visibleLinks = allLinks.filter((lk) => visibleIds.has(lk.source) && visibleIds.has(lk.target));
  return { nodes: visibleNodes, links: visibleLinks };
}

function layoutTopology3D(nodes) {
  const pos3d = new Map();
  const gateways = nodes.filter((n) => n.role === "gateway");
  const hosts = nodes.filter((n) => n.role === "host");
  const lans = nodes.filter((n) => n.role === "lan");
  const bridges = nodes.filter((n) => n.role === "docker_bridge");
  const ctrs = nodes.filter((n) => n.role === "container");
  const inbound = nodes.filter((n) => n.role === "inbound" || n.role === "threat");
  const outbound = nodes.filter((n) => n.role === "app_egress" || n.role === "external");

  // Center core: THIS MACHINE (YOU)
  hosts.forEach((n, idx) => pos3d.set(n.id, { x: idx * 30, y: 8, z: 0 }));

  // Upper tier: ROUTER / GATEWAY + Concentric 3D LAN Orbit Rings (shows ALL discovered devices)
  gateways.forEach((n, i) => {
    const spread = gateways.length > 1 ? (i - (gateways.length - 1) / 2) * 140 : 0;
    pos3d.set(n.id, { x: spread, y: -135, z: 0 });
  });

  let idx = 0;
  let ringIdx = 0;
  while (idx < lans.length) {
    const capacity = 12 + ringIdx * 6;
    const slice = lans.slice(idx, idx + capacity);
    const radius = 195 + ringIdx * 95;
    const yBase = -135 - ringIdx * 26;
    slice.forEach((n, j) => {
      const angle = (j / Math.max(1, slice.length)) * Math.PI * 2 - Math.PI / 2 + ringIdx * 0.25;
      pos3d.set(n.id, {
        x: Math.cos(angle) * radius,
        y: yBase + (j % 2 === 0 ? -10 : 12),
        z: Math.sin(angle) * radius,
      });
    });
    idx += slice.length;
    ringIdx += 1;
  }

  // Lower-left orbit: Docker bridges & running containers
  bridges.forEach((n, i) => {
    const a = -Math.PI * 0.75 + i * 0.5;
    pos3d.set(n.id, { x: -165 + Math.cos(a) * 55, y: 115, z: Math.sin(a) * 70 });
  });
  ctrs.forEach((n, i) => {
    const a = (i / Math.max(1, ctrs.length)) * Math.PI * 2;
    const r = ctrs.length > 1 ? 85 : 0;
    pos3d.set(n.id, { x: -215 + Math.cos(a) * r, y: 155, z: Math.sin(a) * r });
  });

  // Lower-right / equatorial orbit: Outbound Apps & Inbound/Threats
  outbound.forEach((n, i) => {
    const total = outbound.length;
    const a = (i / Math.max(1, total)) * Math.PI * 1.4 - Math.PI * 0.55;
    const r = total > 6 ? 195 : 145;
    pos3d.set(n.id, {
      x: 195 + Math.cos(a) * r,
      y: 120 + (i % 2) * 26,
      z: Math.sin(a) * r,
    });
  });

  inbound.forEach((n, i) => {
    const a = (i / Math.max(1, inbound.length)) * Math.PI - Math.PI * 0.5;
    pos3d.set(n.id, { x: 215 + Math.cos(a) * 90, y: 20, z: 95 + Math.sin(a) * 90 });
  });

  // Apply user-dragged / pinned 3D offsets
  for (const [id, off] of state.topo.pinnedOffsets.entries()) {
    const base = pos3d.get(id);
    if (base && off) {
      pos3d.set(id, { x: base.x + off.dx, y: base.y + off.dy, z: base.z + off.dz });
    }
  }

  return pos3d;
}

function project3DPoint(pt) {
  const { yaw, pitch, zoom, panX, panY } = state.topo;
  const cosY = Math.cos(yaw);
  const sinY = Math.sin(yaw);
  const cosX = Math.cos(pitch);
  const sinX = Math.sin(pitch);

  const x1 = pt.x * cosY - pt.z * sinY;
  const z1 = pt.x * sinY + pt.z * cosY;
  const y2 = pt.y * cosX - z1 * sinX;
  const z2 = pt.y * sinX + z1 * cosX;

  const fov = 780;
  const depth = Math.max(180, fov + z2);
  const persp = fov / depth;
  const scale = persp * zoom;
  return {
    x: 490 + panX + x1 * scale,
    y: 252 + panY + y2 * scale,
    z: z2,
    scale,
    opacity: Math.max(0.55, Math.min(1.0, 0.85 - z2 / 900)),
  };
}

function build3DRingPath(radius, yPlane, segments = 40) {
  let d = "";
  for (let i = 0; i <= segments; i++) {
    const a = (i / segments) * Math.PI * 2;
    const p = project3DPoint({ x: Math.cos(a) * radius, y: yPlane, z: Math.sin(a) * radius });
    d += `${i === 0 ? "M" : "L"}${p.x.toFixed(1)},${p.y.toFixed(1)} `;
  }
  return d + "Z";
}

function applyTopologyFocus(svg) {
  if (!svg) return;
  const focusId = state.topo.hoverNodeId || state.selectedNodeId;
  const linkEls = svg.querySelectorAll(".topo-link");
  const nodeEls = svg.querySelectorAll(".topo-node");
  if (!focusId) {
    linkEls.forEach((el) => el.classList.remove("dimmed"));
    nodeEls.forEach((el) => el.classList.remove("dimmed"));
    return;
  }
  const connected = new Set([focusId]);
  linkEls.forEach((el) => {
    const src = el.getAttribute("data-source");
    const tgt = el.getAttribute("data-target");
    const touches = src === focusId || tgt === focusId;
    el.classList.toggle("dimmed", !touches);
    if (touches) {
      if (src) connected.add(src);
      if (tgt) connected.add(tgt);
    }
  });
  nodeEls.forEach((el) => {
    const id = el.getAttribute("data-node-id");
    el.classList.toggle("dimmed", !connected.has(id));
  });
}

// renderNodeInspector() lives in device_lab.js (Device Lab inspector).

function renderTopology(topology, skipInspector = false) {
  const svg = document.getElementById("topology-svg");
  if (!svg) return;
  if (!skipInspector) {
    renderPresenceBar(topology);
  }
  const summary = topology?.summary || {};
  const { nodes, links } = getVisibleTopology(topology);

  const zoomEl = document.getElementById("zoom-readout");
  if (zoomEl) zoomEl.textContent = `${Math.round(state.topo.zoom * 100)}%`;

  const dtCounts = summary.device_types || {};
  const dtSummary = ["pc", "phone", "tv", "iot", "printer", "network"]
    .filter((k) => dtCounts[k])
    .map((k) => `${k.toUpperCase()}:${dtCounts[k]}`)
    .join(" ");

  document.getElementById("topo-summary").textContent =
    `Router/GW: ${summary.gateways ?? 0} | LAN: ${summary.lan_devices ?? 0}${dtSummary ? ` (${dtSummary})` : ""} | Docker: ${summary.docker_running ?? 0} | Apps: ${summary.outbound_apps ?? 0} | Inbound: ${summary.inbound_peers ?? 0}`;

  const pos3d = layoutTopology3D(nodes);
  const projected = new Map();
  for (const [id, pt] of pos3d.entries()) {
    projected.set(id, project3DPoint(pt));
  }

  const linkColor = {
    uplink: "#fd971f",
    lan: "#66d9ef",
    docker: "#ae81ff",
    app_outbound: "#66d9ef",
    socket: "#75715e",
    inbound: "#fd971f",
    threat: "#f92672",
  };

  const defsSvg = `
    <defs>
      <marker id="arrow-out" viewBox="0 0 10 10" refX="22" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
        <path d="M 0 1 L 10 5 L 0 9 z" fill="#66d9ef" fill-opacity="0.85" />
      </marker>
      <marker id="arrow-threat" viewBox="0 0 10 10" refX="22" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
        <path d="M 0 1 L 10 5 L 0 9 z" fill="#f92672" />
      </marker>
      <marker id="arrow-in" viewBox="0 0 10 10" refX="26" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
        <path d="M 0 1 L 10 5 L 0 9 z" fill="#fd971f" />
      </marker>
    </defs>
  `;

  // Subtle 3D orbital guide rings + radar sweep around core
  const lanCount = nodes.filter((n) => n.role === "lan").length;
  const ringLanInner = state.topo.layers.lan
    ? `<path d="${build3DRingPath(195, -135)}" fill="none" stroke="#3b3c35" stroke-width="1" stroke-dasharray="4 5" />`
    : "";
  const ringLanOuter = state.topo.layers.lan && lanCount > 12
    ? `<path d="${build3DRingPath(290, -161)}" fill="none" stroke="#31322c" stroke-width="1" stroke-dasharray="3 6" />`
    : "";
  const ringCore = `<path d="${build3DRingPath(130, 8)}" fill="none" stroke="#39442a" stroke-width="1" stroke-dasharray="3 6" />`;
  const hostP = projected.get(nodes.find((n) => n.role === "host")?.id);
  const sweepSvg = hostP
    ? `<g class="topo-radar-sweep" opacity="0.28"><circle cx="${hostP.x.toFixed(1)}" cy="${hostP.y.toFixed(1)}" r="${(48 * Math.max(0.6, hostP.scale)).toFixed(1)}" fill="none" stroke="#a6e22e" stroke-width="1" stroke-dasharray="18 42" /></g>`
    : "";
  const ringsSvg = `<g class="topo-rings">${ringLanInner}${ringLanOuter}${ringCore}${sweepSvg}</g>`;

  const linksSvg = links
    .map((lk) => {
      const a = projected.get(lk.source);
      const b = projected.get(lk.target);
      if (!a || !b) return "";
      const stroke = linkColor[lk.kind] || "#49483e";
      const isFlow = lk.kind === "uplink" || lk.kind === "app_outbound" || lk.kind === "inbound" || lk.kind === "threat";
      const dash = !isFlow && lk.kind === "socket" ? `stroke-dasharray="4 3"` : "";
      const flowCls = isFlow ? `class="topo-link-flow ${lk.kind === "inbound" ? "inbound" : ""}"` : "";
      const marker =
        lk.kind === "app_outbound" || lk.kind === "socket"
          ? `marker-end="url(#arrow-out)"`
          : lk.kind === "inbound"
          ? `marker-end="url(#arrow-in)"`
          : lk.kind === "threat"
          ? `marker-end="url(#arrow-threat)"`
          : "";
      const avgOp = Math.min(a.opacity, b.opacity) * 0.78;
      const mx = (a.x + b.x) / 2;
      const my = (a.y + b.y) / 2;
      const showLbl = lk.label && (lk.kind === "uplink" || state.topo.zoom >= 1.25);
      const lbl = showLbl
        ? `<text x="${mx}" y="${my - 4}" fill="#8f9082" font-size="${Math.max(8, 8.5 * Math.min(1.2, (a.scale + b.scale) / 2))}" text-anchor="middle" font-family="monospace">${escapeHtml(lk.label)}</text>`
        : "";
      return `<g class="topo-link" data-source="${escapeHtml(lk.source)}" data-target="${escapeHtml(lk.target)}"><line x1="${a.x.toFixed(1)}" y1="${a.y.toFixed(1)}" x2="${b.x.toFixed(1)}" y2="${b.y.toFixed(1)}" stroke="${stroke}" stroke-width="${lk.kind === "uplink" ? 2.1 : 1.3}" stroke-opacity="${avgOp.toFixed(2)}" ${dash} ${flowCls} ${marker} />${lbl}</g>`;
    })
    .join("");

  // Painter's algorithm depth sort (back-to-front by projected Z)
  const sortedNodes = [...nodes].sort((a, b) => (projected.get(b.id)?.z ?? 0) - (projected.get(a.id)?.z ?? 0));
  const showLabels = state.topo.showLabels;
  const showMyLabel = state.topo.showMyLabel;
  const showDetail = state.topo.showSublabels || state.topo.zoom >= 1.25;

  const nodesSvg = sortedNodes
    .map((n) => {
      const p = projected.get(n.id);
      if (!p) return "";
      const s = Math.max(0.5, Math.min(2.2, p.scale));
      const color = roleColor(n.role);
      const selected = state.selectedNodeId === n.id ? "selected" : "";
      const portCount = (n.ports || []).length;
      const op = n.id === state.selectedNodeId ? 1.0 : p.opacity;

      // Compact, unobtrusive node for THIS MACHINE (YOU)
      if (n.role === "host") {
        const hostTextOn = showLabels && showMyLabel;
        const r = 14 * s;
        const lbl = hostTextOn
          ? `<text class="topo-label" x="${p.x.toFixed(1)}" y="${(p.y + r + 11 * s).toFixed(1)}" fill="#a6e22e" font-size="${(9.5 * s).toFixed(1)}" font-weight="700" text-anchor="middle" font-family="monospace">YOU &middot; ${escapeHtml((n.label || "").slice(0, 14))}</text>`
          : "";
        return `<g class="topo-node ${selected}" data-node-id="${escapeHtml(n.id)}" opacity="${op.toFixed(2)}">
          <title>${escapeHtml(`THIS MACHINE (YOU): ${n.label} (${n.ip}) · ${n.listening_count ?? 0} listening ports`)}</title>
          <circle class="node-ring" cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="${(r + 10).toFixed(1)}" fill="transparent" />
          <circle cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="${r.toFixed(1)}" fill="#1e1f1c" stroke="#a6e22e" stroke-width="2.2" />
          <circle cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="${(r * 0.42).toFixed(1)}" fill="#a6e22e" fill-opacity="0.7" />
          ${lbl}
        </g>`;
      }

      // Compact, unobtrusive diamond node for ROUTER / GATEWAY
      if (n.role === "gateway") {
        const r = 13 * s;
        const pts = `${p.x.toFixed(1)},${(p.y - r).toFixed(1)} ${(p.x + r).toFixed(1)},${p.y.toFixed(1)} ${p.x.toFixed(1)},${(p.y + r).toFixed(1)} ${(p.x - r).toFixed(1)},${p.y.toFixed(1)}`;
        const lbl = showLabels
          ? `<text class="topo-label" x="${p.x.toFixed(1)}" y="${(p.y + r + 11 * s).toFixed(1)}" fill="#fd971f" font-size="${(9 * s).toFixed(1)}" font-weight="700" text-anchor="middle" font-family="monospace">GW &middot; ${escapeHtml(n.ip)}</text>`
          : "";
        return `<g class="topo-node ${selected}" data-node-id="${escapeHtml(n.id)}" opacity="${op.toFixed(2)}">
          <title>${escapeHtml(`ROUTER / GATEWAY: ${n.ip} (${n.iface || "uplink"})`)}</title>
          <circle class="node-ring" cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="${(r + 10).toFixed(1)}" fill="transparent" />
          <polygon points="${pts}" fill="#27241a" stroke="#fd971f" stroke-width="2.1" />
          <circle cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="${(r * 0.3).toFixed(1)}" fill="#fd971f" />
          ${lbl}
        </g>`;
      }

      // Compact, unobtrusive dot node for Outbound App (chrome, firefox, etc.)
      if (n.role === "app_egress") {
        const r = 12 * s;
        const peerBadge = n.peer_count
          ? `<g transform="translate(${(p.x + r - 2).toFixed(1)}, ${(p.y - r + 2).toFixed(1)})"><circle r="${(7 * s).toFixed(1)}" fill="#0b0f14" stroke="#38bdf8" stroke-width="1.2"/><text y="${(2.8 * s).toFixed(1)}" fill="#38bdf8" font-size="${(8 * s).toFixed(1)}" text-anchor="middle" font-family="monospace">${n.peer_count}</text></g>`
          : "";
        const lbl = showLabels
          ? `<text class="topo-label" x="${p.x.toFixed(1)}" y="${(p.y + r + 11 * s).toFixed(1)}" fill="#e2e8f0" font-size="${(9.5 * s).toFixed(1)}" font-weight="600" text-anchor="middle" font-family="monospace">${escapeHtml((n.label || "").slice(0, 16))}</text>`
          : "";
        const wantsAppSub = showLabels && (showDetail || n.id === state.selectedNodeId);
        const subLbl = wantsAppSub
          ? `<text class="topo-label" x="${p.x.toFixed(1)}" y="${(p.y + r + 21 * s).toFixed(1)}" fill="#38bdf8" font-size="${(8 * s).toFixed(1)}" text-anchor="middle" font-family="monospace">OUT &rarr; ${n.peer_count} IP(s)</text>`
          : "";
        return `<g class="topo-node ${selected}" data-node-id="${escapeHtml(n.id)}" opacity="${op.toFixed(2)}">
          <title>${escapeHtml(`${n.label} -> ${n.peer_count} remote IP(s)`)}</title>
          <circle class="node-ring" cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="${(r + 10).toFixed(1)}" fill="transparent" />
          <circle cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="${r.toFixed(1)}" fill="#0f1824" stroke="#38bdf8" stroke-width="2" />
          <circle cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="${Math.max(3, r - 6).toFixed(1)}" fill="#38bdf8" fill-opacity="0.35" />
          ${peerBadge}
          ${lbl}
          ${subLbl}
        </g>`;
      }

      const r = 13 * s;
      const pCls = n.role === "lan" ? presenceClass(n) : null;
      const nodeColor = pCls ? PRESENCE_CLASSES[pCls].color : color;
      const nodeOp = pCls === "offline" && n.id !== state.selectedNodeId ? op * 0.6 : op;
      const typeTag =
        n.role === "lan" && n.device_type && n.device_type !== "unknown"
          ? `[${deviceTypeMeta(n.device_type).tag}] `
          : "";
      const shortLabel = (typeTag + (n.label || n.ip || "")).slice(0, 18);
      const wantsSub =
        showLabels && (showDetail || n.id === state.selectedNodeId || n.role === "inbound" || n.role === "threat");
      const sub = wantsSub
        ? n.role === "inbound"
          ? "INBOUND -> YOU"
          : n.role === "threat"
          ? `FLAGGED (${n.threat_status || "anomaly"})`
          : n.ip && n.ip !== n.label
          ? n.ip
          : (n.vendor || "").slice(0, 16)
        : "";
      const badge = portCount
        ? `<g transform="translate(${(p.x + r - 2).toFixed(1)}, ${(p.y - r + 2).toFixed(1)})"><circle r="${7.5 * s}" fill="#0b0f14" stroke="${nodeColor}" stroke-width="1.2"/><text y="${3 * s}" fill="${nodeColor}" font-size="${8.5 * s}" text-anchor="middle" font-family="monospace">${portCount}</text></g>`
        : "";
      const popTs = n.role === "lan" ? state.topo.popIn.get(n.id) : null;
      const popping = popTs && Date.now() - popTs <= POP_IN_MS;
      const popRing = popping
        ? `<circle class="pop-in-ring" cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="${(r + 7).toFixed(1)}" fill="none" stroke="${nodeColor}" stroke-width="2.2" />`
        : "";
      return `<g class="topo-node ${selected} ${popping ? "pop-in" : ""}" data-node-id="${escapeHtml(n.id)}" opacity="${nodeOp.toFixed(2)}">
        ${popRing}
        <title>${escapeHtml(`${popping ? "JUST CHANGED: " : ""}${typeTag}${n.label || n.ip}${n.ip ? ` (${n.ip})` : ""}${n.vendor ? ` — ${n.vendor}` : ""}${pCls ? ` · ${PRESENCE_CLASSES[pCls].label}${n.state && n.state.toUpperCase() !== PRESENCE_CLASSES[pCls].label ? ` (${n.state})` : ""}` : ""}`)}</title>
        <circle class="node-ring" cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="${(r + 4).toFixed(1)}" fill="transparent" />
        <circle cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="${r.toFixed(1)}" fill="#0e1621" stroke="${nodeColor}" stroke-width="2" />
        <circle cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="${Math.max(3, r - 6).toFixed(1)}" fill="${nodeColor}" fill-opacity="0.28" />
        ${badge}
        ${showLabels ? `<text class="topo-label" x="${p.x.toFixed(1)}" y="${(p.y + r + 11 * s).toFixed(1)}" fill="#dce6f2" font-size="${(9.5 * s).toFixed(1)}" font-weight="600" text-anchor="middle" font-family="monospace">${escapeHtml(shortLabel)}</text>` : ""}
        ${sub ? `<text class="topo-label" x="${p.x.toFixed(1)}" y="${(p.y + r + 21 * s).toFixed(1)}" fill="${n.role === "threat" ? "#ef4444" : "#7f91a8"}" font-size="${(8 * s).toFixed(1)}" text-anchor="middle" font-family="monospace">${escapeHtml(sub)}</text>` : ""}
      </g>`;
    })
    .join("");

  svg.innerHTML = defsSvg + ringsSvg + linksSvg + nodesSvg;
  applyTopologyFocus(svg);
  if (!skipInspector) {
    renderNodeInspector(topology);
  }
}

function bindTopologyInteractions() {
  const svg = document.getElementById("topology-svg");
  if (!svg || svg.dataset.bound3d) return;
  svg.dataset.bound3d = "1";

  svg.addEventListener("contextmenu", (e) => e.preventDefault());

  const stopInertia = () => {
    if (state.topo.inertiaRaf) {
      cancelAnimationFrame(state.topo.inertiaRaf);
      state.topo.inertiaRaf = null;
    }
    state.topo.velYaw = 0;
    state.topo.velPitch = 0;
  };

  const startInertia = () => {
    const step = () => {
      if (state.topo.dragging) return;
      state.topo.velYaw *= 0.9;
      state.topo.velPitch *= 0.9;
      if (Math.abs(state.topo.velYaw) < 0.0004 && Math.abs(state.topo.velPitch) < 0.0004) {
        state.topo.inertiaRaf = null;
        return;
      }
      state.topo.yaw += state.topo.velYaw;
      state.topo.pitch = Math.max(-1.35, Math.min(1.35, state.topo.pitch + state.topo.velPitch));
      if (state.latest?.topology) renderTopology(state.latest.topology, true);
      state.topo.inertiaRaf = requestAnimationFrame(step);
    };
    state.topo.inertiaRaf = requestAnimationFrame(step);
  };

  // Convert screen-space drag (dx, dy) into 3D world-space delta so pulling a node follows the cursor
  const unprojectDelta = (dxScreen, dyScreen, nodeScale) => {
    const rect = svg.getBoundingClientRect();
    const vbW = 980;
    const vbH = 504;
    const svgDx = dxScreen * (vbW / Math.max(1, rect.width));
    const svgDy = dyScreen * (vbH / Math.max(1, rect.height));
    const invS = 1 / Math.max(0.25, nodeScale || state.topo.zoom);
    const vx = svgDx * invS;
    const vy = svgDy * invS;

    const { yaw, pitch } = state.topo;
    const cosY = Math.cos(yaw);
    const sinY = Math.sin(yaw);
    const cosX = Math.cos(pitch);
    const sinX = Math.sin(pitch);

    // Inverse of pitch (around X), then inverse of yaw (around Y) with vz = 0
    const y1 = vy * cosX;
    const z1 = -vy * sinX;
    return {
      dx: vx * cosY + z1 * sinY,
      dy: y1,
      dz: -vx * sinY + z1 * cosY,
    };
  };

  svg.addEventListener("pointerover", (e) => {
    if (state.topo.dragging) return;
    const nodeId = e.target.closest?.(".topo-node")?.getAttribute("data-node-id") || null;
    if (nodeId !== state.topo.hoverNodeId) {
      state.topo.hoverNodeId = nodeId;
      applyTopologyFocus(svg);
    }
  });
  svg.addEventListener("pointerleave", () => {
    if (state.topo.hoverNodeId) {
      state.topo.hoverNodeId = null;
      applyTopologyFocus(svg);
    }
  });

  const activePointers = new Map();
  let lastPinchDist = null;
  const pinchDist = () => {
    const pts = Array.from(activePointers.values());
    if (pts.length < 2) return 0;
    return Math.hypot(pts[0].x - pts[1].x, pts[0].y - pts[1].y);
  };

  svg.addEventListener("pointerdown", (e) => {
    stopInertia();
    activePointers.set(e.pointerId, { x: e.clientX, y: e.clientY });
    if (activePointers.size === 2) {
      state.topo.dragging = true;
      state.topo.moved = true;
      state.topo.dragMode = "pinch";
      state.topo.dragNodeId = null;
      lastPinchDist = pinchDist();
      try { svg.setPointerCapture(e.pointerId); } catch {}
      return;
    }
    const hitNodeId = e.target.closest(".topo-node")?.getAttribute("data-node-id") || null;
    state.topo.downNodeId = hitNodeId;
    state.topo.dragging = true;
    state.topo.moved = false;
    if (hitNodeId && e.button === 0 && !e.shiftKey) {
      state.topo.dragMode = "node";
      state.topo.dragNodeId = hitNodeId;
    } else {
      state.topo.dragMode = e.shiftKey || e.button === 2 ? "pan" : "rotate";
      state.topo.dragNodeId = null;
    }
    state.topo.lastX = e.clientX;
    state.topo.lastY = e.clientY;
    svg.setPointerCapture(e.pointerId);
  });

  svg.addEventListener("pointermove", (e) => {
    if (activePointers.has(e.pointerId)) {
      activePointers.set(e.pointerId, { x: e.clientX, y: e.clientY });
    }
    if (activePointers.size === 2 && state.topo.dragMode === "pinch") {
      const dist = pinchDist();
      if (lastPinchDist && dist > 0) {
        state.topo.zoom = Math.max(0.35, Math.min(3.5, state.topo.zoom * (dist / lastPinchDist)));
        lastPinchDist = dist;
        if (state.latest?.topology) renderTopology(state.latest.topology, true);
      }
      return;
    }
    if (!state.topo.dragging) return;
    const dx = e.clientX - state.topo.lastX;
    const dy = e.clientY - state.topo.lastY;
    if (Math.abs(dx) > 2 || Math.abs(dy) > 2) state.topo.moved = true;
    state.topo.lastX = e.clientX;
    state.topo.lastY = e.clientY;

    if (state.topo.dragMode === "node" && state.topo.dragNodeId) {
      const curOff = state.topo.pinnedOffsets.get(state.topo.dragNodeId) || { dx: 0, dy: 0, dz: 0 };
      const d3 = unprojectDelta(dx, dy, state.topo.zoom);
      state.topo.pinnedOffsets.set(state.topo.dragNodeId, {
        dx: curOff.dx + d3.dx,
        dy: curOff.dy + d3.dy,
        dz: curOff.dz + d3.dz,
      });
    } else if (state.topo.dragMode === "pan") {
      state.topo.panX += dx;
      state.topo.panY += dy;
    } else {
      const dYaw = dx * 0.007;
      const dPitch = -dy * 0.006; // natural grab-and-tilt direction
      state.topo.yaw += dYaw;
      state.topo.pitch = Math.max(-1.35, Math.min(1.35, state.topo.pitch + dPitch));
      state.topo.velYaw = dYaw * 0.65;
      state.topo.velPitch = dPitch * 0.65;
    }
    if (state.latest?.topology) renderTopology(state.latest.topology, true);
  });

  const handlePointerEnd = (e) => {
    activePointers.delete(e.pointerId);
    if (activePointers.size < 2) lastPinchDist = null;
    if (activePointers.size > 0 && state.topo.dragMode === "pinch") {
      const rem = Array.from(activePointers.values())[0];
      state.topo.dragMode = "rotate";
      state.topo.lastX = rem.x;
      state.topo.lastY = rem.y;
      return;
    }
    const wasMoved = state.topo.moved;
    const mode = state.topo.dragMode;
    state.topo.dragging = false;
    state.topo.dragNodeId = null;
    try {
      svg.releasePointerCapture(e.pointerId);
    } catch {}
    if (!wasMoved) {
      const nodeId = state.topo.downNodeId || e.target.closest?.(".topo-node")?.getAttribute("data-node-id");
      state.topo.downNodeId = null;
      if (nodeId) labSelectNode(nodeId, false);
    } else {
      if (mode === "rotate") startInertia();
      if (state.latest?.topology) renderTopology(state.latest.topology);
    }
  };
  svg.addEventListener("pointerup", handlePointerEnd);
  svg.addEventListener("pointercancel", handlePointerEnd);

  svg.addEventListener("dblclick", (e) => {
    const hitNodeId = e.target.closest?.(".topo-node")?.getAttribute("data-node-id");
    if (hitNodeId) {
      state.topo.pinnedOffsets.delete(hitNodeId);
    } else {
      state.topo.yaw = -0.32;
      state.topo.pitch = 0.34;
      state.topo.zoom = 1.0;
      state.topo.panX = 0;
      state.topo.panY = 0;
      state.topo.pinnedOffsets.clear();
    }
    if (state.latest?.topology) renderTopology(state.latest.topology);
  });

  svg.addEventListener(
    "wheel",
    (e) => {
      e.preventDefault();
      const rect = svg.getBoundingClientRect();
      const mx = ((e.clientX - rect.left) / Math.max(1, rect.width)) * 980;
      const my = ((e.clientY - rect.top) / Math.max(1, rect.height)) * 504;
      const oldZoom = state.topo.zoom;
      const factor = e.deltaY < 0 ? 1.1 : 0.9;
      const newZoom = Math.max(0.45, Math.min(3.5, oldZoom * factor));
      const ratio = newZoom / oldZoom;
      state.topo.panX = mx - 490 - (mx - 490 - state.topo.panX) * ratio;
      state.topo.panY = my - 252 - (my - 252 - state.topo.panY) * ratio;
      state.topo.zoom = newZoom;
      if (state.latest?.topology) renderTopology(state.latest.topology, true);
    },
    { passive: false }
  );
}

window.scanHostPorts = async function (ip) {
  if (!ip) return;
  state.scanningIp = ip;
  const statusEl = document.getElementById("net-scan-status");
  if (statusEl) statusEl.textContent = `Running nmap -sT -sV --top-ports 100 on ${ip}...`;
  if (state.latest?.topology) renderNodeInspector(state.latest.topology);
  try {
    const res = await apiFetch("/api/network/host-scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ip, top_ports: 100 }),
    });
    if (statusEl) {
      statusEl.textContent = res.ok
        ? `Nmap scan complete for ${ip}: ${res.ports?.length ?? 0} open port(s) (${res.raw_summary || "done"})`
        : `Nmap scan failed for ${ip}: ${res.error || "unknown error"}`;
    }
    showToast(res.ok ? `Nmap finished for ${ip}: ${res.ports?.length ?? 0} open port(s)` : `Nmap failed for ${ip}`, res.ok ? "ok" : "err");
    await refreshAll();
  } finally {
    state.scanningIp = null;
    if (state.latest?.topology) renderNodeInspector(state.latest.topology);
  }
};

window.quickProbeSingle = async function (ip) {
  if (!ip) return;
  const statusEl = document.getElementById("net-scan-status");
  if (statusEl) statusEl.textContent = `Running fast port/banner probe on ${ip}...`;
  const res = await apiFetch("/api/network/probe-live", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ips: [ip], limit: 1 }),
  });
  if (statusEl) statusEl.textContent = res.ok ? `Fast probe complete for ${ip}.` : `Probe failed for ${ip}.`;
  await refreshAll();
};

window.showNodeInfoModal = function (nodeId) {
  const node = state.topoNodesById.get(nodeId);
  if (!node) return;
  document.getElementById("explain-title").textContent = `Discovered Node Info: ${node.label || node.ip || node.id}`;
  const ports = node.ports || [];
  const portsHtml = ports.length
    ? `<ul class="explain-steps">${ports
        .map(
          (p) =>
            `<li><b>${p.port}/${escapeHtml(p.proto || "tcp")}</b> <span class="badge badge-green">${escapeHtml(p.state || "open")}</span> ${escapeHtml(p.service || "")} ${escapeHtml([p.product, p.version, p.extrainfo].filter(Boolean).join(" "))}</li>`
        )
        .join("")}</ul>`
    : `<p class="muted">No open ports scanned yet.</p>`;
  const peersHtml = (node.peers || []).length
    ? `<ul class="explain-steps">${node.peers.map((pr) => `<li><b>${escapeHtml(pr.ip)}</b> ${pr.hostname ? `(${escapeHtml(pr.hostname)})` : ""} &mdash; ports: ${escapeHtml((pr.ports || []).join(", "))}</li>`).join("")}</ul>`
    : "";
  const facts = [
    ["Role", node.display_tag || node.role || "-"],
    ["IP", node.ip || "-"],
    ["Hostname / Label", node.label || node.hostname || "-"],
    ["Device Type", node.device_type || "-"],
    ["MAC", node.mac || "-"],
    ["Vendor (OUI)", node.vendor || "-"],
    ["OS Guess", node.os_guess || "-"],
    ["UPnP / SSDP", node.ssdp_server || "-"],
    ["Interface", node.iface || "-"],
    ["State", node.state || "-"],
    ["IPv6", (node.ipv6_addrs || []).join(", ") || "-"],
    ["Threat Status", node.threat_status ? `${node.threat_status} (score ${node.threat_score ?? 0})` : "None"],
    ["Security Flags", (node.security_flags || []).join(", ") || "-"],
    ["Anomalies", (node.anomalies || []).join(", ") || "-"],
  ];
  const factsHtml = `<div class="topo-kv">${facts.map(([k, v]) => `<div class="k">${escapeHtml(k)}</div><div>${escapeHtml(v)}</div>`).join("")}</div>`;
  const scannableIp = node.ip && !String(node.ip).includes("/") ? node.ip : "";
  const btns = scannableIp
    ? `<div class="row-gap" style="margin-top:0.5rem;">
         <button class="btn btn-sm btn-cyan" onclick="scanHostPorts('${escapeHtml(scannableIp)}')">Run Nmap Scan</button>
         <button class="btn btn-sm" onclick="quickProbeSingle('${escapeHtml(scannableIp)}')">Fast Probe</button>
         <button class="btn btn-sm" onclick="inspectDeviceProfile('${escapeHtml(scannableIp)}')">Deep Profile</button>
       </div>`
    : "";
  document.getElementById("explain-body").innerHTML = `
    <div class="explain-meta">
      <span class="badge badge-cyan">${escapeHtml((node.display_tag || node.role || "NODE").toUpperCase())}</span>
      ${node.device_type ? `<span class="badge badge-purple">${escapeHtml(node.device_type.toUpperCase())}</span>` : ""}
      ${node.os_guess ? `<span class="badge badge-green">${escapeHtml(node.os_guess)}</span>` : ""}
    </div>
    <div class="explain-section"><h4>What RADAR Discovered</h4>${factsHtml}${btns}</div>
    <div class="explain-section"><h4>Open Ports &amp; Software (${ports.length})</h4>${portsHtml}</div>
    ${peersHtml ? `<div class="explain-section"><h4>Remote Peers (${node.peers.length})</h4>${peersHtml}</div>` : ""}
  `;
  document.getElementById("explain-modal").classList.remove("hidden");
};

function updateSelectedLanCount() {
  const el = document.getElementById("lan-selected-count");
  if (el) el.textContent = `${state.selectedLanIps.size} selected`;
}

window.toggleLanSelect = function (ip, checked) {
  if (!ip) return;
  if (checked) state.selectedLanIps.add(ip);
  else state.selectedLanIps.delete(ip);
  updateSelectedLanCount();
};

function jumpToProcess(procLabel) {
  if (!procLabel || procLabel === "-") return;
  const pidMatch = String(procLabel).match(/(\d{2,})/);
  const query = pidMatch ? pidMatch[1] : String(procLabel).split(/[\s(/]/)[0];
  document.querySelector('.tab[data-tab="system"]')?.click();
  const filterEl = document.getElementById("proc-filter");
  if (filterEl) {
    filterEl.value = query;
    if (state.latest) renderSystem(state.latest);
    filterEl.scrollIntoView({ behavior: "smooth", block: "center" });
  }
}
window.jumpToProcess = jumpToProcess;

function renderNetwork(data) {
  trackPresence(data);
  if (data.topology && !state.topo.dragging) {
    renderTopology(data.topology);
  }
  const lan = data.lan || {};
  const lanByIp = new Map();
  for (const d of lan.devices || []) {
    if (d.ip) lanByIp.set(d.ip, d);
  }

  state.topoNodesById = new Map();
  for (const n of data.topology?.nodes || []) {
    const merged = { ...(lanByIp.get(n.ip) || {}), ...n };
    state.topoNodesById.set(n.id, merged);
  }

  const visibleTopo = getVisibleTopology(data.topology || { nodes: [], links: [] });
  const roleFilter = document.getElementById("lan-role-filter")?.value || "all";
  const searchFilter = (document.getElementById("lan-filter")?.value || "").trim().toLowerCase();

  const rows = (visibleTopo.nodes || [])
    .map((n) => ({ ...(lanByIp.get(n.ip) || {}), ...n }))
    .filter((d) => {
      if (roleFilter === "lan" && !["lan", "gateway"].includes(d.role)) return false;
      if (roleFilter === "host" && d.role !== "host") return false;
      if (roleFilter === "docker" && !["docker_bridge", "container"].includes(d.role)) return false;
      if (roleFilter === "outbound" && !["app_egress", "external"].includes(d.role)) return false;
      if (roleFilter === "inbound" && !["inbound", "threat"].includes(d.role)) return false;
      if (searchFilter) {
        const hay = `${d.ip || ""} ${d.label || ""} ${d.hostname || ""} ${d.mac || ""} ${d.vendor || ""} ${d.device_type || ""} ${d.role || ""} ${d.iface || ""} ${d.os_guess || ""}`.toLowerCase();
        if (!hay.includes(searchFilter)) return false;
      }
      return true;
    });

  const nowSec = Date.now() / 1000;
  document.getElementById("lan-tbody").innerHTML = rows
    .map((d, idx) => {
      const gwTag = d.is_gateway || d.role === "gateway" ? ` <span class="badge badge-amber">GW</span>` : "";
      const youTag = d.role === "host" ? ` <span class="badge badge-green">YOU</span>` : "";
      const trustTag = d.trusted ? ` <span class="badge badge-green">TRUSTED</span>` : "";
      const isNew = d.first_seen && nowSec - d.first_seen <= 300;
      const newTag = isNew ? ` <span class="badge badge-cyan">NEW</span>` : "";
      const dt = (d.device_type || (d.role === "gateway" ? "router" : d.role === "lan" ? "unknown" : d.role || "unknown")).toLowerCase();
      const dm = ["lan", "gateway"].includes(d.role)
        ? deviceTypeMeta(dt)
        : { tag: (d.display_tag || d.role || "NODE").toUpperCase(), cls: d.role === "threat" || d.role === "inbound" ? "badge-red" : d.role === "container" || d.role === "docker_bridge" ? "badge-purple" : "badge-cyan" };
      const typeBadge = `<span class="badge ${dm.cls}">${escapeHtml(dm.tag)}</span>`;
      const hostName = d.label || d.hostname || "-";
      const vendor = d.vendor ? `<div class="muted" style="font-size:10.5px;">${escapeHtml(d.vendor)}</div>` : d.subtitle ? `<div class="muted" style="font-size:10.5px;">${escapeHtml(d.subtitle)}</div>` : "";
      const macText = d.mac ? escapeHtml(d.mac) : `<span class="muted">${d.role === "lan" ? "L3 only" : "-"}</span>`;
      const v6Count = (d.ipv6_addrs || []).length;
      const v6Hint = v6Count ? ` <span class="muted" style="font-size:10px;">(+${v6Count} v6)</span>` : "";
      const ports = d.ports || [];
      const alDev = typeof autolab !== "undefined" ? autolab.status?.devices?.[d.ip] : null;
      const alBadge = alDev
        ? alDev.state === "running"
          ? ` <span class="badge badge-cyan" title="Auto-Lab is scanning this device">LAB…</span>`
          : alDev.state === "done"
          ? ` <span class="badge badge-green" title="Auto-Lab finished — click to read results">LAB ✓</span>`
          : alDev.state === "offline"
          ? ` <span class="badge badge-amber" title="Didn't answer, port scans skipped">LAB ✗</span>`
          : ""
        : "";
      const portBadge = ports.length
        ? `<span class="badge badge-cyan">${ports.length} open</span>`
        : `<span class="muted">-</span>`;
      const stText = d.state || (d.role === "threat" ? "FLAGGED" : "ACTIVE");
      const stCls =
        d.role === "lan"
          ? PRESENCE_CLASSES[presenceClass(d)].badge
          : stText === "REACHABLE" || stText === "ACTIVE"
          ? "badge-green"
          : stText === "OFFLINE" || stText === "FLAGGED"
          ? "badge-red"
          : "badge-amber";
      const lastSeenTitle = d.last_seen ? `First: ${fmtTime(d.first_seen)} | Last: ${fmtTime(d.last_seen)}` : "";
      const scannableIp = d.ip && !String(d.ip).includes("/") && !String(d.ip).includes("*") ? d.ip : "";
      const chkHtml = scannableIp
        ? `<input type="checkbox" class="lan-select-chk" data-ip="${escapeHtml(scannableIp)}" ${state.selectedLanIps.has(scannableIp) ? "checked" : ""} onchange="toggleLanSelect('${escapeHtml(scannableIp)}', this.checked)" />`
        : `<input type="checkbox" disabled title="No single scannable IP" />`;
      const scanBtns = scannableIp
        ? `<button class="btn btn-sm btn-cyan" onclick="scanHostPorts('${escapeHtml(scannableIp)}')">Nmap</button>
           <div class="dropdown-wrap">
             <button class="btn btn-sm" onclick="toggleRowMenu('lan-menu-${idx}', event)">&ctdot;</button>
             <div class="dropdown-menu row-action-menu hidden" id="lan-menu-${idx}">
               <button class="dropdown-item" onclick="quickProbeSingle('${escapeHtml(scannableIp)}')">Fast Probe</button>
               <button class="dropdown-item" onclick="inspectDeviceProfile('${escapeHtml(scannableIp)}')">Deep Profile</button>
             </div>
           </div>`
        : "";
      const isSel = d.id === state.selectedNodeId;
      return `<tr class="lan-row ${isNew ? "row-new" : ""} ${isSel ? "row-selected" : ""}" onclick="selectNodeFromTable(event, '${escapeHtml(d.id)}')" title="Click to open in the Device Lab">
        <td>${chkHtml}</td>
        <td><b>${escapeHtml(d.ip || d.label || d.id)}</b>${gwTag}${youTag}${trustTag}${newTag}</td>
        <td>${typeBadge}</td>
        <td>${escapeHtml(hostName)}</td>
        <td>${macText}${v6Hint}${vendor}</td>
        <td>${escapeHtml(d.iface || "-")}</td>
        <td><span class="badge ${stCls}">${escapeHtml(stText)}</span></td>
        <td title="${escapeHtml(lastSeenTitle)}">${d.last_seen ? fmtAge(d.last_seen) : "-"}</td>
        <td class="row-gap">${portBadge}${alBadge} ${scanBtns} <button class="btn btn-sm btn-explain" onclick="labSelectNode('${escapeHtml(d.id)}', true)">Inspect</button></td>
      </tr>`;
    })
    .join("") || `<tr><td colspan="9" class="muted">No topology nodes or LAN devices match the active filter.</td></tr>`;
  updateSelectedLanCount();

  const sock = data.sockets || {};
  const connSummaryEl = document.getElementById("conn-summary");
  if (connSummaryEl) {
    const shown = (sock.connections || []).length;
    const total = sock.total_connections ?? shown;
    connSummaryEl.textContent =
      total > shown
        ? `Showing ${shown} of ${total} sockets — highlights unusual outbound C2/reverse-shell ports`
        : `Highlights unusual outbound C2/reverse-shell ports (${shown} active)`;
  }

  document.getElementById("listen-tbody").innerHTML = (sock.listening || [])
    .map((l) => {
      const exp = l.exposed_all_interfaces
        ? `<span class="badge badge-amber">ALL INTERFACES</span>`
        : `<span class="badge badge-green">LOCAL ONLY</span>`;
      const procHtml = l.process
        ? `<span class="link-proc" onclick="jumpToProcess('${escapeHtml(l.process)}')" title="Jump to process in System & GPU">${escapeHtml(l.process)}</span>`
        : "-";
      return `<tr>
        <td>${escapeHtml(l.proto)}</td>
        <td>${escapeHtml(l.local_ip)}</td>
        <td class="num"><b>${escapeHtml(l.local_port)}</b></td>
        <td>${procHtml}</td>
        <td>${exp}</td>
      </tr>`;
    })
    .join("");

  document.getElementById("conn-tbody").innerHTML = (sock.connections || [])
    .map((c) => {
      const dirBadge =
        c.direction === "inbound"
          ? `<span class="badge badge-amber">&larr; IN</span>`
          : `<span class="badge badge-cyan">OUT &rarr;</span>`;
      const flag = c.anomaly ? `<span class="badge badge-red">${escapeHtml(c.anomaly)}</span> ${explainBtn(c.explanation)}` : `<span class="muted">-</span>`;
      const peer = c.peer_ip || "";
      const canAct = peer && !["*", "0.0.0.0", "::", "127.0.0.1", "::1"].includes(peer);
      const actions = canAct
        ? `<button class="btn btn-sm btn-red" onclick="actorAction('${escapeHtml(peer)}','ban')">Ban</button>
           <button class="btn btn-sm" onclick="actorAction('${escapeHtml(peer)}','allowlist')">Allow</button>`
        : `<span class="muted">-</span>`;
      const procHtml = c.process
        ? `<span class="link-proc" onclick="jumpToProcess('${escapeHtml(c.process)}')" title="Jump to process in System & GPU">${escapeHtml(c.process)}</span>`
        : "-";
      return `<tr>
        <td>${dirBadge}</td>
        <td>${escapeHtml(c.proto)}</td>
        <td>${escapeHtml(c.state)}</td>
        <td>${escapeHtml(c.local)}</td>
        <td>${escapeHtml(c.peer_ip)}</td>
        <td class="num">${escapeHtml(c.peer_port)}</td>
        <td>${procHtml}</td>
        <td>${flag}</td>
        <td class="row-gap">${actions}</td>
      </tr>`;
    })
    .join("");
}

function statusBadge(st) {
  const map = {
    monitored: "badge-cyan",
    tarpitted: "badge-amber",
    jailed: "badge-purple",
    banned: "badge-red",
    allowlisted: "badge-green",
  };
  return `<span class="badge ${map[st] || ""}">${escapeHtml(st)}</span>`;
}

function renderThreats(threats, fullOverview = null) {
  if (!threats) return;
  const pol = fullOverview?.policy || threats.policy || {};
  const armed = Boolean(pol.firewall_armed ?? threats.firewall_armed);
  const autoEnf = Boolean(pol.auto_enforce ?? threats.auto_enforce);
  document.getElementById("chk-fw-armed").checked = armed;
  document.getElementById("chk-auto-enforce").checked = autoEnf;
  const bgChk = document.getElementById("chk-bg-scan");
  if (bgChk && pol.bg_scan_enabled !== undefined) bgChk.checked = Boolean(pol.bg_scan_enabled);
  const igChk = document.getElementById("chk-ignore-random-mac");
  if (igChk && pol.alert_ignore_random_mac !== undefined) igChk.checked = Boolean(pol.alert_ignore_random_mac);

  const whInp = document.getElementById("inp-webhook-url");
  if (whInp && document.activeElement !== whInp && pol.webhook_url !== undefined) whInp.value = pol.webhook_url || "";
  const lsInp = document.getElementById("inp-lease-source");
  if (lsInp && document.activeElement !== lsInp && pol.router_lease_source !== undefined) lsInp.value = pol.router_lease_source || "";
  const bgIntInp = document.getElementById("inp-bg-interval");
  if (bgIntInp && document.activeElement !== bgIntInp && pol.bg_scan_interval !== undefined) bgIntInp.value = pol.bg_scan_interval;

  const fwBadge = document.getElementById("fw-mode-badge");
  fwBadge.textContent = armed ? "FW: ARMED" : "FW: DRY-RUN";
  fwBadge.className = `badge ${armed ? "badge-red" : "badge-amber"}`;

  const actors = threats.actors || [];
  const alerts = (fullOverview && fullOverview.alerts) || threats.alerts || state.latest?.alerts || [];
  const unackedAlerts = alerts.filter((a) => !a.acked).length;
  const hostileCount = actors.filter((a) => ["tarpitted", "jailed", "banned"].includes(a.status)).length;
  document.getElementById("threat-badge").textContent = String(hostileCount + unackedAlerts);

  const alertsBody = document.getElementById("alerts-tbody");
  if (alertsBody) {
    alertsBody.innerHTML = alerts
      .map((al) => {
        const sevCls =
          al.severity === "critical" || al.severity === "high"
            ? "badge-red"
            : al.severity === "medium"
            ? "badge-amber"
            : "badge-cyan";
        const ackBtn = al.acked
          ? `<span class="muted">acked</span>`
          : `<button class="btn btn-sm" onclick="ackAlert(${al.id})">Ack</button>`;
        return `<tr style="${al.acked ? "opacity:0.55;" : ""}">
          <td>${fmtTime(al.ts)}</td>
          <td><span class="badge ${sevCls}">${escapeHtml(al.severity)}</span></td>
          <td>${escapeHtml(al.source)}</td>
          <td>${escapeHtml(al.category)}${learnerHint(al.explanation)}</td>
          <td><b>${escapeHtml(al.subject)}</b>${window.simBadge(String(al.subject).split(" ")[0])}</td>
          <td class="wrap">${escapeHtml(al.details)}</td>
          <td class="row-gap">${explainBtn(al.explanation)} ${ackBtn}</td>
        </tr>`;
      })
      .join("") || `<tr><td colspan="7" class="muted">No security or integrity alerts recorded.</td></tr>`;
  }

  document.getElementById("actors-tbody").innerHTML = actors
    .map((a, idx) => {
      const intel = a.intel && a.intel.network_name ? `${a.intel.network_name} (${a.intel.country || "?"})` : "Unenriched";
      return `<tr>
        <td><b>${escapeHtml(a.ip)}</b>${window.simBadge(a.ip)}</td>
        <td><b>${a.score}</b></td>
        <td>${statusBadge(a.status)}</td>
        <td>${a.event_count}</td>
        <td class="wrap">${(a.tags || []).map((t) => `<span class="badge">${escapeHtml(t)}</span>`).join(" ")}${learnerHint(a.explanation)}</td>
        <td class="wrap">${escapeHtml(intel)}</td>
        <td class="row-gap">
          <button class="btn btn-sm btn-cyan" onclick="openActorStoryline('${escapeHtml(a.ip)}')">Storyline</button>
          ${explainBtn(a.explanation)}
          <div class="dropdown-wrap">
            <button class="btn btn-sm" onclick="toggleRowMenu('actor-menu-${idx}', event)">&ctdot;</button>
            <div class="dropdown-menu row-action-menu hidden" id="actor-menu-${idx}">
              <button class="dropdown-item" onclick="actorAction('${escapeHtml(a.ip)}','tarpit')">Tarpit</button>
              <button class="dropdown-item" onclick="actorAction('${escapeHtml(a.ip)}','jail')">Jail</button>
              <button class="dropdown-item" onclick="actorAction('${escapeHtml(a.ip)}','ban')">Ban</button>
              <button class="dropdown-item" onclick="actorAction('${escapeHtml(a.ip)}','allowlist')">Allowlist</button>
              <button class="dropdown-item" onclick="actorAction('${escapeHtml(a.ip)}','monitor')">Reset</button>
              <button class="dropdown-item" onclick="enrichActor('${escapeHtml(a.ip)}')">RDAP Lookup</button>
              <button class="dropdown-item" onclick="openReport('${escapeHtml(a.ip)}')">Abuse Report</button>
            </div>
          </div>
        </td>
      </tr>`;
    })
    .join("") || `<tr><td colspan="7" class="muted">No flagged actors yet. Click "Simulate Attack Probe" or connect a website sensor.</td></tr>`;

  document.getElementById("events-tbody").innerHTML = (threats.events || [])
    .map(
      (ev) => `<tr>
        <td>${fmtTime(ev.ts)}</td>
        <td><b>${escapeHtml(ev.ip)}</b>${window.simBadge(ev.ip)}</td>
        <td>${escapeHtml(ev.site)}</td>
        <td><span class="badge badge-red">${escapeHtml(ev.category)}</span> ${explainBtn(ev.explanation, "?")}${learnerHint(ev.explanation)}</td>
        <td class="wrap">${escapeHtml(ev.method)} ${escapeHtml(ev.path)}</td>
        <td>+${ev.score_delta}</td>
      </tr>`
    )
    .join("");

  document.getElementById("hp-tbody").innerHTML = (threats.honeypot_logs || [])
    .map(
      (hp) => `<tr>
        <td>${fmtTime(hp.ts)}</td>
        <td><b>${escapeHtml(hp.ip)}</b>${window.simBadge(hp.ip)}</td>
        <td><span class="badge badge-purple">${escapeHtml(hp.lure_hit)}</span> ${explainBtn(hp.explanation, "?")}</td>
        <td class="wrap">${escapeHtml(hp.method)} ${escapeHtml(hp.path)}</td>
        <td class="wrap">${escapeHtml(hp.body_sample || "-")}</td>
      </tr>`
    )
    .join("");

  document.getElementById("sites-tbody").innerHTML = (threats.sites || [])
    .map(
      (s) => `<tr>
        <td><b>${escapeHtml(s.site_id)}</b></td>
        <td>${escapeHtml(s.name)}</td>
        <td>${escapeHtml(s.url || "-")}</td>
        <td>${s.events_total}</td>
        <td>${fmtTime(s.last_heartbeat)}</td>
      </tr>`
    )
    .join("") || `<tr><td colspan="5" class="muted">No external websites registered yet.</td></tr>`;

  if (fullOverview && fullOverview.enforcement_log) {
    document.getElementById("enf-tbody").innerHTML = fullOverview.enforcement_log
      .map(
        (e) => `<tr>
          <td>${fmtTime(e.ts)}</td>
          <td><b>${escapeHtml(e.ip)}</b>${window.simBadge(e.ip)}</td>
          <td>${statusBadge(e.action)}</td>
          <td><span class="badge">${escapeHtml(e.mode)}</span></td>
          <td>${escapeHtml(e.reason)}</td>
          <td class="wrap">${escapeHtml(e.command || "-")}</td>
        </tr>`
      )
      .join("");
  }
}

window.ackAlert = async function (id) {
  await apiFetch("/api/alerts/ack", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ id }),
  });
  await refreshAll();
};

window.actorAction = async function (ip, action) {
  await apiFetch("/api/threats/action", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ip, action, reason: "manual_operator" }),
  });
  await refreshAll();
};

window.enrichActor = async function (ip) {
  await apiFetch(`/api/threats/enrich/${encodeURIComponent(ip)}`, { method: "POST" });
  await refreshAll();
};

window.openReport = async function (ip) {
  state.currentReportIp = ip;
  const pkt = await apiFetch(`/api/threats/report/${encodeURIComponent(ip)}`);
  document.getElementById("report-title").textContent = `Abuse Report Packet: ${ip}`;
  document.getElementById("report-pre").textContent = pkt.report_text || "";
  document.getElementById("report-modal").classList.remove("hidden");
};

async function refreshAll() {
  try {
    const [snap, threats] = await Promise.all([
      apiFetch("/api/system/snapshot"),
      apiFetch("/api/threats/overview"),
    ]);
    state.latest = snap;
    state.lastThreats = threats;
    renderPostureStrip(snap, threats);
    renderSystem(snap);
    renderDocker(snap);
    renderNetwork(snap);
    renderThreats(
      {
        actors: threats.actors,
        events: threats.events,
        honeypot_logs: threats.honeypot_logs,
        sites: threats.sites,
        firewall_armed: threats.policy.firewall_armed,
        auto_enforce: threats.policy.auto_enforce,
      },
      threats
    );
  } catch (e) {
    console.warn("Refresh error:", e);
  }
}

function connectWebSocket() {
  const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
  const q = state.token ? `?token=${encodeURIComponent(state.token)}` : "";
  const ws = new WebSocket(`${proto}//${window.location.host}/ws/live${q}`);
  const dot = document.getElementById("ws-dot");

  ws.onopen = () => {
    dot.classList.add("online");
  };
  ws.onclose = () => {
    dot.classList.remove("online");
    setTimeout(connectWebSocket, 3000);
  };
  ws.onmessage = (msg) => {
    const data = JSON.parse(msg.data);
    state.latest = data;
    state.lastThreats = data.threats || state.lastThreats;
    renderPostureStrip(data, data.threats);
    renderSystem(data);
    renderDocker(data);
    renderNetwork(data);
    renderThreats(data.threats);
  };
  state.ws = ws;
}

function bindEvents() {
  document.getElementById("btn-refresh").addEventListener("click", refreshAll);
  document.getElementById("proc-filter").addEventListener("input", () => {
    if (state.latest) renderSystem(state.latest);
  });
  document.getElementById("lan-filter").addEventListener("input", () => {
    if (state.latest) renderNetwork(state.latest);
  });
  document.getElementById("lan-role-filter")?.addEventListener("change", () => {
    if (state.latest) renderNetwork(state.latest);
  });
  document.getElementById("chk-lan-select-all")?.addEventListener("change", (e) => {
    const checked = e.target.checked;
    document.querySelectorAll(".lan-select-chk").forEach((chk) => {
      const ip = chk.getAttribute("data-ip");
      if (!ip) return;
      chk.checked = checked;
      if (checked) state.selectedLanIps.add(ip);
      else state.selectedLanIps.delete(ip);
    });
    updateSelectedLanCount();
  });
  document.getElementById("btn-scan-selected-nmap")?.addEventListener("click", async () => {
    const ips = Array.from(state.selectedLanIps);
    const statusEl = document.getElementById("net-scan-status");
    if (!ips.length) {
      if (statusEl) statusEl.textContent = "Select one or more devices using the checkboxes first.";
      return;
    }
    if (statusEl) statusEl.textContent = `Running Nmap service scan on ${ips.length} selected device(s)...`;
    for (const ip of ips) {
      await apiFetch("/api/network/host-scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ip, top_ports: 100 }),
      });
    }
    if (statusEl) statusEl.textContent = `Nmap scan complete for ${ips.length} selected device(s).`;
    await refreshAll();
  });
  document.getElementById("btn-probe-selected")?.addEventListener("click", async () => {
    const ips = Array.from(state.selectedLanIps);
    const statusEl = document.getElementById("net-scan-status");
    if (!ips.length) {
      if (statusEl) statusEl.textContent = "Select one or more devices using the checkboxes first.";
      return;
    }
    if (statusEl) statusEl.textContent = `Running fast port/banner probe on ${ips.length} selected device(s)...`;
    const res = await apiFetch("/api/network/probe-live", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ips, limit: Math.min(64, ips.length) }),
    });
    if (statusEl) statusEl.textContent = `Probed ${res.probed ?? ips.length} selected device(s).`;
    await refreshAll();
  });
  document.getElementById("btn-profile-selected")?.addEventListener("click", async () => {
    const ips = Array.from(state.selectedLanIps);
    const statusEl = document.getElementById("net-scan-status");
    if (!ips.length) {
      if (statusEl) statusEl.textContent = "Select one or more devices using the checkboxes first.";
      return;
    }
    if (ips.length === 1) {
      await window.inspectDeviceProfile(ips[0]);
      return;
    }
    if (statusEl) statusEl.textContent = `Profiling ${ips.length} selected device(s)...`;
    const profs = await Promise.all(ips.map((ip) => apiFetch(`/api/network/device-profile/${encodeURIComponent(ip)}`)));
    document.getElementById("explain-title").textContent = `Selected Device Profiles (${profs.length})`;
    document.getElementById("explain-body").innerHTML = profs
      .map(
        (p) => `<div class="explain-section"><h4>${escapeHtml(p.ip)} (${escapeHtml((p.device_type || "unknown").toUpperCase())})</h4>
          <p>${escapeHtml(p.summary || "")}</p>
          <p class="muted" style="font-size:11px;margin-top:3px;">Software: ${escapeHtml((p.software_detected || []).join(", ") || "none")} | Languages: ${escapeHtml((p.languages_spoken || []).map((l) => l.protocol).join(", ") || "none")}</p>
        </div>`
      )
      .join("");
    document.getElementById("explain-modal").classList.remove("hidden");
  });
  document.getElementById("chk-hide-random")?.addEventListener("change", () => {
    if (state.latest) renderNetwork(state.latest);
  });
  document.getElementById("btn-prune-lan")?.addEventListener("click", async () => {
    const res = await apiFetch("/api/network/prune-lan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ max_age_hours: 24, keep_trusted: true }),
    });
    const statusEl = document.getElementById("net-scan-status");
    if (statusEl) statusEl.textContent = `Pruned ${res.removed ?? 0} stale offline LAN record(s).`;
    await refreshAll();
  });
  document.getElementById("btn-load-journal").addEventListener("click", loadJournal);

  bindTopologyInteractions();

  const rerenderTopo = () => {
    if (state.latest?.topology) renderTopology(state.latest.topology);
  };

  document.getElementById("chk-group-apps").addEventListener("change", (e) => {
    state.topo.groupOutboundByApp = e.target.checked;
    if (state.latest) renderNetwork(state.latest);
  });
  document.getElementById("chk-show-my-label").addEventListener("change", (e) => {
    state.topo.showMyLabel = e.target.checked;
    rerenderTopo();
  });
  document.getElementById("chk-show-labels").addEventListener("change", (e) => {
    state.topo.showLabels = e.target.checked;
    rerenderTopo();
  });
  document.getElementById("chk-show-sublabels").addEventListener("change", (e) => {
    state.topo.showSublabels = e.target.checked;
    rerenderTopo();
  });
  [
    ["layer-lan", "lan"],
    ["layer-docker", "docker"],
    ["layer-outbound", "outbound"],
    ["layer-inbound", "inbound"],
  ].forEach(([id, key]) => {
    document.getElementById(id).addEventListener("change", (e) => {
      state.topo.layers[key] = e.target.checked;
      if (state.latest) renderNetwork(state.latest);
    });
  });

  document.getElementById("hud-zoom-in")?.addEventListener("click", () => document.getElementById("btn-zoom-in")?.click());
  document.getElementById("hud-zoom-out")?.addEventListener("click", () => document.getElementById("btn-zoom-out")?.click());
  document.getElementById("hud-topo-reset")?.addEventListener("click", () => document.getElementById("btn-topo-reset")?.click());

  document.getElementById("btn-zoom-in").addEventListener("click", () => {
    state.topo.zoom = Math.min(3.5, state.topo.zoom * 1.22);
    rerenderTopo();
  });
  document.getElementById("btn-zoom-out").addEventListener("click", () => {
    state.topo.zoom = Math.max(0.45, state.topo.zoom / 1.22);
    rerenderTopo();
  });
  document.getElementById("btn-topo-flat").addEventListener("click", () => {
    state.topo.yaw = 0;
    state.topo.pitch = 0;
    state.topo.autoSpin = false;
    document.getElementById("btn-topo-spin").classList.remove("btn-cyan");
    rerenderTopo();
  });
  document.getElementById("btn-topo-reset").addEventListener("click", () => {
    state.topo.yaw = -0.32;
    state.topo.pitch = 0.34;
    state.topo.zoom = 1.0;
    state.topo.panX = 0;
    state.topo.panY = 0;
    state.topo.pinnedOffsets.clear();
    rerenderTopo();
  });
  document.getElementById("btn-topo-spin").addEventListener("click", (e) => {
    state.topo.autoSpin = !state.topo.autoSpin;
    e.currentTarget.classList.toggle("btn-cyan", state.topo.autoSpin);
    const step = () => {
      if (!state.topo.autoSpin) return;
      if (!state.topo.dragging) {
        state.topo.yaw += 0.008;
        if (state.latest?.topology) renderTopology(state.latest.topology, true);
      }
      state.topo.spinRaf = requestAnimationFrame(step);
    };
    if (state.topo.autoSpin) {
      state.topo.spinRaf = requestAnimationFrame(step);
    } else if (state.topo.spinRaf) {
      cancelAnimationFrame(state.topo.spinRaf);
    }
  });

  document.getElementById("btn-lan-scan").addEventListener("click", async () => {
    const cidr = document.getElementById("lan-cidr").value.trim() || null;
    const btn = document.getElementById("btn-lan-scan");
    const statusEl = document.getElementById("net-scan-status");
    btn.textContent = "Scanning...";
    if (statusEl) statusEl.textContent = "Running safe /24 LAN & gateway sweep...";
    try {
      const res = await apiFetch("/api/network/lan-scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ cidr }),
      });
      if (statusEl) {
        statusEl.textContent = res.ok
          ? `Swept ${res.scanned_cidr}: ${res.devices?.length ?? 0} neighbor(s) cached.`
          : `LAN sweep failed: ${res.error || "error"}`;
      }
      await refreshAll();
    } finally {
      btn.textContent = "Scan /24 LAN";
    }
  });

  const runFullScanOnce = async () => {
    if (state.autoScan.inFlight) return;
    state.autoScan.inFlight = true;
    const cidr = document.getElementById("lan-cidr").value.trim() || null;
    const autoProbe = Boolean(document.getElementById("chk-auto-probe")?.checked);
    const statusEl = document.getElementById("net-scan-status");
    const fullBtn = document.getElementById("btn-full-scan");
    if (fullBtn) fullBtn.textContent = "Scanning Both...";
    try {
      const res = await apiFetch("/api/network/full-scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ cidr, auto_probe: autoProbe }),
      });
      if (statusEl) {
        const arpNote = res.arp_ok ? "ARP OK" : `ARP skipped (${res.arp_error || "needs CAP_NET_RAW"})`;
        const liveNote = res.live_count !== undefined ? ` (${res.live_count} live)` : "";
        const probeNote = res.probed_count ? ` | Probed ${res.probed_count} new` : "";
        statusEl.textContent = `Full scan (${res.scanned_cidr || "LAN"}): ${res.devices?.length ?? 0} device(s)${liveNote} | LAN ${res.lan_ok ? "OK" : "err"} | ${arpNote}${probeNote} (${new Date().toLocaleTimeString()})`;
      }
      await refreshAll();
    } catch (e) {
      if (statusEl) statusEl.textContent = `Full scan error: ${e.message}`;
    } finally {
      state.autoScan.inFlight = false;
      if (fullBtn) fullBtn.textContent = "Scan Both Now";
    }
  };

  document.getElementById("btn-full-scan").addEventListener("click", runFullScanOnce);

  const probeBtn = document.getElementById("btn-probe-live");
  if (probeBtn) {
    probeBtn.addEventListener("click", async () => {
      const statusEl = document.getElementById("net-scan-status");
      probeBtn.textContent = "Probing...";
      if (statusEl) statusEl.textContent = "Fingerprinting common LAN service ports on live hosts...";
      try {
        const res = await apiFetch("/api/network/probe-live", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ limit: 16 }),
        });
        if (statusEl) {
          statusEl.textContent = res.ok
            ? `Probed ${res.probed} live host(s) for open LAN services.`
            : "Probe failed.";
        }
        await refreshAll();
      } finally {
        probeBtn.textContent = "Probe Live";
      }
    });
  }

  let runAllInFlight = false;
  const runAllScans = async () => {
    if (runAllInFlight) return; // never stack rounds on top of each other
    runAllInFlight = true;
    try {
      await runAllScansInner();
      // In auto-run mode, keep the Device Lab history filled for every device:
      // Auto-Lab only re-runs scans that are new or older than the "skip if done" window.
      if (state.autoScan.active && !window.autolabIsRunning()) await window.autolabStart();
    } finally {
      runAllInFlight = false;
    }
  };
  const runAllScansInner = async () => {
    const btn = document.getElementById("btn-run-all-scans");
    const statusEl = document.getElementById("net-scan-status");
    if (btn) btn.textContent = "Running All Scans...";
    if (statusEl) statusEl.textContent = "Running Full LAN Scan + mDNS/SSDP Discovery + Live Port Probe + Deep Profile...";
    try {
      await runFullScanOnce();
      const [disc, probe, prof] = await Promise.all([
        apiFetch("/api/network/discovery-sweep", { method: "POST" }),
        apiFetch("/api/network/probe-live", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ limit: 16 }),
        }),
        apiFetch("/api/network/profile-all", { method: "POST" }),
      ]);
      if (statusEl) {
        statusEl.textContent = `All scans complete: mDNS=${disc.mdns_count || 0}, SSDP=${disc.ssdp_count || 0}, probed=${probe.probed || 0}, profiled=${prof.count || 0}.`;
      }
      await refreshAll();
    } finally {
      if (btn) btn.textContent = "Run All Scans";
    }
  };

  document.getElementById("btn-run-all-scans")?.addEventListener("click", runAllScans);

  document.getElementById("btn-mdns-ssdp")?.addEventListener("click", async () => {
    const btn = document.getElementById("btn-mdns-ssdp");
    const statusEl = document.getElementById("net-scan-status");
    btn.textContent = "Sweeping...";
    try {
      const res = await apiFetch("/api/network/discovery-sweep", { method: "POST" });
      if (statusEl) statusEl.textContent = `mDNS + SSDP sweep found ${res.mdns_count} mDNS host(s) and ${res.ssdp_count} SSDP device(s).`;
      await refreshAll();
    } finally {
      btn.textContent = "mDNS + SSDP";
    }
  });

  document.getElementById("btn-profile-all")?.addEventListener("click", async () => {
    const btn = document.getElementById("btn-profile-all");
    const statusEl = document.getElementById("net-scan-status");
    btn.textContent = "Profiling...";
    try {
      const res = await apiFetch("/api/network/profile-all", { method: "POST" });
      if (statusEl) statusEl.textContent = `Deep-profiled ${res.count} live LAN device(s). Click any node to view Software & Languages Spoken.`;
    } finally {
      btn.textContent = "Deep Profile All";
    }
  });

  document.getElementById("btn-passive-capture")?.addEventListener("click", async () => {
    const btn = document.getElementById("btn-passive-capture");
    const statusEl = document.getElementById("net-scan-status");
    btn.textContent = "Capturing (4s)...";
    try {
      const res = await apiFetch("/api/network/passive-capture", { method: "POST" });
      if (res.ok) {
        if (statusEl) statusEl.textContent = `Passive capture (${res.tool}) observed ${res.count} packet(s).`;
        document.getElementById("explain-title").textContent = `Passive Packet Capture (${res.tool})`;
        document.getElementById("explain-body").innerHTML = `<pre class="terminal">${escapeHtml((res.samples || []).join("\n") || "No samples")}</pre>`;
        document.getElementById("explain-modal").classList.remove("hidden");
      } else if (statusEl) {
        statusEl.textContent = `Passive capture (${res.tool}): ${res.error}`;
      }
    } finally {
      btn.textContent = "Passive Capture";
    }
  });

  document.getElementById("btn-auto-scan").addEventListener("click", async (e) => {
    const btn = e.currentTarget;
    state.autoScan.active = !state.autoScan.active;
    if (state.autoScan.active) {
      btn.textContent = "All Scans Auto-Run: ON";
      btn.classList.add("btn-cyan");
      await runAllScans();
      state.autoScan.timer = setInterval(runAllScans, 120000);
    } else {
      btn.textContent = "All Scans Auto-Run: OFF";
      btn.classList.remove("btn-cyan");
      if (state.autoScan.timer) {
        clearInterval(state.autoScan.timer);
        state.autoScan.timer = null;
      }
    }
  });

  document.getElementById("btn-arp-scan").addEventListener("click", async () => {
    const btn = document.getElementById("btn-arp-scan");
    const statusEl = document.getElementById("net-scan-status");
    btn.textContent = "ARP Scanning...";
    try {
      const res = await apiFetch("/api/network/arp-scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({}),
      });
      if (statusEl) {
        statusEl.textContent = res.ok
          ? `ARP scan on ${res.iface || "LAN"} found ${res.devices?.length ?? 0} host(s).`
          : res.error || "ARP scan requires CAP_NET_RAW or passwordless sudo.";
      }
      await refreshAll();
    } finally {
      btn.textContent = "ARP Scan (L2)";
    }
  });

  document.getElementById("btn-simulate").addEventListener("click", async () => {
    await apiFetch("/api/threats/simulate", { method: "POST" });
    await refreshAll();
  });

  document.getElementById("chk-fw-armed").addEventListener("change", async (e) => {
    await apiFetch("/api/threats/policy", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ firewall_armed: e.target.checked }),
    });
    await refreshAll();
  });

  document.getElementById("chk-auto-enforce").addEventListener("change", async (e) => {
    await apiFetch("/api/threats/policy", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ auto_enforce: e.target.checked }),
    });
    await refreshAll();
  });

  document.getElementById("chk-bg-scan")?.addEventListener("change", async (e) => {
    await apiFetch("/api/threats/policy", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ bg_scan_enabled: e.target.checked }),
    });
    await refreshAll();
  });

  document.getElementById("chk-ignore-random-mac")?.addEventListener("change", async (e) => {
    await apiFetch("/api/threats/policy", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ alert_ignore_random_mac: e.target.checked }),
    });
    await refreshAll();
  });

  document.getElementById("btn-save-policy")?.addEventListener("click", async () => {
    const webhookUrl = (document.getElementById("inp-webhook-url")?.value || "").trim();
    const leaseSrc = (document.getElementById("inp-lease-source")?.value || "").trim();
    const bgInt = Number(document.getElementById("inp-bg-interval")?.value || 30);
    await apiFetch("/api/threats/policy", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        webhook_url: webhookUrl,
        router_lease_source: leaseSrc,
        bg_scan_interval: Math.max(10, Math.min(3600, bgInt || 30)),
      }),
    });
    const stEl = document.getElementById("policy-save-status");
    if (stEl) stEl.textContent = `Saved (${new Date().toLocaleTimeString()})`;
    await refreshAll();
  });

  document.getElementById("btn-test-webhook")?.addEventListener("click", async () => {
    const url = (document.getElementById("inp-webhook-url")?.value || "").trim();
    const stEl = document.getElementById("policy-save-status");
    const res = await apiFetch("/api/alerts/test-webhook", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url }),
    });
    if (stEl) stEl.textContent = res.ok ? `Webhook OK (${res.status_code})` : `Webhook failed: ${res.error || res.status_code}`;
  });

  document.getElementById("btn-ack-alerts")?.addEventListener("click", async () => {
    await apiFetch("/api/alerts/ack", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({}),
    });
    await refreshAll();
  });

  document.getElementById("btn-close-report").addEventListener("click", () => {
    document.getElementById("report-modal").classList.add("hidden");
  });
  document.getElementById("btn-close-explain")?.addEventListener("click", () => {
    document.getElementById("explain-modal").classList.add("hidden");
  });
  document.getElementById("btn-threat-guide")?.addEventListener("click", openThreatGuide);
  document.getElementById("btn-oss-tools")?.addEventListener("click", openOssToolsModal);
  document.getElementById("btn-close-tools")?.addEventListener("click", () => {
    document.getElementById("tools-modal").classList.add("hidden");
  });
  document.getElementById("btn-close-guide")?.addEventListener("click", () => {
    document.getElementById("guide-modal").classList.add("hidden");
  });
  document.getElementById("guide-filter")?.addEventListener("input", (e) => {
    renderGuideList(e.target.value || "");
  });
  document.getElementById("btn-copy-report").addEventListener("click", () => {
    navigator.clipboard.writeText(document.getElementById("report-pre").textContent);
  });
  document.getElementById("btn-submit-abuseipdb").addEventListener("click", async () => {
    if (!state.currentReportIp) return;
    const res = await apiFetch(`/api/threats/report/${encodeURIComponent(state.currentReportIp)}/submit`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({}),
    });
    showToast(res.ok ? "Report submitted to AbuseIPDB!" : `Not submitted: ${res.error || "check config"}`, res.ok ? "ok" : "warn");
  });

  document.querySelector('.tab[data-tab="library"]')?.addEventListener("click", () => loadLibrary(false));
  document.getElementById("btn-refresh-library")?.addEventListener("click", () => loadLibrary(true));
  document.getElementById("library-filter")?.addEventListener("input", renderLibrary);
  document.querySelectorAll("[data-lib-cat]").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll("[data-lib-cat]").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      state.libraryCat = btn.getAttribute("data-lib-cat") || "all";
      renderLibrary();
    });
  });

  document.getElementById("btn-auth-submit").addEventListener("click", async () => {
    const val = document.getElementById("auth-token-input").value.trim();
    if (!val) return;
    state.token = val;
    localStorage.setItem("radar_token", val);
    await apiFetch("/api/auth/verify", { method: "POST" });
    document.getElementById("auth-modal").classList.add("hidden");
    await refreshAll();
    connectWebSocket();
  });

  // Scans dropdown & Threat Settings toggle
  document.getElementById("btn-scans-menu")?.addEventListener("click", (e) => {
    e.stopPropagation();
    document.getElementById("scans-dropdown")?.classList.toggle("hidden");
  });
  document.getElementById("btn-toggle-threat-settings")?.addEventListener("click", () => {
    document.getElementById("threat-settings-panel")?.classList.toggle("hidden");
  });
  document.addEventListener("click", () => {
    document.getElementById("scans-dropdown")?.classList.add("hidden");
    document.querySelectorAll(".row-action-menu").forEach((m) => m.classList.add("hidden"));
  });

  // Posture strip jump-to-tab
  document.querySelectorAll(".posture-card[data-jump-tab]").forEach((card) => {
    card.addEventListener("click", () => {
      const t = card.getAttribute("data-jump-tab");
      document.querySelector(`.tab[data-tab="${t}"]`)?.click();
    });
  });

  // Learner Mode toggle
  const learnerChk = document.getElementById("chk-learner-mode");
  const net101 = document.getElementById("net101");
  if (net101) net101.open = state.learnerMode;
  if (learnerChk) {
    learnerChk.checked = state.learnerMode;
    learnerChk.addEventListener("change", () => {
      state.learnerMode = learnerChk.checked;
      if (net101) net101.open = state.learnerMode;
      localStorage.setItem("radar_learner_mode", state.learnerMode ? "1" : "0");
      if (state.latest) {
        renderSystem(state.latest);
        renderNetwork(state.latest);
      }
      if (state.lastThreats) renderThreats(state.lastThreats, state.lastThreats);
      showToast(state.learnerMode ? "Learner Mode ON: plain-language hints enabled" : "Pro Mode ON: compact tables", "info");
    });
  }

  // Simulate Full Incident (Guided Tour)
  document.getElementById("btn-simulate-incident")?.addEventListener("click", async () => {
    await apiFetch("/api/threats/simulate", { method: "POST" });
    await refreshAll();
    document.querySelector('.tab[data-tab="threats"]')?.click();
    showToast("Simulated probe recorded for 203.0.113.42 — opening Kill-Chain Storyline", "warn");
    await window.openActorStoryline("203.0.113.42");
  });

  // Command Palette (Ctrl+K / /)
  const openCmdPalette = () => {
    const pal = document.getElementById("cmd-palette");
    const inp = document.getElementById("cmd-input");
    if (!pal || !inp) return;
    pal.classList.remove("hidden");
    inp.value = "";
    renderCmdPalette("");
    setTimeout(() => inp.focus(), 20);
  };

  const renderCmdPalette = async (qRaw) => {
    const box = document.getElementById("cmd-results");
    if (!box) return;
    const q = (qRaw || "").trim().toLowerCase();
    const items = [];

    // Tabs & quick actions
    const quickActions = [
      { title: "Run All Network Scans", tag: "ACTION", run: () => document.getElementById("btn-run-all-scans")?.click() },
      { title: "Simulate Full Incident (Guided Tour)", tag: "LEARN", run: () => document.getElementById("btn-simulate-incident")?.click() },
      { title: "Open Threat Field Guide", tag: "GUIDE", run: () => openThreatGuide() },
      { title: "Open OSS Tools & Scanners", tag: "TOOLS", run: () => openOssToolsModal() },
      { title: "Switch Tab: System & GPU", tag: "TAB", run: () => document.querySelector('.tab[data-tab="system"]')?.click() },
      { title: "Switch Tab: Docker & Logs", tag: "TAB", run: () => document.querySelector('.tab[data-tab="docker"]')?.click() },
      { title: "Switch Tab: Network & LAN", tag: "TAB", run: () => document.querySelector('.tab[data-tab="network"]')?.click() },
      { title: "Switch Tab: Threat Radar & Jail", tag: "TAB", run: () => document.querySelector('.tab[data-tab="threats"]')?.click() },
      { title: "Switch Tab: Library", tag: "TAB", run: () => document.querySelector('.tab[data-tab="library"]')?.click() },
    ];
    for (const qa of quickActions) {
      if (!q || qa.title.toLowerCase().includes(q) || qa.tag.toLowerCase().includes(q)) {
        items.push(qa);
      }
    }

    // Discovered topology nodes
    for (const [id, n] of state.topoNodesById.entries()) {
      const hay = `${n.ip || ""} ${n.label || ""} ${n.vendor || ""} ${n.device_type || ""}`.toLowerCase();
      if (q && !hay.includes(q)) continue;
      items.push({
        title: `Device: ${n.ip || n.label || id}${n.vendor ? ` (${n.vendor})` : ""}`,
        tag: (n.role || "NODE").toUpperCase(),
        run: () => {
          document.querySelector('.tab[data-tab="network"]')?.click();
          window.showNodeInfoModal(id);
        },
      });
    }

    // Library entries if loaded
    if (state.library) {
      for (const p of state.library.protocols || []) {
        if (q && !`${p.port} ${p.protocol} ${p.language}`.toLowerCase().includes(q)) continue;
        items.push({
          title: `Protocol ${p.port}: ${p.protocol}`,
          tag: "LIBRARY",
          run: () => {
            document.querySelector('.tab[data-tab="library"]')?.click();
            const f = document.getElementById("library-filter");
            if (f) { f.value = p.port; renderLibrary(); }
          },
        });
      }
    }

    window._cmdHandlers = items.slice(0, 18);
    box.innerHTML = window._cmdHandlers
      .map(
        (it, idx) => `<div class="guide-card cmd-item" onclick="runCmdItem(${idx})">
          <span>${escapeHtml(it.title)}</span>
          <span class="badge badge-cyan">${escapeHtml(it.tag)}</span>
        </div>`
      )
      .join("") || `<div class="muted">No matching commands, devices, or library entries.</div>`;
  };

  window.runCmdItem = (idx) => {
    const it = window._cmdHandlers?.[idx];
    document.getElementById("cmd-palette")?.classList.add("hidden");
    if (it && it.run) it.run();
  };

  document.getElementById("btn-cmd-palette")?.addEventListener("click", openCmdPalette);
  document.getElementById("btn-close-cmd")?.addEventListener("click", () => {
    document.getElementById("cmd-palette")?.classList.add("hidden");
  });
  document.getElementById("cmd-input")?.addEventListener("input", (e) => renderCmdPalette(e.target.value));

  document.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
      e.preventDefault();
      openCmdPalette();
      return;
    }
    if (e.key === "Escape") {
      let closedAny = false;
      ["explain-modal", "guide-modal", "tools-modal", "report-modal", "cmd-palette"].forEach((id) => {
        const el = document.getElementById(id);
        if (el && !el.classList.contains("hidden")) {
          el.classList.add("hidden");
          closedAny = true;
        }
      });
      document.getElementById("scans-dropdown")?.classList.add("hidden");
      document.querySelectorAll(".row-action-menu").forEach((m) => m.classList.add("hidden"));
      if (!closedAny && state.selectedNodeId) {
        state.selectedNodeId = null;
        state.topo.hoverNodeId = null;
        applyTopologyFocus(document.getElementById("topology-svg"));
      }
      return;
    }
    const tag = (document.activeElement?.tagName || "").toLowerCase();
    if (["input", "textarea", "select"].includes(tag)) return;
    if (e.key === "/") {
      e.preventDefault();
      openCmdPalette();
    } else if (["1", "2", "3", "4", "5", "6"].includes(e.key)) {
      const tabs = Array.from(document.querySelectorAll(".tab"));
      const target = tabs[Number(e.key) - 1];
      if (target) target.click();
    }
  });

  // Mobile-native stacked table cards: auto-sync data-label from <thead>
  document.querySelectorAll("table").forEach((tbl) => {
    const headers = Array.from(tbl.querySelectorAll("thead th")).map((th) => (th.textContent || "").trim());
    const tbody = tbl.querySelector("tbody");
    if (!tbody || !headers.length) return;
    tbl.classList.add("mobile-cards");
    const syncLabels = () => {
      tbody.querySelectorAll("tr").forEach((tr) => {
        Array.from(tr.children).forEach((td, i) => {
          if (!td.hasAttribute("colspan")) {
            td.setAttribute("data-label", headers[i] || "");
          }
        });
      });
    };
    syncLabels();
    new MutationObserver(syncLabels).observe(tbody, { childList: true });
  });

  // Sortable table headers
  document.querySelectorAll("table thead th").forEach((th) => {
    if (th.querySelector("input")) return;
    th.classList.add("sortable");
    th.addEventListener("click", () => {
      const table = th.closest("table");
      const tbody = table?.querySelector("tbody");
      if (!tbody) return;
      const idx = Array.from(th.parentElement.children).indexOf(th);
      const asc = th.getAttribute("data-sort") !== "asc";
      th.setAttribute("data-sort", asc ? "asc" : "desc");
      const trs = Array.from(tbody.querySelectorAll("tr"));
      trs.sort((a, b) => {
        const av = (a.children[idx]?.textContent || "").trim();
        const bv = (b.children[idx]?.textContent || "").trim();
        const an = parseFloat(av.replace(/[^\d.-]/g, ""));
        const bn = parseFloat(bv.replace(/[^\d.-]/g, ""));
        if (!Number.isNaN(an) && !Number.isNaN(bn)) return asc ? an - bn : bn - an;
        return asc ? av.localeCompare(bv) : bv.localeCompare(av);
      });
      trs.forEach((tr) => tbody.appendChild(tr));
    });
  });

  bindExtendedModules();
}

function bindExtendedModules() {
  const byId = (id) => document.getElementById(id);

  // Host Guard: SSH/Sudo
  byId("btn-host-auth")?.addEventListener("click", async () => {
    const el = byId("host-auth-summary");
    if (el) el.textContent = "Scanning auth logs...";
    try {
      const data = await apiFetch("/api/host/auth-logs?ingest=true");
      const ips = (data.failed_ssh_ips || []).slice(0, 5)
        .map((x) => `${x.ip} (${x.count} fails)`).join(", ");
      if (el) {
        el.innerHTML = `Source: ${escapeHtml(data.source)} | SSH fails: <b>${data.total_ssh_failures || 0}</b>` +
          (ips ? `<br>Top IPs: ${escapeHtml(ips)}` : "<br>No SSH brute-force activity.");
      }
    } catch (e) {
      if (el) el.textContent = `Error: ${e.message}`;
    }
  });

  // Host Guard: Baseline Drift
  byId("btn-host-drift")?.addEventListener("click", async () => {
    const el = byId("host-drift-summary");
    if (el) el.textContent = "Checking drift...";
    try {
      const data = await apiFetch("/api/host/drift");
      if (!data.has_baseline) {
        if (el) el.textContent = "No drift baseline saved yet. Click 'Save Drift Baseline'.";
        return;
      }
      const d = data.diff || {};
      if (!d.has_drift) {
        if (el) el.innerHTML = "<span style='color:var(--green)'>OK — No drift from baseline.</span>";
      } else {
        if (el) {
          el.innerHTML = `<span style='color:var(--amber)'>Drift detected:</span> ` +
            `+${(d.added_ports || []).length} ports, +${(d.added_services || []).length} services, ` +
            `${(d.changed_authorized_keys || []).length} SSH key changes`;
        }
      }
    } catch (e) {
      if (el) el.textContent = `Error: ${e.message}`;
    }
  });

  byId("btn-host-drift-save")?.addEventListener("click", async () => {
    const el = byId("host-drift-summary");
    try {
      const res = await apiFetch("/api/host/drift/baseline", { method: "POST" });
      if (el) el.textContent = `Baseline saved (${(res.baseline?.listening_ports || []).length} ports, ${(res.baseline?.systemd_services || []).length} services).`;
    } catch (e) {
      if (el) el.textContent = `Error: ${e.message}`;
    }
  });

  // Host Guard: FIM
  byId("btn-host-fim")?.addEventListener("click", async () => {
    const el = byId("host-fim-summary");
    if (el) el.textContent = "Checking file integrity...";
    try {
      const data = await apiFetch("/api/host/fim");
      if (!data.has_baseline) {
        if (el) el.textContent = "No FIM baseline saved yet. Click 'Save FIM Baseline'.";
        return;
      }
      const d = data.diff || {};
      if (!d.has_changes) {
        if (el) el.innerHTML = `<span style='color:var(--green)'>OK — ${(data.paths || []).length} watched files intact.</span>`;
      } else {
        const mods = (d.modified || []).map((m) => m.path).join(", ");
        if (el) el.innerHTML = `<span style='color:var(--red)'>Changed:</span> ${escapeHtml(mods || "files added/removed")}`;
      }
    } catch (e) {
      if (el) el.textContent = `Error: ${e.message}`;
    }
  });

  byId("btn-host-fim-save")?.addEventListener("click", async () => {
    const el = byId("host-fim-summary");
    try {
      const res = await apiFetch("/api/host/fim/baseline", { method: "POST", body: JSON.stringify({}) });
      if (el) el.textContent = `FIM baseline saved (${res.count || 0} paths hashed).`;
    } catch (e) {
      if (el) el.textContent = `Error: ${e.message}`;
    }
  });

  // Multi-Host Spoke Nodes
  byId("btn-refresh-spokes")?.addEventListener("click", async () => {
    const el = byId("spoke-nodes-body");
    if (!el) return;
    try {
      const data = await apiFetch("/api/v1/spoke/nodes");
      const nodes = data.nodes || [];
      if (!nodes.length) {
        el.textContent = "No remote spoke nodes reporting yet.";
        return;
      }
      el.innerHTML = nodes.map((n) =>
        `<div style="padding:6px 0;border-bottom:1px solid var(--border);">` +
        `<b>${escapeHtml(n.hostname || n.node_id)}</b> (${escapeHtml(n.remote_ip || "")}) — ` +
        `CPU ${n.cpu_pct}% | RAM ${n.mem_pct}% | Disk ${n.disk_pct}% | Load ${n.load_1m} | ` +
        `<span style="color:${n.online ? "var(--green)" : "var(--muted)"}">${n.online ? "ONLINE" : "STALE"}</span></div>`
      ).join("");
    } catch (e) {
      el.textContent = `Error: ${e.message}`;
    }
  });

  // DNS Query Visibility
  byId("btn-dns-refresh")?.addEventListener("click", async () => {
    const el = byId("dns-intel-body");
    if (el) el.textContent = "Scanning DNS logs...";
    try {
      const data = await apiFetch("/api/network/dns");
      const susp = (data.suspicious_queries || []).slice(0, 5)
        .map((s) => `${escapeHtml(s.client)} -&gt; ${escapeHtml(s.domain)} (${escapeHtml(s.reason)})`).join("<br>");
      const top = (data.top_domains || []).slice(0, 5)
        .map((t) => `${t.domain} (${t.count})`).join(", ");
      if (el) {
        el.innerHTML = `Source: ${escapeHtml(data.source)} | Queries: <b>${data.total_queries || 0}</b>` +
          (top ? `<br>Top: ${escapeHtml(top)}` : "") +
          (susp ? `<br><span style="color:var(--amber)">Suspicious:</span><br>${susp}` : "");
      }
    } catch (e) {
      if (el) el.textContent = `Error: ${e.message}`;
    }
  });

  // TLS Cert Monitor
  byId("btn-tls-check")?.addEventListener("click", async () => {
    const input = byId("tls-targets-input");
    const el = byId("tls-intel-body");
    const targets = (input?.value || "").split(",").map((s) => s.trim()).filter(Boolean);
    if (!targets.length) {
      if (el) el.textContent = "Enter one or more host:port targets (comma-separated).";
      return;
    }
    if (el) el.textContent = "Checking TLS certificates...";
    try {
      const data = await apiFetch("/api/network/tls-check", {
        method: "POST",
        body: JSON.stringify({ targets, save: true }),
      });
      if (el) {
        el.innerHTML = (data.results || []).map((r) => {
          const days = r.days_remaining != null ? `${r.days_remaining}d left` : (r.error || r.status);
          const color = r.status === "ok" ? "var(--green)" : "var(--amber)";
          return `<div><b>${escapeHtml(r.host)}:${r.port}</b> — <span style="color:${color}">${escapeHtml(r.status)}</span> (${escapeHtml(String(days))})</div>`;
        }).join("") || "No results.";
      }
    } catch (e) {
      if (el) el.textContent = `Error: ${e.message}`;
    }
  });

  // YARA Rule Studio
  let yaraCache = [];
  const loadYaraRules = async () => {
    const sel = byId("yara-rule-select");
    const resEl = byId("yara-test-result");
    try {
      const data = await apiFetch("/api/yara/rules");
      yaraCache = data.rules || [];
      if (sel) {
        sel.innerHTML = yaraCache.map((r) => `<option value="${escapeHtml(r.name)}">${escapeHtml(r.filename)}</option>`).join("");
        if (yaraCache[0]) {
          byId("yara-rule-name").value = yaraCache[0].name;
          byId("yara-rule-source").value = yaraCache[0].source;
        }
      }
      if (resEl) resEl.textContent = `Loaded ${yaraCache.length} rule(s). yara-python=${data.yara_available}`;
    } catch (e) {
      if (resEl) resEl.textContent = `Error: ${e.message}`;
    }
  };

  byId("btn-yara-load")?.addEventListener("click", loadYaraRules);
  byId("yara-rule-select")?.addEventListener("change", (e) => {
    const r = yaraCache.find((x) => x.name === e.target.value);
    if (r) {
      byId("yara-rule-name").value = r.name;
      byId("yara-rule-source").value = r.source;
    }
  });

  byId("btn-yara-save")?.addEventListener("click", async () => {
    const resEl = byId("yara-test-result");
    try {
      const name = byId("yara-rule-name")?.value || "custom_rule";
      const source = byId("yara-rule-source")?.value || "";
      const res = await apiFetch("/api/yara/rules", { method: "POST", body: JSON.stringify({ name, source }) });
      if (resEl) resEl.textContent = `Saved ${res.filename}`;
      await loadYaraRules();
    } catch (e) {
      if (resEl) resEl.textContent = `Error: ${e.message}`;
    }
  });

  byId("btn-yara-test")?.addEventListener("click", async () => {
    const resEl = byId("yara-test-result");
    try {
      const source = byId("yara-rule-source")?.value || "";
      const sample_text = byId("yara-sample-input")?.value || "";
      const res = await apiFetch("/api/yara/test", { method: "POST", body: JSON.stringify({ sample_text, source }) });
      if (!res.ok) {
        if (resEl) resEl.textContent = res.error || "YARA test failed";
        return;
      }
      const hits = (res.matches || []).map((m) => m.rule).join(", ");
      if (resEl) resEl.textContent = hits ? `MATCHED: ${hits}` : "No matches.";
    } catch (e) {
      if (resEl) resEl.textContent = `Error: ${e.message}`;
    }
  });

  // Security Digest & Incident Bundle Export
  byId("btn-digest-refresh")?.addEventListener("click", async () => {
    const el = byId("digest-preview");
    try {
      const d = await apiFetch("/api/alerts/digest?hours=24");
      if (el) el.textContent = d.summary_text || "Empty digest.";
    } catch (e) {
      if (el) el.textContent = `Error: ${e.message}`;
    }
  });

  byId("btn-digest-send")?.addEventListener("click", async () => {
    const el = byId("digest-preview");
    try {
      const d = await apiFetch("/api/alerts/digest/send?hours=24", { method: "POST" });
      if (el) el.textContent = (d.ok ? "[Webhook Sent]\n" : `[Webhook Error: ${d.error}]\n`) + (d.digest?.summary_text || "");
    } catch (e) {
      if (el) el.textContent = `Error: ${e.message}`;
    }
  });

  byId("btn-export-bundle")?.addEventListener("click", async () => {
    const ip = (byId("export-ip-input")?.value || "").trim();
    if (!ip) return;
    const tok = state.token || localStorage.getItem("radar_token") || "";
    const headers = tok ? { "X-Radar-Token": tok } : {};
    try {
      const res = await fetch(`/api/threats/export/${encodeURIComponent(ip)}`, {
        headers,
        credentials: "same-origin",
      });
      if (res.status === 401) {
        document.getElementById("auth-modal")?.classList.remove("hidden");
        throw new Error("Unauthorized");
      }
      if (!res.ok) {
        const errData = await res.json().catch(() => ({}));
        throw new Error(errData.detail || errData.error || `HTTP ${res.status}`);
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `radar_incident_${ip.replace(/[^a-zA-Z0-9._-]/g, "_")}.zip`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch (e) {
      if (typeof showToast === "function") showToast(`Export failed: ${e.message}`, "err");
    }
  });
}

(async function boot() {
  initTokenFromUrl();
  setupTabs();
  bindEvents();
  await refreshAll();
  await loadJournal();
  connectWebSocket();
})();
