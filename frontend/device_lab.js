/* RADAR Device Lab — the right-hand inspector on Network & LAN.
 *
 * Click any device (map or table) → learn what it is → run any scan on it →
 * read the results with a plain-English explanation of every finding.
 *
 * Loaded before app.js; uses app.js globals (state, apiFetch, escapeHtml, …) at call time only.
 */

const lab = {
  profiles: null,
  privileges: null,
  notice: "",
  results: {}, // ip -> [result, ...] newest first
  running: {}, // ip -> Set(profileId)
  historyLoaded: new Set(),
  explainCache: {}, // nodeId|sig -> explanation
  version: 0,
  protoByPort: null,
  lastNodeId: null,
  openTs: {}, // ip -> _ts of the result that should be expanded
  geocache: {}, // mac -> router_location row, or null once confirmed absent
  geocacheLoaded: false,
};

const LAB_NOISE_CLS = { "very low": "badge-green", low: "badge-green", medium: "badge-amber", high: "badge-red" };
const LAB_LEVEL_CLS = { ok: "lab-f-ok", warn: "lab-f-warn", info: "lab-f-info" };

function labIsScannableIp(ip) {
  return Boolean(ip) && !String(ip).includes("/") && !String(ip).includes("*") && /^[0-9a-fA-F:.]+$/.test(String(ip));
}

function labAllowedProfiles(node) {
  if (!lab.profiles) return [];
  // Internet servers: look them up, don't port-scan them.
  if (["external", "inbound", "threat", "app_egress"].includes(node.role)) {
    return lab.profiles.filter((p) => p.category === "discover");
  }
  return lab.profiles;
}

async function labEnsureProfiles() {
  if (lab.profiles) return;
  try {
    const res = await apiFetch("/api/network/lab/profiles");
    lab.profiles = res.profiles || [];
    lab.privileges = res.privileges || {};
    lab.notice = res.authorization_notice || "";
  } catch (e) {
    lab.profiles = [];
  }
  try {
    if (!state.library) state.library = await apiFetch("/api/library");
    lab.protoByPort = new Map((state.library?.protocols || []).map((p) => [String(p.port), p]));
  } catch {
    lab.protoByPort = new Map();
  }
  lab.version++;
}

async function labReloadHistory(ip) {
  lab.historyLoaded.delete(ip);
  delete lab.results[ip];
  await labLoadHistory(ip);
}

async function labLoadHistory(ip) {
  if (!labIsScannableIp(ip) || lab.historyLoaded.has(ip)) return;
  lab.historyLoaded.add(ip);
  try {
    const res = await apiFetch(`/api/network/lab/history/${encodeURIComponent(ip)}`);
    const runs = (res.runs || []).map((r) => ({ ...r.result, _ts: r.ts }));
    const existing = lab.results[ip] || [];
    lab.results[ip] = [...existing, ...runs.filter((r) => !existing.some((x) => x._ts === r._ts))];
    lab.version++;
    if (state.latest?.topology) renderNodeInspector(state.latest.topology, true);
  } catch {}
}

async function labLoadGeocache(force = false) {
  if (lab.geocacheLoaded && !force) return;
  lab.geocacheLoaded = true;
  try {
    const res = await apiFetch("/api/network/geocache");
    lab.geocache = {};
    (res.routers || []).forEach((r) => { lab.geocache[r.mac] = r; });
    lab.version++;
    if (state.latest?.topology) renderNodeInspector(state.latest.topology, true);
  } catch {}
}

async function labLoadExplain(node, key) {
  if (lab.explainCache[key]) return;
  lab.explainCache[key] = { loading: true };
  try {
    const payload = {
      role: node.role, ip: node.ip, mac: node.mac, vendor: node.vendor, hostname: node.hostname,
      device_type: node.device_type, state: node.state, ports: node.ports || [], ssdp_server: node.ssdp_server,
      os_guess: node.os_guess, scanned_at: node.scanned_at,
    };
    lab.explainCache[key] = await apiFetch("/api/network/lab/explain", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
  } catch {
    lab.explainCache[key] = { summary: "" };
  }
  lab.version++;
  if (state.latest?.topology) renderNodeInspector(state.latest.topology, true);
}

/* ---------- navigation: step device by device ---------- */

function labIpSortKey(ip) {
  const parts = String(ip || "").split(".").map((x) => parseInt(x, 10));
  return parts.length === 4 && parts.every((n) => !isNaN(n)) ? parts.reduce((a, n) => a * 256 + n, 0) : Number.MAX_SAFE_INTEGER;
}

function labNavList(topology) {
  const { nodes } = getVisibleTopology(topology);
  const rank = { gateway: 0, host: 1, lan: 2, container: 3, docker_bridge: 4, inbound: 5, threat: 5, app_egress: 6, external: 7 };
  const stRank = (n) => (n.state === "OFFLINE" ? 1 : 0);
  return [...nodes].sort(
    (a, b) => (rank[a.role] ?? 9) - (rank[b.role] ?? 9) || stRank(a) - stRank(b) || labIpSortKey(a.ip) - labIpSortKey(b.ip)
  );
}

window.labStep = function (delta) {
  const topo = state.latest?.topology;
  if (!topo) return;
  const list = labNavList(topo);
  if (!list.length) return;
  let idx = list.findIndex((n) => n.id === state.selectedNodeId);
  idx = idx < 0 ? 0 : (idx + delta + list.length) % list.length;
  labSelectNode(list[idx].id, false);
};

function labSelectNode(nodeId, scrollIntoView = true) {
  if (!nodeId) return;
  state.selectedNodeId = nodeId;
  if (state.latest) renderNetwork(state.latest);
  else if (state.latest?.topology) renderTopology(state.latest.topology);
  if (scrollIntoView) {
    document.getElementById("topo-inspector")?.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }
}
window.labSelectNode = labSelectNode;

window.selectNodeFromTable = function (ev, nodeId) {
  if (ev && ev.target.closest("button, input, select, a, .dropdown-wrap")) return;
  labSelectNode(nodeId, true);
};

/* ---------- running scans ---------- */

window.labRun = async function (ip, profileId) {
  if (!labIsScannableIp(ip)) return;
  const set = lab.running[ip] || (lab.running[ip] = new Set());
  if (set.has(profileId)) return;
  set.add(profileId);
  lab.version++;
  const prof = (lab.profiles || []).find((p) => p.id === profileId);
  const statusEl = document.getElementById("net-scan-status");
  if (statusEl) statusEl.textContent = `Device Lab: running "${prof?.name || profileId}" on ${ip}…`;
  if (state.latest?.topology) renderNodeInspector(state.latest.topology, true);
  let res;
  try {
    res = await apiFetch("/api/network/lab/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ip, profile: profileId }),
    });
  } catch (e) {
    res = { ok: false, profile: profileId, profile_name: prof?.name, ip, error: String(e.message || e) };
  }
  res._ts = Date.now() / 1000;
  lab.openTs[ip] = res._ts;
  (lab.results[ip] = lab.results[ip] || []).unshift(res);
  set.delete(profileId);
  lab.version++;
  const nOpen = (res.ports || []).length;
  showToast(
    res.ok ? `${prof?.name || profileId} on ${ip}: done${nOpen ? ` — ${nOpen} open port(s)` : ""}` : `${prof?.name || profileId} on ${ip}: ${res.error || "failed"}`,
    res.ok ? "ok" : "err"
  );
  if (statusEl) statusEl.textContent = res.ok ? `Device Lab: "${res.profile_name}" finished on ${ip} in ${res.duration_s ?? "?"}s.` : `Device Lab: "${res.profile_name || profileId}" on ${ip} — ${res.error || "failed"}`;
  await refreshAll();
  if (state.latest?.topology) renderNodeInspector(state.latest.topology, true);
};

window.labRunSequence = async function (ip, ids) {
  for (const id of ids) {
    const p = (lab.profiles || []).find((x) => x.id === id);
    if (p && p.available) await window.labRun(ip, id);
  }
};

window.labDismissNotice = function () {
  localStorage.setItem("radar_lab_notice_ack", "1");
  lab.version++;
  if (state.latest?.topology) renderNodeInspector(state.latest.topology, true);
};

window.labCopy = function (text) {
  navigator.clipboard?.writeText(text).then(() => showToast("Copied to clipboard", "ok"));
};

/* ---------- rendering helpers ---------- */

function labPortLesson(p) {
  const known = p.protocol_name ? p : lab.protoByPort?.get(String(p.port));
  const sw = p.software || [p.product, p.version, p.extrainfo].filter(Boolean).join(" ");
  const risk = (p.risk || known?.risk || "info").toLowerCase();
  const riskCls = risk.includes("high") ? "badge-red" : risk.includes("medium") ? "badge-amber" : "badge-green";
  const scripts = (p.scripts || [])
    .map((s) => `<div class="lab-script"><b>${escapeHtml(s.id)}</b><pre>${escapeHtml(s.output)}</pre></div>`)
    .join("");
  const lesson = known
    ? `<div class="lab-lesson">
         <div><b>${escapeHtml(p.protocol_name || known.protocol || "")}</b> — ${escapeHtml(p.what_it_is || known.language || "")}</div>
         <div class="muted">Why devices speak it: ${escapeHtml(p.why_devices_speak_it || known.why_devices_speak_it || "")}</div>
         <div>What to think about: ${escapeHtml(p.guidance || known.guidance || "")}</div>
         ${p.state_meaning ? `<div class="muted">State "${escapeHtml(p.state)}": ${escapeHtml(p.state_meaning)}</div>` : ""}
       </div>`
    : `<div class="lab-lesson muted">No library entry for this port yet. Run "Service &amp; Version Detection" to learn what software answers here.</div>`;
  return `<details class="lab-port">
      <summary><b>${p.port}/${escapeHtml(p.proto || "tcp")}</b> <span class="badge badge-green">${escapeHtml(p.state || "open")}</span>
        ${escapeHtml(p.service || "")} <span class="muted">${escapeHtml(sw)}</span>
        <span class="badge ${riskCls}" style="float:right;">risk: ${escapeHtml(risk)}</span></summary>
      ${lesson}${scripts}
    </details>`;
}

function labRenderResult(r, expanded) {
  const when = r._ts ? fmtTime(r._ts) : "";
  const head = `${r.ok ? "✔" : "✖"} ${escapeHtml(r.profile_name || r.profile || "scan")} <span class="muted">${escapeHtml(when)}${r.duration_s !== undefined ? ` · ${r.duration_s}s` : ""}</span>`;
  if (!r.ok) {
    const priv = r.needs_privilege
      ? `<div class="lab-lesson"><div>${escapeHtml(r.explanation || "")}</div>
           <div style="margin-top:0.3rem;">Run this once in a terminal, then try again:</div>
           <code class="lab-cmd" onclick="labCopy(this.textContent)" title="Click to copy">${escapeHtml(r.enable_hint || "")}</code></div>`
      : "";
    return `<details class="lab-result lab-result-err" ${expanded ? "open" : ""}><summary>${head}</summary>
      <div class="lab-f lab-f-warn">${escapeHtml(r.error || "Scan failed")}</div>${priv}</details>`;
  }
  const findings = (r.findings || [])
    .map((f) => `<div class="lab-f ${LAB_LEVEL_CLS[f.level] || "lab-f-info"}"><b>${escapeHtml(f.title)}</b><div>${escapeHtml(f.detail)}</div></div>`)
    .join("");
  const ports = (r.ports || []).map(labPortLesson).join("");
  const os = (r.os_matches || []).length
    ? `<div class="card-label">OS candidates</div><ul class="lab-list">${r.os_matches.map((m) => `<li>${escapeHtml(m.name)} <span class="muted">${m.accuracy}%</span></li>`).join("")}</ul>`
    : "";
  const hops = (r.hops || []).length
    ? `<div class="card-label">Route</div><ol class="lab-list">${r.hops.map((h) => `<li>${escapeHtml(h.ip)} <span class="muted">${escapeHtml(h.rtt ? h.rtt + " ms" : "")}</span></li>`).join("")}</ol>`
    : "";
  const names = r.names
    ? `<div class="topo-kv"><div class="k">Reverse DNS</div><div>${escapeHtml(r.names.reverse_dns || "—")}</div><div class="k">mDNS</div><div>${escapeHtml(r.names.mdns || "—")}</div><div class="k">NetBIOS</div><div>${escapeHtml(r.names.netbios || "—")}</div></div>`
    : "";
  const warn = r.warnings ? `<div class="muted" style="font-size:10.5px;">nmap said: ${escapeHtml(r.warnings)}</div>` : "";
  return `<details class="lab-result" ${expanded ? "open" : ""}><summary>${head}</summary>
      <code class="lab-cmd" onclick="labCopy(this.textContent)" title="This is the exact command RADAR ran — click to copy and try it yourself">${escapeHtml(r.command || "")}</code>
      ${findings}
      ${names}
      ${ports ? `<div class="card-label">Open ports — click one to learn what it is</div>${ports}` : ""}
      ${os}${hops}${warn}
      ${r.raw_output ? `<details class="lab-raw"><summary>Raw tool output (what you'd see in a terminal)</summary><pre>${escapeHtml(r.raw_output)}</pre></details>` : ""}
    </details>`;
}

function labRenderScanMenu(node) {
  const ip = node.ip;
  const profiles = labAllowedProfiles(node);
  if (!profiles.length) return `<div class="muted">Loading scan menu…</div>`;
  const running = lab.running[ip] || new Set();
  const learner = state.learnerMode;
  const rows = profiles
    .map((p) => {
      const isRunning = running.has(p.id);
      const btn = p.available
        ? `<button class="btn btn-sm ${isRunning ? "" : "btn-cyan"}" ${isRunning ? "disabled" : ""} onclick="labRun('${escapeHtml(ip)}','${p.id}')">${isRunning ? "Running…" : "Run"}</button>`
        : `<button class="btn btn-sm" disabled title="${escapeHtml(p.blocked_reason)}">Locked</button>`;
      const cmd = (p.command_preview || "").replace("<target>", ip);
      const locked = !p.available && p.needs_raw
        ? `<div class="lab-f lab-f-warn"><b>Locked: needs raw-socket permission.</b><div>${escapeHtml(lab.privileges?.explanation || "")}</div>
             <code class="lab-cmd" onclick="labCopy(this.textContent)" title="Click to copy">${escapeHtml(lab.privileges?.enable_hint || "")}</code>
             <div class="muted">After running it, reload this page.</div></div>`
        : !p.available
        ? `<div class="lab-f lab-f-warn">${escapeHtml(p.blocked_reason)}</div>`
        : "";
      return `<div class="lab-profile ${isRunning ? "running" : ""}">
          <div class="lab-profile-head">${btn}<b>${escapeHtml(p.name)}</b>
            <span class="badge ${LAB_NOISE_CLS[p.noise] || ""}" title="How noticeable this scan is on the network">noise: ${escapeHtml(p.noise)}</span></div>
          <details class="lab-teach" ${learner && !p.available ? "open" : ""}>
            <summary>${escapeHtml(p.what)}</summary>
            <div class="lab-lesson">
              <div><b>How it works:</b> ${escapeHtml(p.how)}</div>
              <div><b>What you learn:</b> ${escapeHtml(p.learn)}</div>
              <div><b>Tip:</b> ${escapeHtml(p.tip)}</div>
              <div><b>Command:</b> <code class="lab-cmd" onclick="labCopy(this.textContent)" title="Click to copy">${escapeHtml(cmd)}</code></div>
            </div>
            ${locked}
          </details>
        </div>`;
    })
    .join("");
  const basicIds = profiles.filter((p) => ["names", "ping", "quick", "services"].includes(p.id) && p.available).map((p) => p.id);
  const runBasics = basicIds.length > 1
    ? `<button class="btn btn-sm btn-amber" onclick='labRunSequence(${JSON.stringify(ip)}, ${JSON.stringify(basicIds)})'>Run the basics in order (${basicIds.length})</button>`
    : "";
  const notice = lab.notice && !localStorage.getItem("radar_lab_notice_ack") && node.role !== "host"
    ? `<div class="lab-f lab-f-warn"><b>Before you scan</b><div>${escapeHtml(lab.notice)}</div>
         <button class="btn btn-sm" style="margin-top:0.3rem;" onclick="labDismissNotice()">Understood</button></div>`
    : "";
  return `${notice}<div class="row-gap">${runBasics}</div><div class="lab-profiles">${rows}</div>`;
}

/* ---------- main render ---------- */

function renderNodeInspector(topology, force = false) {
  const box = document.getElementById("topo-inspector");
  if (!box) return;
  const nodes = topology?.nodes || [];
  let node = nodes.find((n) => n.id === state.selectedNodeId);
  if (!node && nodes.length) {
    node = nodes.find((n) => n.role === "host") || nodes[0];
    state.selectedNodeId = node.id;
  }
  if (!node) {
    box.innerHTML = `<div class="muted">No topology nodes available yet.</div>`;
    return;
  }
  // Merge table-only fields (hostname etc.) captured by renderNetwork.
  node = { ...(state.topoNodesById?.get(node.id) || {}), ...node };

  if (!lab.profiles) labEnsureProfiles().then(() => state.latest?.topology && renderNodeInspector(state.latest.topology, true));
  const ip = node.ip;
  const scannable = labIsScannableIp(ip);
  if (scannable) labLoadHistory(ip);
  if (node.role === "gateway" && node.mac) labLoadGeocache();

  const nav = labNavList(topology);
  const navIdx = nav.findIndex((n) => n.id === node.id);

  const sig = JSON.stringify([
    node.id, node.state, node.label, node.hostname, node.trusted, node.scanned_at, (node.ports || []).length,
    node.os_guess, node.threat_status, node.device_type, lab.version, state.learnerMode, nav.length, navIdx,
    JSON.stringify(autolab.status?.devices?.[ip] || null),
  ]);
  if (!force && box.dataset.sig === sig) return;
  // Don't clobber the label input while the user is typing in it.
  if (!force && box.contains(document.activeElement) && document.activeElement.tagName === "INPUT") return;
  box.dataset.sig = sig;

  const nodeChanged = lab.lastNodeId !== node.id;
  lab.lastNodeId = node.id;
  const color = roleColor(node.role);
  const ports = node.ports || [];
  const titleLabel =
    node.role === "host"
      ? `THIS MACHINE (YOU) — ${node.label}`
      : node.role === "gateway"
      ? `ROUTER (GATEWAY) — ${node.ip}`
      : node.role === "app_egress"
      ? `OUTBOUND APP — ${node.label}`
      : node.label || node.ip;

  const expKey = `${node.id}|${node.scanned_at || ""}|${node.hostname || ""}|${ports.length}|${node.state || ""}`;
  const exp = lab.explainCache[expKey];
  if (!exp) labLoadExplain(node, expKey);
  const suggested = (exp?.suggested_scans || [])
    .map((id) => (lab.profiles || []).find((p) => p.id === id))
    .filter((p) => p && p.available && scannable);
  const lessonHtml = exp && !exp.loading
    ? `<div class="lab-card lab-whatis">
         <div class="card-label">What is this?</div>
         <div>${escapeHtml(exp.summary || "")}</div>
         ${exp.clues?.length ? `<div class="card-label" style="margin-top:0.35rem;">Clues RADAR has so far</div><ul class="lab-list">${exp.clues.map((c) => `<li>${escapeHtml(c)}</li>`).join("")}</ul>` : ""}
         ${exp.state_meaning ? `<div class="muted" style="margin-top:0.25rem;">State <b>${escapeHtml(node.state)}</b>: ${escapeHtml(exp.state_meaning)}</div>` : ""}
         ${suggested.length ? `<div class="row-gap" style="margin-top:0.4rem;"><span class="muted">Try next:</span>${suggested.map((p) => `<button class="btn btn-sm btn-cyan" onclick="labRun('${escapeHtml(ip)}','${p.id}')">${escapeHtml(p.name)}</button>`).join("")}</div>` : ""}
       </div>`
    : `<div class="lab-card muted">Working out what this device is…</div>`;

  const kvRows = [
    ["Role", `<span class="badge" style="color:${color};border-color:${color}">${escapeHtml(node.display_tag || (node.role || "").toUpperCase())}</span>`],
    ["IP / Scope", `<b>${escapeHtml(node.ip || "-")}</b>`],
  ];
  if (node.hostname && node.hostname !== node.label) kvRows.push(["Hostname", escapeHtml(node.hostname)]);
  if (node.direction) kvRows.push(["Direction", `<span class="badge ${node.direction === "inbound" ? "badge-amber" : "badge-cyan"}">${node.direction === "inbound" ? "INBOUND (-> YOU)" : "OUTBOUND (YOU ->)"}</span>`]);
  if (node.mac) kvRows.push(["MAC", escapeHtml(node.mac)]);
  if (node.ipv6_addrs && node.ipv6_addrs.length) kvRows.push(["IPv6", escapeHtml(node.ipv6_addrs.slice(0, 3).join(", "))]);
  if (node.device_type) {
    const dm = deviceTypeMeta(node.device_type);
    kvRows.push(["Device Type", `<span class="badge ${dm.cls}">${dm.tag}</span> <span class="muted">(best guess)</span>`]);
  }
  if (node.vendor) kvRows.push(["Vendor", escapeHtml(node.vendor)]);
  if (node.ssdp_server) kvRows.push(["UPnP / SSDP", escapeHtml(node.ssdp_server)]);
  if (node.os_guess) kvRows.push(["OS Guess", escapeHtml(node.os_guess)]);
  if (node.iface) kvRows.push(["Interface", escapeHtml(node.iface)]);
  if (node.state) {
    const stCls = node.state === "REACHABLE" ? "badge-green" : node.state === "OFFLINE" ? "badge-red" : "badge-amber";
    kvRows.push(["State", `<span class="badge ${stCls}">${escapeHtml(node.state)}</span>`]);
  }
  if (node.first_seen) kvRows.push(["First Seen", `${fmtTime(node.first_seen)} (${fmtAge(node.first_seen)})`]);
  if (node.last_seen) kvRows.push(["Last Seen", `${fmtTime(node.last_seen)} (${fmtAge(node.last_seen)})`]);
  if (node.subtitle) kvRows.push(["Subnet", escapeHtml(node.subtitle)]);
  if (node.listening_count !== undefined) kvRows.push(["Listening", `${node.listening_count} port(s) on this machine`]);
  if (node.conn_count) kvRows.push(["Sockets", `${node.conn_count} active socket(s)`]);
  if (node.processes && node.processes.length) kvRows.push(["Local App", escapeHtml(node.processes.join(", "))]);
  if (node.ports_seen && node.ports_seen.length) kvRows.push(["Remote Ports", escapeHtml(node.ports_seen.join(", "))]);
  if (node.anomalies && node.anomalies.length) kvRows.push(["Anomalies", `<span class="badge badge-red">${escapeHtml(node.anomalies.join(", "))}</span>`]);
  if (node.threat_status) kvRows.push(["Threat", `${statusBadge(node.threat_status)} (score ${node.threat_score ?? 0})`]);
  if (node.security_flags && node.security_flags.length) kvRows.push(["Flags", `<span class="badge badge-red">${escapeHtml(node.security_flags.join(", "))}</span>`]);

  const rdapBtnHtml = ["external", "inbound", "threat"].includes(node.role) && node.ip
    ? `<button class="btn btn-sm" onclick="enrichActor('${escapeHtml(node.ip)}')" title="Ask the regional internet registry who owns this IP">Who owns this IP? (RDAP)</button>`
    : "";
  const canContain = ["external", "inbound", "threat", "lan"].includes(node.role) && node.ip && !node.is_gateway;
  const containBtnHtml = canContain
    ? `<button class="btn btn-sm btn-red" onclick="actorAction('${escapeHtml(node.ip)}','ban')">Ban IP</button><button class="btn btn-sm" onclick="actorAction('${escapeHtml(node.ip)}','allowlist')">Allowlist</button>`
    : "";
  const profileBtn = scannable && ["lan", "gateway", "host"].includes(node.role)
    ? `<button class="btn btn-sm" onclick="inspectDeviceProfile('${escapeHtml(ip)}')" title="Grab SSH/TLS/HTTP banners & UPnP description">Banner Deep Profile</button>`
    : "";
  const typeOptions = ["unknown", "pc", "phone", "tv", "iot", "printer", "network"]
    .map((t) => `<option value="${t}" ${node.device_type === t ? "selected" : ""}>${t.toUpperCase()}</option>`)
    .join("");
  const lanMetaHtml = node.role === "lan" && node.mac
    ? `<div class="row-gap">
         <select id="sel-node-type" class="input-sm" title="Correct the device type">${typeOptions}</select>
         <input type="text" id="inp-node-label" class="input-sm" style="flex:1;min-width:95px;" value="${escapeHtml(node.label === node.ip ? "" : node.label || "")}" placeholder="Name it (e.g. Living Room TV)" />
         <button class="btn btn-sm" id="btn-save-lan-meta">${node.trusted ? "Trusted ✓" : "Save / Trust"}</button>
       </div>`
    : "";

  let routerGeoHtml = "";
  if (node.role === "gateway" && node.mac) {
    const geo = lab.geocache[node.mac];
    const srcBadge = { auto: "badge-green", manual: "badge-cyan", unresolved: "badge-amber" };
    const placeStr = geo ? [geo.city, geo.region, geo.country].filter(Boolean).join(", ") : "";
    const coordStr = geo && geo.lat != null && geo.lon != null ? `${Number(geo.lat).toFixed(4)}, ${Number(geo.lon).toFixed(4)}` : "";
    const mapLink = coordStr
      ? ` &middot; <a href="https://www.openstreetmap.org/?mlat=${geo.lat}&mlon=${geo.lon}#map=15/${geo.lat}/${geo.lon}" target="_blank" rel="noopener">map</a>`
      : "";
    const known = geo && (geo.label || placeStr || coordStr);
    routerGeoHtml = `<div class="lab-card">
        <div class="card-label">📍 Router Location${geo ? ` <span class="badge ${srcBadge[geo.source] || "badge-amber"}">${escapeHtml(geo.source || "unresolved")}</span>` : ""}${node.ssid ? ` <span class="muted">· Wi-Fi: ${escapeHtml(node.ssid)}</span>` : ""}</div>
        ${known
          ? `<div><b>${escapeHtml(geo.label || placeStr || "Unnamed location")}</b></div>
             ${placeStr && geo.label ? `<div class="muted">${escapeHtml(placeStr)}</div>` : ""}
             ${coordStr ? `<div class="muted">${coordStr}${mapLink}</div>` : ""}`
          : `<div class="muted">Not geo-tagged yet. RADAR can suggest an approximate city from a one-time public-IP lookup, or you can pin it exactly yourself.</div>`}
        <div class="row-gap" style="margin-top:0.35rem;">
          ${!geo || !known ? `<button class="btn btn-sm btn-cyan" id="btn-locate-geo">Locate this router</button>` : ""}
          <button class="btn btn-sm" id="btn-edit-geo">${known ? "Edit" : "Set manually"}</button>
          ${known ? `<button class="btn btn-sm btn-red" id="btn-forget-geo">Forget</button>` : ""}
        </div>
        <div id="geo-edit-box" class="row-gap" style="display:none;margin-top:0.4rem;">
          <input type="text" id="inp-geo-label" class="input-sm" style="flex:1;min-width:95px;" placeholder="Label (e.g. Home, Office)" value="${escapeHtml(geo?.label || "")}" />
          <input type="text" id="inp-geo-lat" class="input-sm" style="width:72px;" placeholder="lat" value="${geo?.lat ?? ""}" />
          <input type="text" id="inp-geo-lon" class="input-sm" style="width:72px;" placeholder="lon" value="${geo?.lon ?? ""}" />
          <button class="btn btn-sm btn-cyan" id="btn-save-geo">Save</button>
        </div>
      </div>`;
  }

  let knownPortsHtml = "";
  if (node.role === "app_egress") {
    const peers = node.peers || [];
    knownPortsHtml = `<div class="lab-card">
        <div class="card-label">Remote servers ${escapeHtml(node.label)} is talking to (${peers.length})</div>
        ${peers
          .map(
            (pr) => `<div class="topo-port-item" style="display:flex;justify-content:space-between;align-items:center;gap:0.4rem;">
              <div><b>${escapeHtml(pr.ip)}</b>${pr.hostname ? ` <span class="muted">(${escapeHtml(pr.hostname)})</span>` : ""}<div class="muted" style="font-size:10px;">ports: ${escapeHtml((pr.ports || []).join(", "))} &middot; ${pr.count} conn</div></div>
              <button class="btn btn-sm" onclick="enrichActor('${escapeHtml(pr.ip)}')">RDAP</button>
            </div>`
          )
          .join("")}</div>`;
  } else if (["lan", "gateway", "host"].includes(node.role)) {
    knownPortsHtml = `<div class="lab-card">
        <div class="card-label">Known open ports (${ports.length})${node.scanned_at ? ` <span class="muted">· last scan ${fmtTime(node.scanned_at)}</span>` : ""}</div>
        ${ports.length ? ports.map(labPortLesson).join("") : `<div class="muted">${node.scanned_at ? "No open ports found so far — normal for phones and firewalled laptops." : "Not port-scanned yet. Run “Quick Port Scan” below."}</div>`}
      </div>`;
  }

  const results = scannable ? lab.results[ip] || [] : [];
  const runningNow = scannable ? [...(lab.running[ip] || [])] : [];
  const runningHtml = runningNow.length
    ? `<div class="lab-f lab-f-info lab-running"><b>Running:</b> ${runningNow.map((id) => escapeHtml((lab.profiles || []).find((p) => p.id === id)?.name || id)).join(", ")}<div class="muted">Results appear below when finished. Bigger scans can take a few minutes.</div></div>`
    : "";
  const al = scannable ? autolab.status?.devices?.[ip] : null;
  const alHtml = al
    ? `<div class="lab-f ${al.state === "running" ? "lab-f-info lab-running" : al.state === "done" ? "lab-f-ok" : "lab-f-warn"}"><b>Auto-Lab: ${escapeHtml(al.state)}</b>${al.current ? ` — now running ${escapeHtml(labProfileName(al.current))}` : ""}
         <div class="muted">${al.done_profiles.length} scan(s) finished${al.skipped.length ? `, ${al.skipped.length} skipped (${escapeHtml([...new Set(al.skipped.map((x) => x.why))].join(", "))})` : ""}</div></div>`
    : "";
  const resultsHtml = results.length
    ? results.slice(0, 12).map((r) => labRenderResult(r, r._ts === (lab.openTs[ip] ?? results[0]._ts))).join("")
    : `<div class="muted">No scans run on this device yet.</div>`;

  const scanLabHtml = scannable
    ? `<div class="lab-card">
         <div class="card-label">Scan Lab — pick any scan</div>
         ${labRenderScanMenu(node)}
       </div>
       <div class="lab-card">
         <div class="card-label">Results &amp; history for ${escapeHtml(ip)}</div>
         ${alHtml}${runningHtml}${resultsHtml}
       </div>`
    : `<div class="lab-card muted">This node has no single IP address to scan (it groups several peers or a subnet). Pick one of its peers instead.</div>`;

  const prevScroll = nodeChanged ? 0 : box.scrollTop;
  box.innerHTML = `
    <div class="lab-nav">
      <button class="btn btn-sm" onclick="labStep(-1)" title="Previous device ( [ )">&#9664;</button>
      <span class="muted">Device ${navIdx >= 0 ? navIdx + 1 : "–"} of ${nav.length}</span>
      <button class="btn btn-sm" onclick="labStep(1)" title="Next device ( ] )">&#9654;</button>
    </div>
    <div style="display:flex;justify-content:space-between;align-items:center;gap:0.5rem;">
      <b style="color:${color};font-size:13px;">${escapeHtml(titleLabel)}</b>
    </div>
    ${lessonHtml}
    <div class="topo-kv">${kvRows.map(([k, v]) => `<div class="k">${k}</div><div>${v}</div>`).join("")}</div>
    <div class="row-gap">${profileBtn}${rdapBtnHtml}${containBtnHtml}</div>
    ${lanMetaHtml}
    ${routerGeoHtml}
    ${knownPortsHtml}
    ${scanLabHtml}
  `;
  box.scrollTop = prevScroll;

  if (lanMetaHtml) {
    document.getElementById("btn-save-lan-meta").addEventListener("click", async () => {
      const label = document.getElementById("inp-node-label").value.trim();
      const deviceType = document.getElementById("sel-node-type").value;
      await apiFetch("/api/network/device-meta", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ip: node.ip, mac: node.mac, trusted: !node.trusted, label, device_type: deviceType }),
      });
      await refreshAll();
    });
  }

  if (routerGeoHtml) {
    document.getElementById("btn-edit-geo")?.addEventListener("click", () => {
      const b = document.getElementById("geo-edit-box");
      b.style.display = b.style.display === "none" ? "flex" : "none";
    });
    document.getElementById("btn-locate-geo")?.addEventListener("click", async () => {
      await apiFetch("/api/network/geocache/locate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ mac: node.mac, ssid: node.ssid || "" }),
      });
      await labLoadGeocache(true);
    });
    document.getElementById("btn-save-geo")?.addEventListener("click", async () => {
      const label = document.getElementById("inp-geo-label").value.trim();
      const latVal = parseFloat(document.getElementById("inp-geo-lat").value);
      const lonVal = parseFloat(document.getElementById("inp-geo-lon").value);
      await apiFetch("/api/network/geocache/save", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          mac: node.mac,
          ssid: node.ssid || "",
          label: label || null,
          lat: Number.isNaN(latVal) ? null : latVal,
          lon: Number.isNaN(lonVal) ? null : lonVal,
        }),
      });
      await labLoadGeocache(true);
    });
    document.getElementById("btn-forget-geo")?.addEventListener("click", async () => {
      await apiFetch(`/api/network/geocache/${encodeURIComponent(node.mac)}`, { method: "DELETE" });
      await labLoadGeocache(true);
    });
  }
}

/* keyboard: [ and ] step through devices while on the Network tab */
document.addEventListener("keydown", (e) => {
  if (!document.getElementById("tab-network")?.classList.contains("active")) return;
  if (["INPUT", "TEXTAREA", "SELECT"].includes(document.activeElement?.tagName)) return;
  if (e.key === "]") window.labStep(1);
  if (e.key === "[") window.labStep(-1);
});

/* ---------- Auto-Lab (server-side sweep of every scan over every device) ---------- */

const autolab = { status: null, timer: null, seen: {} };

function labProfileName(id) {
  return (lab.profiles || []).find((p) => p.id === id)?.name || id;
}

function autolabFmtDur(sec) {
  if (!isFinite(sec) || sec <= 0) return "";
  const m = Math.round(sec / 60);
  return m < 60 ? `${m} min` : `${Math.floor(m / 60)} h ${m % 60} min`;
}

function renderAutolabPanel() {
  const st = autolab.status;
  const panel = document.getElementById("autolab-panel");
  if (!panel || !st) return;
  const btn = document.getElementById("btn-autolab");
  panel.classList.toggle("running", st.running);
  btn.textContent = st.running ? "Stop Auto-Lab" : "Start Auto-Lab";
  btn.classList.toggle("btn-red", st.running);
  btn.classList.toggle("btn-amber", !st.running);
  const devs = Object.values(st.devices || {});
  const scansDone = devs.reduce((a, d) => a + d.done_profiles.length + d.skipped.length, 0);
  const totalScans = Math.max(1, st.total * Math.max(1, (st.profiles || []).length));
  const pct = st.total ? Math.min(100, (100 * scansDone) / totalScans) : 0;
  document.getElementById("autolab-fill").style.width = `${st.running || st.done ? pct.toFixed(1) : 0}%`;
  const running = devs.filter((d) => d.state === "running");
  const elapsed = st.started_at ? (st.finished_at || Date.now() / 1000) - st.started_at : 0;
  const eta = st.running && scansDone > 0 ? autolabFmtDur((elapsed / scansDone) * (totalScans - scansDone)) : "";
  const locked = Object.keys(st.skipped_profiles || {});
  const lockedTxt = locked.length ? ` · not run (locked): ${locked.map(labProfileName).join(", ")}` : "";
  let txt;
  if (!st.started_at) txt = "Idle. Start it to scan every live device with every available scan.";
  else if (st.running)
    txt = `${st.done}/${st.total} devices finished · ${scansDone}/${totalScans} scans · ${elapsed ? autolabFmtDur(elapsed) || "<1 min" : ""} elapsed${eta ? ` · about ${eta} left` : ""}${lockedTxt}` +
      (running.length ? ` · now: ${running.map((d) => `${d.ip} (${labProfileName(d.current)})`).join(", ")}` : "");
  else
    txt = `Auto-Lab ${escapeHtml(st.message)}: ${st.done}/${st.total} devices, ${st.scans_run} scans run in ${autolabFmtDur(elapsed) || "<1 min"}${lockedTxt}. Click any device to read its results.`;
  document.getElementById("autolab-text").textContent = txt;
}

async function autolabPoll() {
  try {
    autolab.status = await apiFetch("/api/network/autolab/status");
  } catch {
    return;
  }
  // Any device whose scans advanced gets its Device Lab history refreshed.
  const sel = state.latest?.topology?.nodes?.find((n) => n.id === state.selectedNodeId);
  let changed = false;
  for (const [ip, d] of Object.entries(autolab.status.devices || {})) {
    if (autolab.seen[ip] !== d.updated_at) {
      if (autolab.seen[ip] !== undefined) {
        lab.historyLoaded.delete(ip);
        if (sel && sel.ip === ip) labReloadHistory(ip);
        changed = true;
      }
      autolab.seen[ip] = d.updated_at;
    }
  }
  renderAutolabPanel();
  if (changed) {
    lab.version++;
    if (state.latest) renderNetwork(state.latest);
  }
  clearTimeout(autolab.timer);
  autolab.timer = setTimeout(autolabPoll, autolab.status.running ? 3000 : 20000);
}

async function autolabStart(opts = {}) {
  await labEnsureProfiles();
  const body = {
    concurrency: parseInt(document.getElementById("autolab-conc")?.value || "3", 10),
    rescan_hours: parseFloat(document.getElementById("autolab-fresh")?.value || "24"),
    include_offline: Boolean(document.getElementById("autolab-offline")?.checked),
    ...opts,
  };
  const res = await apiFetch("/api/network/autolab/start", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (res.status) autolab.status = res.status;
  renderAutolabPanel();
  autolabPoll();
  return res;
}
window.autolabStart = autolabStart;
window.autolabIsRunning = () => Boolean(autolab.status?.running);

document.addEventListener("DOMContentLoaded", () => {
  document.getElementById("btn-autolab")?.addEventListener("click", async () => {
    if (autolab.status?.running) {
      await apiFetch("/api/network/autolab/stop", { method: "POST" });
      autolabPoll();
      return;
    }
    if (lab.notice && !localStorage.getItem("radar_lab_notice_ack")) {
      if (!confirm(lab.notice + "\n\nStart scanning every device?")) return;
      localStorage.setItem("radar_lab_notice_ack", "1");
    }
    const res = await autolabStart();
    showToast(res.ok ? `Auto-Lab started on ${res.status.total} device(s)` : res.error || "Auto-Lab failed to start", res.ok ? "ok" : "err");
  });
  setTimeout(autolabPoll, 1500);
});
