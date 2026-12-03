/* RADAR Home Sentry panel + threat-feed clearing. Uses app.js globals at call time. */

const sentryUi = { status: null, timer: null };

const SIM_NETS = ["192.0.2.", "198.51.100.", "203.0.113."];
function isSimulatedIp(ip) {
  return SIM_NETS.some((p) => String(ip || "").startsWith(p));
}
window.isSimulatedIp = isSimulatedIp;
window.simBadge = (ip) => (isSimulatedIp(ip) ? ` <span class="badge badge-sim" title="Created by Simulate / Self-Test — documentation-only IP, not a real attacker">SIMULATED</span>` : "");

function sentryTile(cls, title, html) {
  return `<div class="sentry-tile ${cls}"><h4>${title}</h4>${html}</div>`;
}

function renderSentry() {
  const st = sentryUi.status;
  const body = document.getElementById("sentry-body");
  if (!body || !st) return;
  const decoys = st.decoys_listening || [];
  const skipped = st.decoys_skipped || [];
  const c = st.counters || {};
  const tiles = [];

  tiles.push(
    sentryTile(
      st.active && decoys.length ? "ok" : "bad",
      st.active ? `Decoy tripwires: ${decoys.length} armed` : "Decoy tripwires: OFF",
      st.active
        ? `<div class="sentry-ports">${decoys.map((d) => `<span class="badge badge-green" title="${escapeHtml(d.service)}">${d.port}</span>`).join("")}</div>
           ${skipped.length ? `<div class="muted">Skipped: ${skipped.map((d) => `${d.port} (${escapeHtml(d.why)})`).join(", ")}</div>` : ""}
           <div class="muted">Any connection to these ports from another device is logged as a probe; 3+ within 2 min = port scan.</div>`
        : `<div>Sentry is not running. Restart RADAR (it starts automatically unless <code>RADAR_SENTRY=0</code>).</div>`
    )
  );
  tiles.push(
    sentryTile(
      st.inbound_watcher ? "ok" : "bad",
      `Inbound watcher: ${st.inbound_watcher ? "ON" : "OFF"}`,
      `<div>Checks every few seconds for other devices connecting to real services this machine exposes on all interfaces.</div>
       <div class="muted">Since start: ${c.decoy_hits || 0} decoy hit(s), ${c.scans || 0} scan(s), ${c.inbound || 0} inbound connection(s).</div>`
    )
  );

  let fwCls, fwHtml;
  if (st.firewall_armed && st.firewall_can_enforce) {
    fwCls = "ok";
    fwHtml = `<div><b>ARMED.</b> Devices that reach the ban score (${st.thresholds?.ban}) are dropped by nftables for 1 hour${st.auto_enforce ? " automatically" : " — but Auto-Enforce is OFF, so only manual bans apply"}.</div>`;
  } else if (st.firewall_armed && !st.firewall_can_enforce) {
    fwCls = "bad";
    fwHtml = `<div><b>Armed, but RADAR can't run nft.</b> Bans will fail. Grant passwordless nft (below) or run RADAR as root.</div>`;
  } else {
    fwCls = "warn";
    fwHtml = `<div><b>DRY-RUN.</b> Probes are detected, scored and alerted, but nothing is blocked — bans are only written to the Enforcement Log.</div>`;
  }
  if (!st.firewall_can_enforce) {
    fwHtml += `<div class="muted">To let RADAR block for real, allow only <code>nft</code> without a password, then tick <b>Arm nftables Firewall</b> above:</div>
      <code class="lab-cmd" onclick="labCopy(this.textContent)" title="Click to copy">echo "$USER ALL=(root) NOPASSWD: ${escapeHtml(st.nft_path || "/usr/sbin/nft")}" &gt; /tmp/radar-nft &amp;&amp; sudo visudo -cf /tmp/radar-nft &amp;&amp; sudo install -m 440 -o root /tmp/radar-nft /etc/sudoers.d/radar-nft</code>
      <div class="muted">Trade-off: any program running as you could then change firewall rules.</div>`;
  }
  tiles.push(sentryTile(fwCls, "Blocking (firewall)", fwHtml));

  const notifyOk = st.desktop_notify || st.webhook_configured;
  tiles.push(
    sentryTile(
      notifyOk ? "ok" : "warn",
      "Notifications",
      `<div>Desktop pop-ups: <b>${st.desktop_notify ? "ON" : "unavailable (no desktop session)"}</b></div>
       <div>Webhook (phone / Discord / ntfy): <b>${st.webhook_configured ? "configured" : "not set"}</b>${st.webhook_configured ? "" : ` — add one under <b>Settings ▾</b> to get alerts while you're away from this screen.`}</div>`
    )
  );

  const hits = st.recent_hits || [];
  tiles.push(
    `<div class="sentry-tile sentry-hits"><h4>Recent decoy hits (${hits.length})</h4>${
      hits.length
        ? `<div class="table-wrap" style="max-height:180px;"><table><thead><tr><th>Time</th><th>From</th><th>Decoy</th><th>What it sent</th></tr></thead><tbody>${hits
            .map(
              (h) =>
                `<tr><td>${fmtTime(h.ts)}</td><td><b>${escapeHtml(h.ip)}</b>${window.simBadge(h.ip)}</td><td>${h.port} <span class="muted">${escapeHtml(h.service)}</span></td><td class="wrap">${escapeHtml(h.sample || "—")}</td></tr>`
            )
            .join("")}</tbody></table></div>`
        : `<div class="muted">Nothing has touched a decoy yet. To test from another device: <code>nmap -p 2222,3389,5900 ${escapeHtml((st.self_ips || []).find((i) => !i.startsWith("127.") && !i.startsWith("172.")) || "this-machine-ip")}</code> — or press Run Self-Test.</div>`
    }</div>`
  );
  body.innerHTML = tiles.join("");
}

async function sentryPoll() {
  try {
    sentryUi.status = await apiFetch("/api/sentry/status");
    renderSentry();
  } catch {}
  clearTimeout(sentryUi.timer);
  sentryUi.timer = setTimeout(sentryPoll, 10000);
}

async function clearFeed(scope) {
  const msg =
    scope === "all"
      ? "Wipe the ENTIRE threat feed? This deletes all events, tracked actors, honeypot logs, enforcement history and their alerts. Real firewall bans are lifted first."
      : "Remove all simulated attacks and self-test data?";
  if (!confirm(msg)) return;
  const res = await apiFetch("/api/threats/clear", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ scope, include_alerts: true }),
  });
  const d = res.deleted || {};
  const n = Object.values(d).reduce((a, b) => a + (b || 0), 0);
  showToast(res.ok ? `Cleared ${n} record(s) (${scope === "all" ? "entire feed" : "simulated"})` : "Clear failed", res.ok ? "ok" : "err");
  await refreshAll();
  sentryPoll();
}

document.addEventListener("DOMContentLoaded", () => {
  document.getElementById("btn-clear-simulated")?.addEventListener("click", () => clearFeed("simulated"));
  document.getElementById("btn-clear-feed")?.addEventListener("click", () => clearFeed("all"));
  document.getElementById("btn-sentry-test")?.addEventListener("click", async () => {
    const res = await apiFetch("/api/sentry/test", { method: "POST" });
    showToast(`Self-test: fake scan from ${res.simulated_ip} → status ${res.actor?.status || "?"} (score ${res.actor?.score ?? "?"}). Use "Clear Simulated" to remove it.`, "ok");
    await refreshAll();
    sentryPoll();
  });
  setTimeout(sentryPoll, 1200);
});
