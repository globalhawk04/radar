/**
 * Drop-in Express/Node middleware for bolting websites onto RADAR.
 * Requires Node 18+ (built-in fetch). Zero external npm dependencies.
 */

function normalizeIp(raw) {
  const s = String(raw || "").trim();
  return s.startsWith("::ffff:") ? s.slice(7) : s;
}

function radarMiddleware({
  radarUrl = "http://127.0.0.1:8765",
  radarToken = "",
  site = "express-site",
  syncIntervalMs = 5000,
  trustProxy = false,
} = {}) {
  const baseUrl = radarUrl.replace(/\/+$/, "");
  let decisions = {};
  let lastSync = 0;

  async function maybeSync() {
    const now = Date.now();
    if (now - lastSync < syncIntervalMs) return;
    lastSync = now;
    try {
      const res = await fetch(`${baseUrl}/api/v1/sensor/decisions`, {
        headers: { "X-Radar-Token": radarToken },
      });
      if (res.ok) {
        const data = await res.json();
        decisions = data.decisions || {};
      }
    } catch (_) {
      // Fail open on telemetry outage
    }
  }

  function shipEvent(payload) {
    fetch(`${baseUrl}/api/v1/sensor/ingest`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Radar-Token": radarToken,
      },
      body: JSON.stringify(payload),
    }).catch(() => {});
  }

  return async function radarHandler(req, res, next) {
    await maybeSync();
    const peerIp = normalizeIp(req.socket?.remoteAddress || req.ip || "127.0.0.1");
    const xff = req.get("x-forwarded-for");
    const xri = req.get("x-real-ip");
    let clientIp = peerIp;
    if (trustProxy) {
      const fwd = (xff ? xff.split(",")[0].trim() : "") || (xri ? xri.trim() : "");
      if (fwd) clientIp = normalizeIp(fwd);
    }
    const status = decisions[clientIp] || decisions[peerIp];

    if (status === "banned") {
      return res.status(403).json({ detail: "Access denied by RADAR shield" });
    }

    if (status === "jailed") {
      try {
        const jailRes = await fetch(`${baseUrl}/jail${req.originalUrl}`, {
          method: req.method,
          headers: {
            "X-Forwarded-For": clientIp,
            "X-Radar-Site": site,
            "User-Agent": req.get("user-agent") || "",
          },
        });
        const body = await jailRes.text();
        return res.status(jailRes.status).send(body);
      } catch (_) {
        return res.status(403).send("Forbidden");
      }
    }

    if (status === "tarpitted") {
      await new Promise((r) => setTimeout(r, 2000));
    }

    res.on("finish", () => {
      shipEvent({
        site,
        peer_ip: peerIp,
        x_forwarded_for: req.get("x-forwarded-for") || null,
        x_real_ip: req.get("x-real-ip") || null,
        method: req.method,
        path: req.path || "/",
        query: req.originalUrl.includes("?") ? req.originalUrl.split("?")[1] : "",
        status_code: res.statusCode,
        user_agent: req.get("user-agent") || "",
        canary_triggered: false,
      });
    });

    return next();
  };
}

module.exports = { radarMiddleware };
