"use strict";
/**
 * SentinelWall UTM — central console front end (Wave 5).
 *
 * Talks only to this deployment's own functions. The viewer token
 * lives in sessionStorage (gone when the tab closes). Identifiers
 * render MASKED by default everywhere (DEC-07): the device list
 * only ever receives masked values, and the detail view masks the
 * full report client-side until the owner clicks reveal; leaving
 * the view re-renders masked.
 */
const BULLET = "••";

function maskMac(mac) {
  if (!mac) return "—";
  const groups = String(mac).replace(/-/g, ":").split(":");
  if (groups.length < 4) return BULLET.repeat(3);
  const up = groups.map((g) => g.toUpperCase());
  return [...up.slice(0, 2),
          ...Array(up.length - 3).fill(BULLET),
          up[up.length - 1]].join(":");
}

function maskDeviceId(id) {
  if (!id) return "—";
  if (id.length <= 8) return BULLET.repeat(4);
  return id.slice(0, 4) + BULLET.repeat(3) + id.slice(-4);
}

function maskIp(ip) {
  if (!ip) return "—";
  if (ip.includes(".")) {
    const parts = ip.split(".");
    if (parts.length === 4) {
      return `${parts[0]}.${BULLET}.${BULLET}.${parts[3]}`;
    }
    return BULLET.repeat(3);
  }
  if (ip.includes(":")) {
    const parts = ip.split(":");
    if (parts.length >= 3) {
      return `${parts[0]}:${BULLET}:${parts[parts.length - 1]}`;
    }
  }
  return BULLET.repeat(3);
}

function esc(value) {
  return String(value == null ? "" : value).replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[c]));
}

function token() {
  return sessionStorage.getItem("sw-viewer-token") || "";
}

async function api(path) {
  const resp = await fetch(path, {
    headers: { Authorization: `Bearer ${token()}` },
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    throw new Error(data.error || `request failed (${resp.status})`);
  }
  return data;
}

function show(id) {
  for (const section of ["token-card", "devices-card", "detail-card"]) {
    document.getElementById(section)
      .classList.toggle("hidden", section !== id);
  }
}

let currentReport = null;
let revealed = false;

function renderDetail() {
  const report = currentReport;
  const d = report.device || {};
  let ips = [];
  try { ips = JSON.parse(d.ips || "[]"); } catch { ips = []; }
  const shown = revealed
    ? { id: d.device_id, mac: d.mac, ips: ips.join(", ") }
    : { id: maskDeviceId(d.device_id), mac: maskMac(d.mac),
        ips: ips.map(maskIp).join(", ") };
  const alerts = (report.alerts || []).map((a) => `
    <tr><td>${esc(a.severity)}</td><td>${esc(a.engine)}</td>
    <td>${esc(a.title)}</td></tr>`).join("");
  document.getElementById("detail-title").textContent =
    d.hostname || "Device";
  document.getElementById("detail-body").innerHTML = `
    <div class="score">${esc(report.risk_score)} / 100</div>
    <table>
      <tr><th>Hostname</th><td>${esc(d.hostname)}</td></tr>
      <tr><th>Operating system</th><td>${esc(d.os)} — ${esc(d.os_version)}</td></tr>
      <tr><th>Device ID</th><td><code>${esc(shown.id)}</code></td></tr>
      <tr><th>MAC address</th><td><code>${esc(shown.mac)}</code></td></tr>
      <tr><th>IP addresses</th><td><code>${esc(shown.ips)}</code></td></tr>
      <tr><th>Agent version</th><td>${esc(d.agent_version)}</td></tr>
      <tr><th>Last report received</th>
          <td>${esc(report.received_at
              ? new Date(report.received_at * 1000).toLocaleString()
              : "—")}</td></tr>
    </table>
    <h3>Recent alerts (${(report.alerts || []).length})</h3>
    <table><tr><th>Severity</th><th>Engine</th><th>Title</th></tr>
    ${alerts || '<tr><td colspan="3">No alerts in this report.</td></tr>'}
    </table>`;
  document.getElementById("reveal-btn").textContent =
    revealed ? "Hide full details" : "Show full details";
}

async function loadDevices() {
  const data = await api("/.netlify/functions/devices");
  const note = document.getElementById("storage-note");
  note.textContent = data.storage === "memory"
    ? "Storage note: this deployment is running without Netlify "
      + "Blobs, so reports are held in function memory only and "
      + "can vanish when the function recycles (demo-grade)."
    : "";
  const list = document.getElementById("device-list");
  if (!data.devices.length) {
    list.innerHTML = "<p>No devices have reported yet. A device "
      + "appears here only after its owner enables hosted sync on "
      + "that machine and a report is sent — this page never shows "
      + "sample devices.</p>";
  } else {
    list.innerHTML = `<table>
      <tr><th>Device</th><th>MAC</th><th>IPs</th><th>Risk</th>
      <th>Alerts in report</th><th>Last report</th></tr>
      ${data.devices.map((d) => `
        <tr class="device-row" data-ref="${esc(d.ref)}">
          <td><strong>${esc(d.hostname)}</strong><br>
              <code>${esc(d.device_id_masked)}</code><br>
              <span class="muted">${esc(d.os)}</span></td>
          <td><code>${esc(d.mac_masked)}</code></td>
          <td><code>${esc(d.ips_masked.join(", "))}</code></td>
          <td>${esc(d.risk_score)} / 100</td>
          <td>${esc(d.alerts_open)}</td>
          <td>${esc(d.received_at
              ? new Date(d.received_at * 1000).toLocaleString()
              : "—")}</td>
        </tr>`).join("")}
    </table>`;
    list.querySelectorAll(".device-row").forEach((row) => {
      row.addEventListener("click", async () => {
        const data = await api(
          `/.netlify/functions/device?ref=${row.dataset.ref}`);
        currentReport = data.report;
        revealed = false; // every entry to detail starts masked
        renderDetail();
        show("detail-card");
      });
    });
  }
  show("devices-card");
}

document.getElementById("token-go").addEventListener("click", async () => {
  const value = document.getElementById("viewer-token").value.trim();
  const error = document.getElementById("token-error");
  error.textContent = "";
  if (!value) {
    error.textContent = "Enter the viewer token.";
    return;
  }
  sessionStorage.setItem("sw-viewer-token", value);
  try {
    await loadDevices();
  } catch (err) {
    sessionStorage.removeItem("sw-viewer-token");
    error.textContent = err.message;
  }
});

document.getElementById("sign-out").addEventListener("click", () => {
  sessionStorage.removeItem("sw-viewer-token");
  currentReport = null;
  show("token-card");
});

document.getElementById("back-btn").addEventListener("click", () => {
  revealed = false;
  currentReport = null;
  loadDevices().catch(() => show("token-card"));
});

document.getElementById("reveal-btn").addEventListener("click", () => {
  revealed = !revealed;
  renderDetail();
});

if (token()) {
  loadDevices().catch(() => show("token-card"));
}
