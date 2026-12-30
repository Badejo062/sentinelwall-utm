"use strict";
/**
 * GET /.netlify/functions/devices — the owner's device list.
 * Gated by the viewer token. Identifiers in this list are MASKED
 * server-side (DEC-07): the list response never carries a full
 * MAC, device ID, or IP. Devices are referenced by an opaque
 * `ref` (a hash prefix), so even the lookup key is not the ID.
 */
const { sha256Hex, viewerAuthorized, viewerConfigured } =
  require("./_auth");
const { getReport, listDeviceIds } = require("./_store");
const { maskMac, maskDeviceId, maskIp } = require("./_mask");

function json(statusCode, payload) {
  return { statusCode,
           headers: { "Content-Type": "application/json" },
           body: JSON.stringify(payload) };
}

exports.handler = async (event) => {
  if (event.httpMethod !== "GET") {
    return json(405, { ok: false, error: "GET only" });
  }
  if (!viewerConfigured()) {
    return json(503, { ok: false,
                       error: "viewer token is not configured on "
                              + "this deployment (HOSTED_VIEWER_TOKEN_HASH)" });
  }
  if (!viewerAuthorized(event)) {
    return json(401, { ok: false, error: "missing or wrong viewer token" });
  }
  const { ids, storage } = await listDeviceIds();
  const devices = [];
  for (const id of ids) {
    const report = await getReport(id);
    if (!report || !report.device) continue;
    const d = report.device;
    let ips = [];
    try { ips = JSON.parse(d.ips || "[]"); } catch { ips = []; }
    devices.push({
      ref: sha256Hex(d.device_id).slice(0, 16),
      device_id_masked: maskDeviceId(d.device_id),
      hostname: d.hostname,
      os: d.os,
      mac_masked: maskMac(d.mac),
      ips_masked: ips.map(maskIp),
      risk_score: report.risk_score,
      alerts_open: (report.alerts || []).length,
      received_at: report.received_at || null,
    });
  }
  return json(200, { ok: true, storage, devices });
};
