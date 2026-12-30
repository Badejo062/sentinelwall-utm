"use strict";
/**
 * POST /.netlify/functions/ingest — an enrolled agent reports its
 * status. Authenticated with that device's own per-device token
 * (Authorization: Bearer). One device can only ever write its own
 * report: the token is checked against the device_id in the body.
 */
const { deviceAuthorized } = require("./_auth");
const { putReport } = require("./_store");

function json(statusCode, payload) {
  return { statusCode,
           headers: { "Content-Type": "application/json" },
           body: JSON.stringify(payload) };
}

exports.handler = async (event) => {
  if (event.httpMethod !== "POST") {
    return json(405, { ok: false, error: "POST only" });
  }
  let payload;
  try {
    payload = JSON.parse(event.body || "{}");
  } catch {
    return json(400, { ok: false, error: "body is not valid JSON" });
  }
  const device = payload.device || {};
  if (!device.device_id) {
    return json(400, { ok: false,
                       error: "payload has no device.device_id" });
  }
  if (!deviceAuthorized(event, device.device_id)) {
    return json(401, { ok: false,
                       error: "missing or wrong device token" });
  }
  const report = { ...payload, received_at: Date.now() / 1000 };
  const storage = await putReport(device.device_id, report);
  return json(200, { ok: true, storage,
                     received_at: report.received_at });
};
