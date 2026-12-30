"use strict";
/**
 * GET /.netlify/functions/device?id=<device_id> — one device's
 * latest report, viewer-token gated. This is the only hosted
 * response carrying full identifiers, and the web UI still
 * renders them masked until the owner clicks reveal (DEC-07).
 */
const { sha256Hex, viewerAuthorized, viewerConfigured } =
  require("./_auth");
const { getReport, listDeviceIds } = require("./_store");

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
  const params = event.queryStringParameters || {};
  let report = null;
  if (params.id) {
    report = await getReport(params.id);
  } else if (params.ref) {
    const { ids } = await listDeviceIds();
    for (const candidate of ids) {
      if (sha256Hex(candidate).slice(0, 16) === params.ref) {
        report = await getReport(candidate);
        break;
      }
    }
  } else {
    return json(400, { ok: false,
                       error: "missing ?ref=<ref> (from the device "
                              + "list) or ?id=<device_id>" });
  }
  if (!report) {
    return json(404, { ok: false,
                       error: "no report has been received from "
                              + "that device yet" });
  }
  return json(200, { ok: true, report });
};
