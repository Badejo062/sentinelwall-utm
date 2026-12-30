"use strict";
/**
 * SentinelWall UTM — hosted console auth (Wave 5).
 * Unified Threat Management
 *
 * Two credential kinds, both checked as SHA-256 hashes so raw
 * tokens never sit in the deployment's environment:
 *  - Device tokens: each enrolled agent authenticates ingest with
 *    its own per-device token. HOSTED_DEVICE_TOKENS is a JSON map
 *    of device_id -> sha256(token) hex, set by the owner at deploy
 *    time.
 *  - Viewer token: one owner-chosen token gates all read views.
 *    HOSTED_VIEWER_TOKEN_HASH is its sha256 hex.
 * If the env vars are absent, the corresponding door is CLOSED —
 * the functions answer 401/503 with an honest reason, never open.
 */
const crypto = require("crypto");

function sha256Hex(value) {
  return crypto.createHash("sha256").update(String(value)).digest("hex");
}

function safeEqual(a, b) {
  const ba = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

function bearer(event) {
  const headers = event.headers || {};
  const raw = headers.authorization || headers.Authorization || "";
  const match = /^Bearer\s+(.+)$/i.exec(raw);
  return match ? match[1].trim() : null;
}

function deviceTokens() {
  try {
    return JSON.parse(process.env.HOSTED_DEVICE_TOKENS || "{}");
  } catch {
    return {};
  }
}

function deviceAuthorized(event, deviceId) {
  const token = bearer(event);
  if (!token || !deviceId) return false;
  const expected = deviceTokens()[deviceId];
  if (!expected) return false;
  return safeEqual(sha256Hex(token), expected);
}

function viewerConfigured() {
  return Boolean(process.env.HOSTED_VIEWER_TOKEN_HASH);
}

function viewerAuthorized(event) {
  const token = bearer(event);
  if (!token || !viewerConfigured()) return false;
  return safeEqual(sha256Hex(token),
                   process.env.HOSTED_VIEWER_TOKEN_HASH);
}

module.exports = { sha256Hex, safeEqual, bearer, deviceAuthorized,
                   viewerConfigured, viewerAuthorized };
