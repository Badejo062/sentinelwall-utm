"use strict";
/**
 * Local tests for the Wave 5 hosted-console functions.
 * Run: node --test tests/hosted/
 * Covers: ingest auth (no token / wrong token / another device's
 * token / correct token), viewer gating, DEC-07 masking on the
 * device list, and the ref-based detail lookup.
 */
const test = require("node:test");
const assert = require("node:assert");
const path = require("path");

const FN = path.join(__dirname, "..", "..", "hosted-console",
                     "functions");
const { sha256Hex } = require(path.join(FN, "_auth.js"));
const ingest = require(path.join(FN, "ingest.js"));
const devices = require(path.join(FN, "devices.js"));
const device = require(path.join(FN, "device.js"));

const DEVICE_ID = "35a5dec5-3112-da21-92b8-5d23ff195cfc";
const DEVICE_TOKEN = "per-device-token-abc";
const VIEWER_TOKEN = "viewer-token-xyz";

process.env.HOSTED_DEVICE_TOKENS = JSON.stringify({
  [DEVICE_ID]: sha256Hex(DEVICE_TOKEN),
});
process.env.HOSTED_VIEWER_TOKEN_HASH = sha256Hex(VIEWER_TOKEN);

const PAYLOAD = {
  device: {
    device_id: DEVICE_ID, hostname: "testmac", os: "Darwin",
    os_version: "macOS 26", mac: "a4:83:e7:1b:22:2f",
    ips: JSON.stringify(["192.168.1.5"]), agent_version: "0.2.0",
    enrolled_at: 1, last_seen: 2,
  },
  risk_score: 85, risk_notes: [], alerts: [],
};

function event(method, { headers = {}, body = null, query = {} } = {}) {
  return { httpMethod: method, headers,
           body: body === null ? null : JSON.stringify(body),
           queryStringParameters: query };
}

test("ingest rejects a missing token", async () => {
  const res = await ingest.handler(event("POST", { body: PAYLOAD }));
  assert.equal(res.statusCode, 401);
});

test("ingest rejects a wrong token", async () => {
  const res = await ingest.handler(event("POST", {
    headers: { authorization: "Bearer nope" }, body: PAYLOAD }));
  assert.equal(res.statusCode, 401);
});

test("ingest rejects a token for a different device", async () => {
  const other = { ...PAYLOAD,
    device: { ...PAYLOAD.device, device_id: "another-device" } };
  const res = await ingest.handler(event("POST", {
    headers: { authorization: `Bearer ${DEVICE_TOKEN}` },
    body: other }));
  assert.equal(res.statusCode, 401);
});

test("ingest accepts the device's own token", async () => {
  const res = await ingest.handler(event("POST", {
    headers: { authorization: `Bearer ${DEVICE_TOKEN}` },
    body: PAYLOAD }));
  assert.equal(res.statusCode, 200);
  const parsed = JSON.parse(res.body);
  assert.equal(parsed.ok, true);
  // No Netlify Blobs in the test env: storage must honestly say so.
  assert.equal(parsed.storage, "memory");
});

test("devices list requires the viewer token", async () => {
  const res = await devices.handler(event("GET"));
  assert.equal(res.statusCode, 401);
});

test("devices list is masked (DEC-07)", async () => {
  const res = await devices.handler(event("GET", {
    headers: { authorization: `Bearer ${VIEWER_TOKEN}` } }));
  assert.equal(res.statusCode, 200);
  const parsed = JSON.parse(res.body);
  assert.equal(parsed.devices.length, 1);
  const row = parsed.devices[0];
  assert.equal(row.mac_masked, "A4:83:••:••:••:2F");
  assert.deepEqual(row.ips_masked, ["192.••.••.5"]);
  assert.ok(row.device_id_masked.startsWith("35a5"));
  // The list must not carry full identifiers anywhere.
  assert.ok(!res.body.includes("a4:83:e7:1b:22:2f"));
  assert.ok(!res.body.includes("192.168.1.5"));
  assert.ok(!res.body.includes(DEVICE_ID));
  assert.ok(row.ref && !row.ref.includes("dec5"));
});

test("device detail resolves by ref with viewer token", async () => {
  const list = await devices.handler(event("GET", {
    headers: { authorization: `Bearer ${VIEWER_TOKEN}` } }));
  const ref = JSON.parse(list.body).devices[0].ref;
  const res = await device.handler(event("GET", {
    headers: { authorization: `Bearer ${VIEWER_TOKEN}` },
    query: { ref } }));
  assert.equal(res.statusCode, 200);
  const parsed = JSON.parse(res.body);
  assert.equal(parsed.report.device.mac, "a4:83:e7:1b:22:2f");
});

test("device detail 404s honestly for unknown ref", async () => {
  const res = await device.handler(event("GET", {
    headers: { authorization: `Bearer ${VIEWER_TOKEN}` },
    query: { ref: "0000000000000000" } }));
  assert.equal(res.statusCode, 404);
});
