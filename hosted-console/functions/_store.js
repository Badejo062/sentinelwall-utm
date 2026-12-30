"use strict";
/**
 * SentinelWall UTM — hosted console report storage (Wave 5).
 *
 * Preferred store: Netlify Blobs (the @netlify/blobs package is a
 * declared dependency in package.json), which persists reports
 * across invocations. If Blobs is unavailable in the running
 * environment, the adapter falls back to in-process memory and
 * says so in every response (`storage: "memory"`) — memory reports
 * vanish when the function instance recycles, so that mode is
 * demo-grade and is never presented as durable.
 */
const memory = new Map();
let blobsStore = null;
let blobsTried = false;

function getBlobs() {
  if (!blobsTried) {
    blobsTried = true;
    try {
      const { getStore } = require("@netlify/blobs");
      blobsStore = getStore("sentinelwall-reports");
    } catch {
      blobsStore = null;
    }
  }
  return blobsStore;
}

async function putReport(deviceId, report) {
  const blobs = getBlobs();
  if (blobs) {
    await blobs.setJSON(deviceId, report);
    return "blobs";
  }
  memory.set(deviceId, report);
  return "memory";
}

async function getReport(deviceId) {
  const blobs = getBlobs();
  if (blobs) {
    return (await blobs.get(deviceId, { type: "json" })) || null;
  }
  return memory.get(deviceId) || null;
}

async function listDeviceIds() {
  const blobs = getBlobs();
  if (blobs) {
    const { blobs: entries } = await blobs.list();
    return { ids: entries.map((e) => e.key), storage: "blobs" };
  }
  return { ids: [...memory.keys()], storage: "memory" };
}

module.exports = { putReport, getReport, listDeviceIds };
