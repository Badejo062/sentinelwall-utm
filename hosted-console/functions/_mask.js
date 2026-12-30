"use strict";
/**
 * Identifier masking for the hosted console (DEC-07) — mirrors
 * sentinelwall/masking.py exactly: MAC shows the first two groups
 * and the last group; device ID shows the first 4 and last 4
 * characters; IPs show the first and last octet. The device LIST
 * endpoint returns masked identifiers only; full values exist
 * solely in the per-device detail response, and the web UI still
 * renders those masked until the owner clicks reveal.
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
    if (parts.length === 4) return `${parts[0]}.${BULLET}.${BULLET}.${parts[3]}`;
    return BULLET.repeat(3);
  }
  if (ip.includes(":")) {
    const parts = ip.split(":");
    if (parts.length >= 3) return `${parts[0]}:${BULLET}:${parts[parts.length - 1]}`;
    return BULLET.repeat(3);
  }
  return BULLET.repeat(3);
}

module.exports = { maskMac, maskDeviceId, maskIp };
