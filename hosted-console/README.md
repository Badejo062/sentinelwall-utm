# Hosted Central Console — SentinelWall UTM

**Unified Threat Management** · Project Manager: Tope Badejo

**Status: BUILT, TESTED LOCALLY, NOT DEPLOYED.** Deployment happens
only on the owner's explicit go-ahead. Nothing in this folder has
been published anywhere.

## What it is

A Netlify-ready web app (static front end in `public/`, functions
in `functions/`) that enrolled SentinelWall agents *can* report to
— when, and only when, the owner enables sync on each machine
(Console → Settings → Hosted sync; off by default, and the local
agent makes no network call while it is off).

## Endpoints

| Route | Method | Auth | Purpose |
|---|---|---|---|
| `/.netlify/functions/ingest` | POST | the device's own per-device token (Bearer) | an agent sends its status report |
| `/.netlify/functions/devices` | GET | viewer token (Bearer) | device list — identifiers masked server-side (DEC-07) |
| `/.netlify/functions/device?ref=…` | GET | viewer token (Bearer) | one device's latest report; the UI masks identifiers until reveal |

## Environment variables (set at deploy time, owner only)

- `HOSTED_DEVICE_TOKENS` — JSON map of `device_id` → SHA-256 hex of
  that device's token. Raw tokens never sit in the environment.
- `HOSTED_VIEWER_TOKEN_HASH` — SHA-256 hex of the owner-chosen
  viewer token. If unset, all read endpoints answer 503 (closed,
  never open).

## Storage honesty

Reports are stored in Netlify Blobs when the `@netlify/blobs`
package (declared in `package.json`) is available. Without it, the
functions fall back to in-process memory and say so in every
response (`storage: "memory"`): reports then vanish when a
function instance recycles. That mode is demo-grade and is never
presented as durable.

## Deploy steps (when the owner says go)

1. Create the Netlify site from this folder (base directory
   `hosted-console/`).
2. Set the two environment variables above.
3. On each machine that should report: Console → Settings → Hosted
   sync → enable, paste this site's ingest URL
   (`https://<site>/.netlify/functions/ingest`), save, and use
   "Sync now" once to confirm the device appears here.
