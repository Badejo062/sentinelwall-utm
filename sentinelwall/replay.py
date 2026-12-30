"""Attack Replay (Wave 3) — reconstruct an incident from the real
record: DNS queries, connection/engine events, alerts, and audit
actions that the store actually holds, in timestamp order.

Nothing is dramatised or invented: a replay contains exactly the
rows that exist in the window around the anchor alert, each labelled
with its source table and real timestamp. An empty window shows an
honest single-step replay (the alert itself).
"""

from __future__ import annotations

# How far around the anchor alert a replay looks, by default.
DEFAULT_WINDOW_SECONDS = 3600
LEAD_IN_SECONDS = 300


def build_incident(store, alert_id: int,
                   window_seconds: int = DEFAULT_WINDOW_SECONDS) -> dict | None:
    """Build the step list for one alert. Returns None when the
    alert does not exist."""
    anchor = None
    for alert in store.alerts(limit=1000):
        if alert["id"] == alert_id:
            anchor = alert
            break
    if anchor is None:
        return None
    start = anchor["ts"] - LEAD_IN_SECONDS
    end = anchor["ts"] + window_seconds

    steps: list[dict] = []

    def in_window(ts) -> bool:
        return ts is not None and start <= float(ts) <= end

    for entry in store.dns_entries(limit=2000):
        if in_window(entry["ts"]):
            steps.append({
                "ts": float(entry["ts"]), "kind": "dns",
                "label": f"DNS query: {entry['domain']} → "
                         f"{entry['verdict']}",
                "detail": f"Source: {entry['source']} (DNS log)"})
    for event in store.events(limit=2000):
        if in_window(event["ts"]):
            detail = event.get("detail") or {}
            summary = ", ".join(f"{k}={v}" for k, v in
                                list(detail.items())[:4])
            steps.append({
                "ts": float(event["ts"]), "kind": "event",
                "label": f"{event['engine']}: {event['kind']}",
                "detail": summary or "Engine event (no extra detail)"})
    for alert in store.alerts(limit=1000):
        if in_window(alert["ts"]):
            steps.append({
                "ts": float(alert["ts"]), "kind": "alert",
                "label": f"ALERT [{alert['severity']}] {alert['title']}",
                "detail": alert["explanation"],
                "anchor": alert["id"] == alert_id})
    for row in store.audit_log(limit=1000):
        if in_window(row["ts"]):
            steps.append({
                "ts": float(row["ts"]), "kind": "audit",
                "label": f"Action: {row['action']} (by {row['actor']})",
                "detail": str(row["detail"])[:300]})

    steps.sort(key=lambda s: s["ts"])
    if steps:
        t0 = steps[0]["ts"]
        for i, step in enumerate(steps):
            step["step"] = i + 1
            step["offset_seconds"] = round(step["ts"] - t0, 1)
    return {"anchor": anchor, "steps": steps,
            "window": {"start": start, "end": end}}
