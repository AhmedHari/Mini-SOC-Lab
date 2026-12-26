"""Offline defensive SOC exercise with synthetic JSONL events."""
import argparse
from collections import defaultdict, deque
from datetime import datetime, timezone, timedelta
import hashlib
import json
from pathlib import Path

EVENT_TYPES = {"login_failed", "login_success", "privilege_change", "endpoint_alert"}
WINDOW = timedelta(minutes=5)
THRESHOLD = 5


def timestamp(s):
    t = datetime.fromisoformat(s)
    if t.tzinfo is None:
        raise ValueError("timezone required")
    return t.astimezone(timezone.utc)


def read_events(path):
    events, rejected, seen = [], [], set()
    for i, line in enumerate(Path(path).read_text().splitlines(), 1):
        try:
            raw = json.loads(line)
            if not isinstance(raw, dict) or not all(isinstance(raw.get(k), str) and raw[k] for k in ("id","timestamp","type","user","host","source")):
                raise ValueError("required nonempty string fields")
            if raw["type"] not in EVENT_TYPES:
                raise ValueError("unknown event type")
            t = timestamp(raw["timestamp"])
            if raw["id"] in seen:
                raise ValueError("duplicate event ID")
            seen.add(raw["id"])
            events.append({**raw, "time": t})
        except (ValueError, TypeError) as e:
            rejected.append({"line": i, "reason": str(e)})
    return sorted(events, key=lambda e: (e["time"],e["id"])), rejected


def analyze(events):
    failures = defaultdict(deque)
    last_alert = {}
    alerts = []
    def emit(rule, severity, anchor, related, description):
        ids = [e["id"] for e in related]
        fingerprint = hashlib.sha256((rule+"|"+"|".join(ids)).encode()).hexdigest()[:12]
        alerts.append({"alert_id": fingerprint, "rule": rule, "severity": severity,
                       "user": anchor["user"], "host": anchor["host"], "source": anchor["source"],
                       "time": anchor["time"].isoformat(), "event_ids": ids,
                       "description": description, "disposition": "needs investigation"})
    for event in events:
        key = (event["user"],event["host"],event["source"])
        now = event["time"]
        pending = failures[key]
        while pending and now-pending[0]["time"] > WINDOW:
            pending.popleft()
        if event["type"] == "login_failed":
            pending.append(event)
            if len(pending) >= THRESHOLD and (key not in last_alert or now-last_alert[key] > WINDOW):
                emit("AUTH-01","medium",event,list(pending),"At least five failed sign-ins within five minutes.")
                last_alert[key] = now
        elif event["type"] == "login_success":
            if len(pending) >= THRESHOLD:
                emit("AUTH-02","high",event,[*pending,event],"Successful sign-in after repeated failures; confirm identity and authorization.")
            pending.clear()
        elif event["type"] == "privilege_change":
            emit("IAM-01","medium",event,[event],"Privilege change observed; confirm approved change record.")
        elif event["type"] == "endpoint_alert":
            emit("EDR-01","medium",event,[event],"Endpoint alert received; inspect original alert context.")
    return alerts


def report(path):
    events, rejected = read_events(path)
    alerts = analyze(events)
    return {"input_sha256": hashlib.sha256(Path(path).read_bytes()).hexdigest(),
            "source":"synthetic training logs", "accepted":len(events),"rejected":rejected,
            "alert_count":len(alerts),"alerts":alerts}


if __name__ == "__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("events",nargs="?",default="sample-events.jsonl")
    p.add_argument("--output",default="incident-report.json")
    args=p.parse_args()
    result=report(args.events)
    Path(args.output).write_text(json.dumps(result,indent=2)+"\n")
    print(f"Accepted {result['accepted']}, rejected {len(result['rejected'])}, alerts {result['alert_count']}")
    for a in result["alerts"]:
        print(a["severity"].upper(),a["rule"],a["user"],a["alert_id"])
