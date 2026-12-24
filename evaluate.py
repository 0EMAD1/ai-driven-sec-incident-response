import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from incident_detector import IncidentDetector


def login(time, status="success", **details):
    return {"timestamp": time.isoformat(), "status": status,
            "source_ip": "192.0.2.42", "user": "shift-analyst", "host": "workstation.example", **details}


def fixtures():
    start = datetime(2026, 10, 1, 2, tzinfo=timezone.utc)
    history = [login(start + timedelta(days=day)) for day in range(12)]
    later = start + timedelta(days=13)
    return history, [
        ("known night shift", [login(later)], set()),
        ("new work hour", [login(later.replace(hour=14))], {"novel_login_hour"}),
        ("unverified login burst", [login(later + timedelta(minutes=minute), "failure") for minute in range(3)],
         {"failed_login_burst"}),
        ("missing history at night", [login(later, user="new-account")], {"unusual_time_login"}),
        ("baseline later than target", [login(start.replace(hour=14))], set()),
    ]


def evaluate():
    history, cases = fixtures()
    detector = IncidentDetector(history)
    tp = fp = fn = 0
    outcomes = []
    for label, events, expected in cases:
        got = {item["type"] for item in detector.detect_incidents({"events": events})}
        tp += len(expected & got)
        fp += len(got - expected)
        fn += len(expected - got)
        outcomes.append({"case": label, "expected": sorted(expected), "observed": sorted(got)})
    return {"cases": outcomes, "true_positive": tp, "false_positive": fp, "false_negative": fn}


if __name__ == "__main__":
    result = evaluate()
    print(json.dumps(result, indent=2))
    raise SystemExit(bool(result["false_positive"] or result["false_negative"]))
