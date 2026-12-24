"""Analyze authentication logs locally and write a JSON triage report."""

import argparse
import json
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from pathlib import Path

from event_inputs import load_events
from login_baseline import fit_profiles


@dataclass(frozen=True)
class Login:
    time: datetime
    ip: str
    user: str
    status: str
    host: str


def parse_login(event):
    if not isinstance(event, dict):
        raise ValueError("expected an event object")
    if event.get("action", "login") != "login":
        return None
    status = event.get("status", "success").lower()
    if status not in ("success", "failure"):
        raise ValueError("status must be success or failure")
    time = datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00"))
    if time.tzinfo is None:
        raise ValueError("timestamp must specify a timezone")
    user = event["user"].strip()
    if not user:
        raise ValueError("user is empty")
    return Login(
                     time.astimezone(timezone.utc), str(ip_address(event["source_ip"])),
                     user, status, event.get("host", "").strip())


class IncidentDetector:
    """Analyze read-only authentication telemetry and return triage recommendations."""

    def __init__(self, baseline_events=None):
        historical_logins = []
        for event in baseline_events or []:
            try:
                login = parse_login(event)
            except (ValueError, KeyError, TypeError, AttributeError):
                continue
            if login is not None:
                historical_logins.append(login)
        self.profiles = fit_profiles(historical_logins)

    def analyze(self, data):
        events = data.get("events", [])
        if not isinstance(events, list):
            raise ValueError("events must be a list")
        logins, rejected = [], []
        for index, event in enumerate(events, 1):
            try:
                login = parse_login(event)
            except (ValueError, KeyError, TypeError, AttributeError):
                rejected.append({"row": index, "reason": "invalid login fields"})
                continue
            if login is not None:
                logins.append(login)

        incidents = []
        recent = defaultdict(lambda: (deque(), deque()))
        for login in sorted(dict.fromkeys(logins), key=lambda event: event.time):
            successes, failures = recent[login.host, login.ip, login.user.casefold()]
            cutoff = login.time - timedelta(minutes=5)
            for window in (successes, failures):
                while window and window[0] < cutoff:
                    window.popleft()
            if login.status == "failure":
                failures.append(login.time)
                if len(failures) == 3:
                    incidents.append(self.alert(login, "failed_login_burst", "medium", len(failures),
                                                "Check the account and correlate failures in source logs."))
                continue
            if len(failures) >= 3:
                incidents.append(self.alert(login, "success_after_failures", "high", len(failures),
                                            "Verify the sign-in with the account owner and review the session."))
                failures.clear()
            successes.append(login.time)
            if len(successes) == 2:
                incidents.append(self.alert(login, "multiple_logins", "medium", len(successes),
                                            "Compare the sessions with expected authentication activity."))
            profile = self.profiles.get((login.host, login.user.casefold()))
            if profile and login.time > profile.trained_through:
                if login.time.hour not in profile.hours:
                    finding = self.alert(login, "novel_login_hour", "low", 1,
                                         "Compare this UTC hour with the account's historical login schedule.")
                    finding["details"]["historical_hours_utc"] = sorted(profile.hours)
                    incidents.append(finding)
            elif login.time.hour < 6 or login.time.hour >= 23:
                incidents.append(self.alert(login, "unusual_time_login", "low", 1,
                                            "Confirm whether the sign-in matches the user's working hours."))
        return {"events_read": len(events), "valid_logins": len(set(logins)),
                "rejected": rejected, "incidents": incidents}

    @staticmethod
    def alert(login, kind, severity, count, guidance):
        return {"type": kind, "severity": severity, "description": kind.replace("_", " ").capitalize(),
                "timestamp": login.time.isoformat(), "suggested_action": guidance,
                "details": {"ip": login.ip, "user": login.user, "host": login.host,
                            "count": count, "time": login.time.strftime("%H:%M")}}

    def detect_incidents(self, data):
        return self.analyze(data)["incidents"]

    def process_file(self, input_file, output_file, input_format="auto"):
        result = self.analyze(load_events(input_file, input_format))
        result["timestamp"] = datetime.now(timezone.utc).isoformat()
        if Path(input_file).resolve() == Path(output_file).resolve():
            raise ValueError("output must be separate from the source log")
        Path(output_file).write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-file", required=True)
    parser.add_argument("--output-file", required=True)
    parser.add_argument('--format', choices=('auto', 'json', 'ndjson', 'windows-xml'), default='auto')
    parser.add_argument('--baseline-file', help='Reviewed historical login exports')
    args = parser.parse_args()
    try:
        if args.baseline_file and Path(args.baseline_file).resolve() == Path(args.output_file).resolve():
            raise ValueError('output must be separate from the baseline log')
        history = load_events(args.baseline_file).get('events', []) if args.baseline_file else []
        if not isinstance(history, list):
            raise ValueError('baseline events must be a list')
        IncidentDetector(history).process_file(args.input_file, args.output_file, args.format)
    except (OSError, ValueError, AttributeError) as exc:
        parser.exit(2, f"Analysis failed: {exc}\n")


if __name__ == "__main__":
    main()
