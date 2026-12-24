import unittest

from incident_detector import IncidentDetector


def event(minute, status="success", **fields):
    return {"timestamp": f"2026-12-23T10:{minute:02}:00Z", "source_ip": "192.0.2.31",
            "user": "analyst", "status": status, **fields}


class DetectionTests(unittest.TestCase):
    def test_sliding_window_and_duplicate_handling(self):
        report = IncidentDetector().analyze({"events": [event(21), event(0), event(20), event(20)]})
        self.assertEqual(report["valid_logins"], 3)
        self.assertEqual([item["type"] for item in report["incidents"]], ["multiple_logins"])

    def test_failed_logins_and_follow_on_success(self):
        incidents = IncidentDetector().detect_incidents({"events": [
            event(1, "failure"), event(2, "failure"), event(3, "failure"), event(4),
        ]})
        self.assertEqual([item["type"] for item in incidents], ["failed_login_burst", "success_after_failures"])
        self.assertEqual(incidents[-1]["severity"], "high")

    def test_invalid_and_unrelated_events_do_not_poison_batch(self):
        report = IncidentDetector().analyze({"events": [None, {"action": "logout"}, event(3)]})
        self.assertEqual(report["valid_logins"], 1)
        self.assertEqual(report["rejected"], [{"row": 1, "reason": "invalid login fields"}])
        self.assertEqual(report["incidents"], [])

    def test_sources_on_separate_hosts_are_not_merged(self):
        events = [event(0, host="host-a"), event(1, host="host-b")]
        self.assertEqual(IncidentDetector().detect_incidents({"events": events}), [])
