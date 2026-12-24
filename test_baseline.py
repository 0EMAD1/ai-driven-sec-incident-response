import unittest

from evaluate import evaluate, fixtures
from incident_detector import IncidentDetector


class BaselineTests(unittest.TestCase):
    def test_labeled_cases(self):
        metrics = evaluate()
        self.assertEqual((metrics["true_positive"], metrics["false_positive"], metrics["false_negative"]), (3, 0, 0))

    def test_duplicate_history_does_not_meet_sample_floor(self):
        history, cases = fixtures()
        detector = IncidentDetector([history[0]] * 12)
        self.assertEqual(detector.profiles, {})
        self.assertEqual(detector.detect_incidents({"events": cases[0][1]})[0]["type"], "unusual_time_login")
