import unittest

from analyst_report import render
from incident_detector import IncidentDetector
from test_triage import event


class ReportTests(unittest.TestCase):
    def test_escapes_event_fields_and_offers_severity_filters(self):
        events = [event(1), event(2)]
        for row in events:
            row["user"] = "<script>alert(1)</script>"
        page = render(IncidentDetector().analyze({"events": events}))
        self.assertIn("&lt;script&gt;", page)
        self.assertNotIn("<script>", page)
        self.assertIn('for="medium">Medium', page)
        self.assertIn('class="medium"', page)

    def test_empty_report_has_an_empty_state(self):
        page = render(IncidentDetector().analyze({"events": []}))
        self.assertIn("No findings match this filter.", page)
        self.assertNotIn("<article", page)
