import tempfile
import unittest
from pathlib import Path

from event_inputs import load_events
from incident_detector import IncidentDetector


class ImportTests(unittest.TestCase):
    def load(self, name, content, encoding="utf-8"):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, name)
            path.write_text(content, encoding=encoding)
            return load_events(path)

    def test_ndjson_recovers_after_bad_record(self):
        events = self.load("events.ndjson", '{bad}\n{"action":"logout"}\n')
        self.assertEqual(events["events"], [None, {"action": "logout"}])
        self.assertEqual(len(IncidentDetector().analyze(events)["rejected"]), 1)

    def test_windows_xml_target_identity_and_utc(self):
        data = self.load("events.xml", """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System><EventID>4625</EventID><TimeCreated SystemTime="2026-12-23T10:00:00Z"/><Computer>example</Computer></System>
<EventData><Data Name="TargetDomainName">EXAMPLE</Data><Data Name="TargetUserName">analyst</Data>
<Data Name="IpAddress">192.0.2.50</Data></EventData></Event>""", encoding="utf-16")
        self.assertEqual(data["events"][0]["status"], "failure")
        self.assertEqual(data["events"][0]["user"], "EXAMPLE\\analyst")
        self.assertEqual(IncidentDetector().analyze(data)["valid_logins"], 1)

    def test_windows_xml_rejects_document_types(self):
        with self.assertRaises(ValueError):
            self.load("events.xml", '<!DOCTYPE Event><Event/>')
