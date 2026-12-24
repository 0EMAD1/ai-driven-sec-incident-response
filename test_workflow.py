import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent


class DefensiveWorkflowTests(unittest.TestCase):
    def test_export_to_json_to_analyst_report(self):
        source = ROOT / "fixtures/windows-triage.xml"
        original = source.read_bytes()
        with tempfile.TemporaryDirectory() as folder:
            output, html = Path(folder, "results.json"), Path(folder, "triage.html")
            subprocess.run([sys.executable, "incident_detector.py", "--input-file", str(source),
                            "--output-file", str(output)], cwd=ROOT, check=True)
            report = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual((report["events_read"], report["valid_logins"], report["rejected"]), (5, 5, []))
            self.assertEqual([(item["type"], item["severity"], item["details"]["count"]) for item in report["incidents"]],
                             [("failed_login_burst", "medium", 3), ("success_after_failures", "high", 3)])
            self.assertTrue(all(item["details"]["user"] == "EXAMPLE\\analyst" for item in report["incidents"]))
            subprocess.run([sys.executable, "analyst_report.py", "--input", str(output), "--output", str(html)],
                           cwd=ROOT, check=True)
            page = html.read_text(encoding="utf-8")
            self.assertIn("Success after failures", page)
            self.assertIn('class="high"', page)
            self.assertNotIn("service-account", page)
        self.assertEqual(source.read_bytes(), original)

    def test_refuses_to_overwrite_the_input_log(self):
        source = ROOT / "fixtures/windows-triage.xml"
        original = source.read_bytes()
        result = subprocess.run([sys.executable, "incident_detector.py", "--input-file", str(source),
                                 "--output-file", str(source)], cwd=ROOT, capture_output=True)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(source.read_bytes(), original)
