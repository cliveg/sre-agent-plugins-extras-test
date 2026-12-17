import csv
import json
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path


SKILL = Path(__file__).resolve().parents[1] / "skills" / "sla-availability" / "SKILL.md"
CALCULATOR = SKILL.read_text(encoding="utf-8").split("```python\n", 1)[1].split("\n```", 1)[0]


class AvailabilityTests(unittest.TestCase):
    def setUp(self):
        today = datetime.now(timezone.utc)
        self.start = today.replace(day=1, hour=0, minute=0, second=0, microsecond=0) - timedelta(days=1)
        self.inputs = {
            "count_rows": [{"location": "westus", "ServiceCategory": "Compute", "ResourceCount": 1}],
            "health_rows": [{"resourceId": "VM1", "location": None}],
            "incident_rows": [], "deallocate_events": [], "impacted_detail": [],
            "history_rows": [{"resId": "vm1", "mo": self.start.strftime("%Y-%m"),
                              "HistoryStart": self.start.isoformat()}],
            "vm_tags": [{"id": "vm1", "location": "westus", "ServiceCategory": "Compute"}],
            "HISTORY_START": self.start.isoformat(), "HISTORY_AVAILABLE": True,
            "WINDOW_END": (self.start + timedelta(hours=12)).isoformat(),
        }

    def render(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "sla-inputs.json").write_text(json.dumps(self.inputs), encoding="utf-8")
            run = subprocess.run([sys.executable, "-X", "utf8", "-"], input=CALCULATOR, cwd=root,
                                 capture_output=True, encoding="utf-8", timeout=60)
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertTrue((root / "sla_availability_heatmap.png").read_bytes().startswith(b"\x89PNG"))
            export = root / "sla_impacted_resources.csv"
            rows = []
            if export.exists():
                with export.open(encoding="utf-8", newline="") as stream:
                    rows = list(csv.DictReader(stream))
            return run.stdout, rows

    def test_empty_inventory_still_renders_without_claiming_successful_availability(self):
        self.inputs.update(count_rows=[], vm_tags=[], history_rows=[], health_rows=[], HISTORY_START=None)
        report, rows = self.render()
        self.assertIn("No in-scope resources", report)
        self.assertNotIn("100.0000%", report)
        self.assertEqual(rows, [])

    def test_mixed_coverage_and_overlapping_intervals_in_a_partial_month(self):
        earlier = self.start - timedelta(days=7)
        self.inputs["HISTORY_START"] = earlier.isoformat()
        self.inputs["history_rows"].append({"resId": "unrelated", "mo": earlier.strftime("%Y-%m"),
                                            "HistoryStart": earlier.isoformat()})
        self.inputs["count_rows"].append({"location": "westus", "ServiceCategory": "Storage", "ResourceCount": 1})
        self.inputs["vm_tags"].append({"id": "storage1", "location": "westus", "ServiceCategory": "Storage"})
        for offset in (0, 30):
            down = self.start + timedelta(minutes=offset)
            self.inputs["impacted_detail"].append({
                "CorrelationId": f"incident-{offset}", "resId": "VM1", "ImpactStart": down.isoformat(),
                "ImpactEnd": (down + timedelta(hours=1)).isoformat(),
            })
        report, rows = self.render()
        self.assertIn("87.5000%", report)  # 90 distinct minutes over 12 covered hours
        self.assertIn("| westus | Storage | 1 | No data", report)
        self.assertIn("0 without a location", report)
        self.assertEqual([float(row["DurationMinutes"]) for row in rows], [60, 60])

    def test_missing_recovery_does_not_become_zero_downtime(self):
        self.inputs["impacted_detail"] = [{
            "CorrelationId": "open", "resId": "vm1", "ImpactStart": self.start.isoformat(), "ImpactEnd": None,
        }]
        report, rows = self.render()
        self.assertIn("No SLA conclusion", report)
        self.assertNotIn("100.0000%", report)
        self.assertEqual(rows[0]["DurationMinutes"], "")
