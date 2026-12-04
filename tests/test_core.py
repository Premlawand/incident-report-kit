import json
import os
import unittest

from incident_report_kit.core import IncidentError, build, defang, validate
from incident_report_kit.render import html_page, markdown

SAMPLE = os.path.join(os.path.dirname(__file__), "..", "samples", "IR-2026-014.json")


def load():
    with open(SAMPLE, encoding="utf-8") as f:
        return json.load(f)


class BuildTests(unittest.TestCase):
    def test_sample_metrics_and_priority(self):
        m = build(load())
        self.assertEqual(m["priority"], "P1")
        self.assertEqual(m["metrics"], {"time_to_detect": "9m", "time_to_contain": "31m",
                                        "time_to_resolve": "7h 10m", "dwell_time": "41m"})
        self.assertEqual(m["tactics_seen"][0], "Initial Access")
        done = [a for acts in m["playbook"].values() for a in acts if a["done"]]
        self.assertEqual(len(done), 4)

    def test_priority_matrix(self):
        inc = load()
        inc.update(impact="low", urgency="low")
        self.assertEqual(build(inc)["priority"], "P4")
        inc.update(impact="high", urgency="medium")
        self.assertEqual(build(inc)["priority"], "P3")

    def test_validation(self):
        errs = validate({"id": "x", "impact": "huge", "timeline": [{"time": "yesterday", "event": "x"}], "mitre": ["X1"]})
        text = " ".join(errs)
        for part in ("missing field 'title'", "impact must be", "bad timestamp", "bad ATT&CK id"):
            self.assertIn(part, text)
        with self.assertRaises(IncidentError):
            build({"id": "x"})

    def test_defang(self):
        self.assertEqual(defang("http://evil.com/a"), "hxxp://evil[.]com/a")
        self.assertEqual(defang("a" * 64), "a" * 64)
        self.assertEqual(defang("support_bk"), "support_bk")


class RenderTests(unittest.TestCase):
    def test_markdown(self):
        md = markdown(build(load()))
        self.assertIn("| **P1**", md)
        self.assertIn("[T1003.001](https://attack.mitre.org/techniques/T1003/001/)", md)
        self.assertIn("`hxxp://45[.]142[.]212[.]61/a[.]ps1`", md)
        self.assertIn("- [x] Isolate affected hosts", md)

    def test_html_escapes_input(self):
        inc = load()
        inc["title"] = "<script>alert(1)</script>"
        page = html_page(build(inc))
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertIn("&lt;script&gt;", page)


if __name__ == "__main__":
    unittest.main()
