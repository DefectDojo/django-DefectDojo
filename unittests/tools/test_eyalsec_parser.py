import datetime
import io
import json
import time

from dojo.models import Finding, Test
from dojo.tools.eyalsec.parser import MAX_IMPACT_TAGS, EyalsecParser
from unittests.dojo_test_case import DojoTestCase, get_unit_tests_scans_path


class TestEyalsecParser(DojoTestCase):
    def parse(self, filename):
        with (get_unit_tests_scans_path("eyalsec") / filename).open(encoding="utf-8") as testfile:
            return EyalsecParser().get_findings(testfile, Test())

    def parse_payload(self, payload):
        return EyalsecParser().get_findings(io.StringIO(json.dumps(payload)), Test())

    def test_scan_type(self):
        parser = EyalsecParser()
        self.assertEqual(["EyalSec es-python Scan"], parser.get_scan_types())
        self.assertEqual("EyalSec es-python Scan", parser.get_label_for_scan_types("EyalSec es-python Scan"))
        self.assertIn("eyalsec-cli events export --format json", parser.get_description_for_scan_types(""))

    def test_parse_no_findings(self):
        self.assertEqual(0, len(self.parse("no_vuln.json")))

    def test_truncated_export_is_refused(self):
        # A reimport of a partial export would close every Finding past the cap.
        payload = {
            "count": 1,
            "events": [{"id": "90213", "severity": "critical", "sink": "os system"}],
            "max_rows": 1,
            "truncated": True,
        }
        with self.assertRaisesRegex(ValueError, "EyalSec export is truncated at max_rows"):
            self.parse_payload(payload)

    def test_impact_tags_are_split_into_label_and_severity(self):
        parser = EyalsecParser()
        self.assertEqual(
            [("Data loss", "critical"), ("Service outage", "high")],
            parser.impact_tags({"impact_tags": "Data loss:critical Service outage:high"}),
        )
        self.assertEqual([], parser.impact_tags({"impact_tags": ""}))

    def test_long_impact_tags_parse_in_linear_time(self):
        # The earlier regex backtracked cubically on whitespace: 2,000 spaces took ~10 s.
        parser = EyalsecParser()
        start = time.monotonic()
        self.assertEqual([], parser.impact_tags({"impact_tags": "a" + " " * 100_000 + "a"}))
        self.assertEqual([], parser.impact_tags({"impact_tags": "a" * 100_000}))
        self.assertLess(time.monotonic() - start, 1)

    def test_impact_tags_are_capped(self):
        parser = EyalsecParser()
        many = " ".join(f"l{i}:high" for i in range(50_000))
        start = time.monotonic()
        self.assertEqual(MAX_IMPACT_TAGS, len(parser.impact_tags({"impact_tags": many})))
        self.assertLess(time.monotonic() - start, 1)

    def test_truncated_flag_as_text_is_refused(self):
        payload = {"count": 1, "events": [{"id": "1", "severity": "low"}], "max_rows": 1, "truncated": "true"}
        with self.assertRaisesRegex(ValueError, "EyalSec export is truncated"):
            self.parse_payload(payload)

    def test_count_is_clamped_to_the_column_range(self):
        self.assertEqual(2**31 - 1, EyalsecParser().count({"count": "99999999999"}))

    def test_untruncated_export_is_imported(self):
        payload = {"count": 0, "events": [], "max_rows": 50000, "truncated": False}
        self.assertEqual(0, len(self.parse_payload(payload)))

    def test_parse_one_finding(self):
        findings = self.parse("one_vuln.json")
        self.assertEqual(1, len(findings))
        finding = findings[0]
        self.assertEqual("Command injection at os system", finding.title)
        self.assertEqual("Critical", finding.severity)
        self.assertIn(finding.severity, Finding.SEVERITIES)
        self.assertEqual(78, finding.cwe)
        self.assertEqual("90213", finding.unique_id_from_tool)
        self.assertEqual("os system", finding.vuln_id_from_tool)
        self.assertEqual(2, finding.nb_occurences)
        self.assertEqual(datetime.datetime(2026, 10, 14, 9, 12, tzinfo=datetime.UTC), finding.date)
        # The innermost call in the application's own code, not the framework frame below it.
        self.assertEqual("/srv/app/app/tools.py", finding.file_path)
        self.assertEqual(31, finding.line)
        self.assertEqual("command injection (critical)", finding.impact)
        self.assertEqual(["es-python", "command-injection"], finding.unsaved_tags)
        self.assertTrue(finding.active)
        self.assertTrue(finding.dynamic_finding)
        self.assertFalse(finding.static_finding)

    def test_parse_one_finding_description(self):
        description = self.parse("one_vuln.json")[0].description
        self.assertIn("**Sink:** `os system`", description)
        self.assertIn("**Origin:** socket:connected", description)
        self.assertIn("ping -c1 example.com; id", description)
        self.assertIn("**Value when the data came in:** 'example.com; id'", description)
        self.assertIn("**Machine:** web-01", description)
        self.assertIn("**Product:** es-python", description)
        self.assertIn("**Occurrences:** 2", description)
        self.assertIn("**Exploitability:** unproven. Nothing on this path proves that every input is safe.", description)
        self.assertIn("**Call path:**", description)
        self.assertIn("/srv/app/app/views.py:58 diagnostics", description)
        # Empty fields are left out.
        self.assertNotIn("**Source:**", description)
        self.assertNotIn("**Context:**", description)

    def test_parse_many_findings(self):
        findings = self.parse("many_vulns.json")
        self.assertEqual(6, len(findings))
        for finding in findings:
            with self.subTest(event=finding.unique_id_from_tool):
                self.assertIn(finding.severity, Finding.SEVERITIES)
                self.assertTrue(finding.title)
                self.assertTrue(finding.description)
                self.assertTrue(finding.dynamic_finding)
                self.assertFalse(finding.static_finding)
        ids = [finding.unique_id_from_tool for finding in findings]
        self.assertEqual(["90213", "90210", "90205", "90198", "90190", "90155"], ids)
        self.assertEqual(len(ids), len(set(ids)))

    def test_parse_many_findings_sql_injection(self):
        finding = self.parse("many_vulns.json")[1]
        self.assertEqual("SQL injection at sqlite execute", finding.title)
        self.assertEqual("High", finding.severity)
        # The class is the first impact tag; the second one is kept as a tag and in the impact text.
        self.assertEqual(89, finding.cwe)
        self.assertEqual("sqli (high), data exfiltration (medium)", finding.impact)
        self.assertEqual(["es-python", "sqli", "data-exfiltration"], finding.unsaved_tags)
        # The innermost frame is in an installed package, so the location is the first frame in the application.
        self.assertEqual("/srv/app/app/db.py", finding.file_path)
        self.assertEqual(40, finding.line)
        self.assertEqual(5, finding.nb_occurences)

    def test_parse_many_findings_deserialization(self):
        finding = self.parse("many_vulns.json")[2]
        self.assertEqual("Unsafe deserialization at pickle loads", finding.title)
        self.assertEqual("Critical", finding.severity)
        self.assertEqual(502, finding.cwe)
        self.assertEqual(["es-python", "unsafe-deserialization", "rce"], finding.unsaved_tags)
        self.assertEqual("/srv/worker/jobs.py", finding.file_path)
        self.assertEqual(77, finding.line)

    def test_parse_many_findings_severity_is_the_events_not_the_tags(self):
        finding = self.parse("many_vulns.json")[3]
        self.assertEqual("Path traversal at open", finding.title)
        self.assertEqual("Medium", finding.severity)
        self.assertEqual(22, finding.cwe)
        self.assertEqual("/srv/app/app/reports.py", finding.file_path)
        self.assertEqual(17, finding.line)
        self.assertIn("**Context:** /srv/app/templates/../../etc/passwd", finding.description)

    def test_parse_many_findings_suppressed_is_inactive(self):
        finding = self.parse("many_vulns.json")[4]
        self.assertEqual("90190", finding.unique_id_from_tool)
        self.assertEqual("Low", finding.severity)
        self.assertFalse(finding.active)
        self.assertEqual(12, finding.nb_occurences)
        self.assertIn(
            "**Suppressed by EyalSec:** The value reached the database as a query parameter.", finding.description,
        )

    def test_parse_many_findings_sparse_event(self):
        finding = self.parse("many_vulns.json")[5]
        self.assertEqual("Untrusted data reached subprocess shell", finding.title)
        # An unrecognised severity is Info; an unreadable date and an empty count fall back to the defaults.
        self.assertEqual("Info", finding.severity)
        self.assertEqual(1, finding.nb_occurences)
        # No impact tag, so no class: the CWE stays at the model's default.
        self.assertEqual(0, finding.cwe)
        self.assertIsNone(finding.file_path)
        self.assertIsNone(finding.line)
        self.assertEqual(["es-python"], finding.unsaved_tags)
        self.assertTrue(finding.active)

    def test_impact_tag_labels_can_contain_spaces(self):
        parser = EyalsecParser()
        self.assertEqual(
            [("arbitrary file write", "critical"), ("path traversal", "high"), ("ssrf", "low")],
            parser.impact_tags({"impact_tags": "arbitrary file write:critical path traversal:high ssrf:low"}),
        )
        self.assertEqual([], parser.impact_tags({"impact_tags": ""}))
        self.assertEqual([], parser.impact_tags({}))

    def test_call_path_written_as_a_python_traceback(self):
        trace = (
            "Traceback (most recent call last):\n"
            '  File "/srv/worker/main.py", line 12, in <module>\n'
            "    run()\n"
            '  File "/srv/worker/jobs.py", line 77, in load_job\n'
            "    job = pickle.loads(body)"
        )
        finding = self.parse_payload({"events": [{"id": "9", "sink": "pickle loads", "trace": trace}]})[0]
        # A traceback lists the innermost call last.
        self.assertEqual("/srv/worker/jobs.py", finding.file_path)
        self.assertEqual(77, finding.line)

    def test_call_path_without_a_file(self):
        frames = EyalsecParser().frames("<string>:1 <module>\nnot a frame\n/srv/app/run.py:12 main")
        self.assertEqual([{"file": "/srv/app/run.py", "line": 12, "function": "main"}], frames)
        finding = self.parse_payload({"events": [{"id": "10", "sink": "eval", "trace": "no frame here"}]})[0]
        self.assertIsNone(finding.file_path)
        self.assertIsNone(finding.line)

    def test_minimal_event(self):
        findings = self.parse_payload({"events": [{"id": "7"}]})
        self.assertEqual(1, len(findings))
        self.assertEqual("7", findings[0].unique_id_from_tool)
        self.assertEqual("Untrusted data reached an operation", findings[0].title)
        self.assertEqual("Info", findings[0].severity)

    def test_long_value_is_shortened(self):
        findings = self.parse_payload({"events": [{"id": "8", "sink": "eval", "value": "A" * 5000}]})
        self.assertIn("A" * 2000 + "...", findings[0].description)
        self.assertNotIn("A" * 2001, findings[0].description)

    def test_other_json_is_refused(self):
        for payload in ([], {"results": []}, {"events": "none"}, {"version": "2.1.0", "runs": []}):
            with self.subTest(payload=payload), self.assertRaises(ValueError):
                self.parse_payload(payload)

    def test_same_file_gives_the_same_findings(self):
        first = [(f.unique_id_from_tool, f.title, f.description, f.unsaved_tags) for f in self.parse("many_vulns.json")]
        second = [(f.unique_id_from_tool, f.title, f.description, f.unsaved_tags) for f in self.parse("many_vulns.json")]
        self.assertEqual(first, second)
