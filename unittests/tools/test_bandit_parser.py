import datetime
import io
import json

from dateutil.tz import tzlocal

from dojo.models import Finding, Test
from dojo.tools.bandit.parser import BanditParser
from unittests.dojo_test_case import DojoTestCase, get_unit_tests_scans_path


class TestBanditParser(DojoTestCase):
    def test_bandit_parser_has_no_finding(self):
        with (get_unit_tests_scans_path("bandit") / "no_vuln.json").open(encoding="utf-8") as testfile:
            parser = BanditParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(0, len(findings))

    def test_bandit_parser_has_one_finding(self):
        with (get_unit_tests_scans_path("bandit") / "one_vuln.json").open(encoding="utf-8") as testfile:
            parser = BanditParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(1, len(findings))
            with self.subTest(i=0):
                item = findings[0]
                self.assertEqual(
                    "Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.",
                    item.title,
                )
                self.assertEqual(datetime.datetime(2020, 12, 30, 10, 3, 39, tzinfo=tzlocal()), item.date)
                self.assertEqual("Low", item.severity)
                self.assertEqual("one/one.py", item.file_path)
                self.assertEqual("assert_used:B101", item.vuln_id_from_tool)
                self.assertEqual("Certain", item.get_scanner_confidence_text())
                self.assertIn("https://bandit.readthedocs.io/en/latest/plugins/b101_assert_used.html", item.references)

    def test_bandit_parser_has_many_findings(self):
        with (get_unit_tests_scans_path("bandit") / "many_vulns.json").open(encoding="utf-8") as testfile:
            parser = BanditParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(214, len(findings))
            with self.subTest(i=0):
                item = findings[0]
                self.assertEqual("Try, Except, Pass detected.", item.title)
                self.assertEqual(datetime.datetime(2020, 12, 30, 9, 35, 48, tzinfo=tzlocal()), item.date)
                self.assertEqual("Low", item.severity)
                self.assertEqual("dojo/benchmark\\views.py", item.file_path)
                self.assertEqual("try_except_pass:B110", item.vuln_id_from_tool)
                self.assertEqual("Certain", item.get_scanner_confidence_text())
                self.assertIn("https://bandit.readthedocs.io/en/latest/plugins/b110_try_except_pass.html", item.references)

    def test_bandit_parser_has_many_findings_recent(self):
        with (get_unit_tests_scans_path("bandit") / "dd.json").open(encoding="utf-8") as testfile:
            parser = BanditParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(47, len(findings))
            with self.subTest(i=0):
                item = findings[0]
                self.assertEqual("Use of insecure MD2, MD4, MD5, or SHA1 hash function.", item.title)
                self.assertEqual(datetime.datetime(2021, 3, 30, 18, 23, 12, tzinfo=tzlocal()), item.date)
                self.assertEqual("Medium", item.severity)
                self.assertEqual("dojo/tools/acunetix/parser.py", item.file_path)
                self.assertEqual("blacklist:B303", item.vuln_id_from_tool)
                self.assertEqual("Certain", item.get_scanner_confidence_text())

    def test_bandit_parser_has_many_findings_recent2(self):
        with (get_unit_tests_scans_path("bandit") / "dd2.json").open(encoding="utf-8") as testfile:
            parser = BanditParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(165, len(findings))
            with self.subTest(i=0):
                item = findings[0]
                self.assertEqual("Try, Except, Pass detected.", item.title)
                self.assertEqual(datetime.datetime(2021, 10, 3, 12, 53, 18, tzinfo=tzlocal()), item.date)
                self.assertEqual("Low", item.severity)
                self.assertEqual("dojo/benchmark/views.py", item.file_path)
                self.assertEqual("try_except_pass:B110", item.vuln_id_from_tool)
                self.assertEqual("Certain", item.get_scanner_confidence_text())
            with self.subTest(i=50):
                item = findings[50]
                self.assertEqual(
                    "Use of mark_safe() may expose cross-site scripting vulnerabilities and should be reviewed.", item.title,
                )
                self.assertEqual(datetime.datetime(2021, 10, 3, 12, 53, 18, tzinfo=tzlocal()), item.date)
                self.assertEqual("Medium", item.severity)
                self.assertEqual("dojo/reports/widgets.py", item.file_path)
                self.assertEqual("blacklist:B308", item.vuln_id_from_tool)
                self.assertEqual("Certain", item.get_scanner_confidence_text())
            with self.subTest(i=100):
                item = findings[100]
                self.assertEqual("Potential XSS on mark_safe function.", item.title)
                self.assertEqual(datetime.datetime(2021, 10, 3, 12, 53, 18, tzinfo=tzlocal()), item.date)
                self.assertEqual("Medium", item.severity)
                self.assertEqual("dojo/templatetags/display_tags.py", item.file_path)
                self.assertEqual("django_mark_safe:B703", item.vuln_id_from_tool)
                self.assertEqual("Certain", item.get_scanner_confidence_text())
            with self.subTest(i=164):
                item = findings[164]
                self.assertEqual("Possible binding to all interfaces.", item.title)
                self.assertEqual(datetime.datetime(2021, 10, 3, 12, 53, 18, tzinfo=tzlocal()), item.date)
                self.assertEqual("Medium", item.severity)
                self.assertEqual("dojo/wsgi.py", item.file_path)
                self.assertEqual("hardcoded_bind_all_interfaces:B104", item.vuln_id_from_tool)
                self.assertEqual("Firm", item.get_scanner_confidence_text())

    def test_bandit_parser_extracts_cwe_and_guards_missing_optional_fields(self):
        payload = (
            '{"results": [{'
            '"test_name": "subprocess_popen_with_shell_equals_true", '
            '"test_id": "B602", '
            '"filename": "app.py", '
            '"line_number": 12, '
            '"issue_text": "subprocess call with shell=True identified", '
            '"issue_severity": "UNKNOWN", '
            '"issue_confidence": null, '
            '"issue_cwe": {"id": 78, "link": "https://cwe.mitre.org/data/definitions/78.html"}, '
            '"code": "subprocess.Popen(cmd, shell=True)"'
            '}]}'
        )
        findings = BanditParser().get_findings(io.StringIO(payload), Test())
        self.assertEqual(1, len(findings))
        finding = findings[0]
        self.assertIsNone(finding.date)
        self.assertEqual(78, finding.cwe)
        self.assertEqual("Info", finding.severity)
        self.assertIn(finding.severity, Finding.SEVERITIES)
        self.assertIsNone(getattr(finding, "scanner_confidence", None))

    def test_bandit_parser_non_string_confidence(self):
        issue = {
            "test_name": "example",
            "test_id": "B101",
            "filename": "app.py",
            "line_number": 1,
            "issue_text": "Example issue",
            "issue_confidence": 123,
        }
        payload = json.dumps({"results": [issue]})
        finding, = BanditParser().get_findings(io.StringIO(payload), Test())
        self.assertIn("**Issue Confidence:** ``", finding.description)
        self.assertIsNone(finding.scanner_confidence)

    def test_bandit_parser_rejects_invalid_reports(self):
        for payload in ("[]", "{}", '{"results": null}', '{"results": {}}', '{"results": false}', '{"results": ""}'):
            with self.subTest(payload=payload), self.assertRaises(TypeError):
                BanditParser().get_findings(io.StringIO(payload), Test())

    def test_bandit_parser_empty_results(self):
        self.assertEqual([], BanditParser().get_findings(io.StringIO('{"results": []}'), Test()))
