from dojo.models import Test
from dojo.tools.brakeman.parser import BrakemanParser
from unittests.dojo_test_case import DojoTestCase, get_unit_tests_scans_path


class TestBrakemanParser(DojoTestCase):

    def test_parse_file_no_finding(self):
        with (get_unit_tests_scans_path("brakeman") / "no_finding.json").open(encoding="utf-8") as testfile:
            parser = BrakemanParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(0, len(findings))

    def test_parse_file_has_two_findings(self):
        with (get_unit_tests_scans_path("brakeman") / "two_findings.json").open(encoding="utf-8") as testfile:
            parser = BrakemanParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(2, len(findings))

    def test_parse_file_has_many_findings(self):
        with (get_unit_tests_scans_path("brakeman") / "many_findings.json").open(encoding="utf-8") as testfile:
            parser = BrakemanParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(18, len(findings))

    def test_parse_missing_and_null_fields(self):
        with (get_unit_tests_scans_path("brakeman") / "missing_and_null_fields.json").open(
            encoding="utf-8",
        ) as testfile:
            parser = BrakemanParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(2, len(findings))

            with self.subTest("Null end_time, file, and confidence with missing optional fields"):
                finding = findings[0]
                self.assertEqual("SQL Injection. Possible SQL injection", finding.title)
                self.assertEqual("Medium", finding.severity)
                self.assertIsNone(finding.file_path)
                self.assertIsNone(finding.line)
                self.assertIsNone(finding.date)
                self.assertIsNone(finding.references)

            with self.subTest("Null message and missing fingerprint do not collapse findings"):
                finding = findings[1]
                self.assertEqual("Cross-Site Scripting", finding.title)
                self.assertEqual("app/views/index.html.erb", finding.file_path)
                self.assertEqual(12, finding.line)
                self.assertIsNone(finding.date)
