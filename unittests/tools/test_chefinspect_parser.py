from dojo.models import Test
from dojo.tools.chefinspect.parser import ChefInspectParser
from unittests.dojo_test_case import DojoTestCase, get_unit_tests_scans_path


# Regression: passed and skipped InSpec controls were imported as active findings
class TestChefInspectParser(DojoTestCase):

    def test_parse_file_with_no_vuln_has_no_findings(self):
        with (get_unit_tests_scans_path("chefinspect") / "no_finding.log").open(encoding="utf-8") as testfile:
            parser = ChefInspectParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(0, len(findings))

    def test_parse_file_with_one_passed_control_has_no_findings(self):
        with (get_unit_tests_scans_path("chefinspect") / "one_finding.log").open(encoding="utf-8") as testfile:
            parser = ChefInspectParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(0, len(findings))

    def test_parse_file_with_passed_and_skipped_controls_has_no_findings(self):
        with (get_unit_tests_scans_path("chefinspect") / "many_findings.log").open(encoding="utf-8") as testfile:
            parser = ChefInspectParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(0, len(findings))

    def test_parse_file_imports_only_failed_controls(self):
        with (get_unit_tests_scans_path("chefinspect") / "failed_controls.log").open(encoding="utf-8") as testfile:
            parser = ChefInspectParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(2, len(findings))
            self.assertEqual(
                ["Ensure Avahi Server is not enabled", "Ensure CUPS is not enabled"],
                [finding.title for finding in findings],
            )
            for finding in findings:
                self.assertEqual("Critical", finding.severity)
                self.assertTrue(finding.active)
            self.assertIn("id: cis-dil-benchmark-2.2.3\n", findings[0].description)

    def test_parse_file_keeps_controls_without_a_passed_or_skipped_status(self):
        with (get_unit_tests_scans_path("chefinspect") / "unusual_status.log").open(encoding="utf-8") as testfile:
            parser = ChefInspectParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(
                ["No status", "Null status", "Error status", "Capitalised status", "List status"],
                [finding.title for finding in findings],
            )
            self.assertEqual({"Medium"}, {finding.severity for finding in findings})
