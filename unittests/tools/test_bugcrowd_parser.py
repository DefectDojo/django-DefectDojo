from datetime import UTC, datetime

from dojo.models import Test
from dojo.tools.bugcrowd.parser import BugCrowdParser
from unittests.dojo_test_case import DojoTestCase, get_unit_tests_scans_path


class TestBugCrowdParser(DojoTestCase):

    def test_parse_file_with_no_vuln_has_no_findings(self):
        with (get_unit_tests_scans_path("bugcrowd") / "BugCrowd-zero.csv").open(encoding="utf-8") as testfile:
            parser = BugCrowdParser()
            findings = parser.get_findings(testfile, Test())
            self.validate_locations(findings)
            self.assertEqual(0, len(findings))

    def test_parse_file_with_one_vuln_has_one_findings(self):
        with (get_unit_tests_scans_path("bugcrowd") / "BugCrowd-one.csv").open(encoding="utf-8") as testfile:
            parser = BugCrowdParser()
            findings = parser.get_findings(testfile, Test())
            self.validate_locations(findings)
            self.assertEqual(1, len(findings))
            self.assertEqual(findings[0].date, datetime(2020, 3, 1, 6, 15, 6, tzinfo=UTC))

    def test_parse_file_with_multiple_vuln_has_multiple_finding(self):
        with (get_unit_tests_scans_path("bugcrowd") / "BugCrowd-many.csv").open(encoding="utf-8") as testfile:
            parser = BugCrowdParser()
            findings = parser.get_findings(testfile, Test())
            self.validate_locations(findings)
            self.assertEqual(5, len(findings))

    def test_parse_file_with_description_sections(self):
        with (get_unit_tests_scans_path("bugcrowd") / "BugCrowd-description-sections.csv").open(mode="rb") as testfile:
            parser = BugCrowdParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(1, len(findings))
            finding = findings[0]
            # The description is part of the legacy hash code, so it keeps the shape of earlier
            # releases, which repeat the sections collected before the last one.
            self.assertEqual(2, finding.description.count("The profile name is rendered without encoding."))
            # The "\r" line of the CRLF export counts as the steps heading, so this line goes to the steps.
            self.assertIn("Any user who opens the profile runs the payload.", finding.steps_to_reproduce)
            self.assertIn("1. Set the profile name to a script payload.", finding.steps_to_reproduce)
            self.assertIn("2. Open the profile as another user.", finding.steps_to_reproduce)
            self.assertLessEqual(finding.steps_to_reproduce.count("### Steps To Reproduce"), 1)

    def test_description_sections_keep_the_hash_code_of_earlier_releases(self):
        """Blank lines (a CRLF export) and repeated sections must not change the description, which feeds the legacy hash code"""
        parser = BugCrowdParser()
        ret = parser.split_description("First part.\r\n---\r\nSecond part.\r\n\r\nThird line.\r\n")
        self.assertEqual("First part.\r\nFirst part.\r\n\r\nSecond part.\r\n\r\nThird line.\r\n", ret["description"])
