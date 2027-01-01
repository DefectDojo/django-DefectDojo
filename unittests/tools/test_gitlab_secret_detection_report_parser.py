import io
import json
from datetime import datetime

from dojo.models import Test
from dojo.tools.gitlab_secret_detection_report.parser import (
    GitlabSecretDetectionReportParser,
)
from unittests.dojo_test_case import DojoTestCase, get_unit_tests_scans_path


class TestGitlabSecretDetectionReportParser(DojoTestCase):
    def test_gitlab_secret_detection_report_parser_with_no_vuln_has_no_findings(self):
        with (get_unit_tests_scans_path("gitlab_secret_detection_report") / "gitlab_secret_detection_report_0_vuln.json").open(encoding="utf-8") as testfile:
            parser = GitlabSecretDetectionReportParser()
            findings = parser.get_findings(testfile, Test())
        self.assertEqual(0, len(findings))

    def test_gitlab_secret_detection_report_parser_with_one_vuln_has_one_findings_v14(
        self,
    ):
        with (get_unit_tests_scans_path("gitlab_secret_detection_report") / "gitlab_secret_detection_report_1_vuln_v14.json").open(encoding="utf-8") as testfile:
            parser = GitlabSecretDetectionReportParser()
            findings = parser.get_findings(testfile, Test())
        self.validate_locations(findings)
        first_finding = findings[0]
        self.assertEqual(1, len(findings))
        self.assertEqual(datetime(2021, 6, 2, 9, 13, 9), first_finding.date)
        self.assertEqual(5, first_finding.line)
        self.assertEqual("Critical", first_finding.severity)
        self.assertEqual("README.md", first_finding.file_path)
        self.assertEqual("AWS\nAKIAIOSFODNN7EXAMPLE", first_finding.description)
        self.assertEqual(
            "714ed3e4e289ad35a089e0a888e8d0120b6a6083b1090a189cbc6a3227396240",
            first_finding.unique_id_from_tool,
        )

    def test_gitlab_secret_detection_report_parser_with_one_vuln_has_one_findings_v15(
        self,
    ):
        with (get_unit_tests_scans_path("gitlab_secret_detection_report") / "gitlab_secret_detection_report_1_vuln_v15.json").open(encoding="utf-8") as testfile:
            parser = GitlabSecretDetectionReportParser()
            findings = parser.get_findings(testfile, Test())
        self.validate_locations(findings)
        first_finding = findings[0]
        self.assertEqual(1, len(findings))
        self.assertEqual(datetime(2021, 6, 2, 9, 13, 9), first_finding.date)
        self.assertEqual(5, first_finding.line)
        self.assertEqual("Critical", first_finding.severity)
        self.assertEqual("README.md", first_finding.file_path)
        self.assertEqual("AWS\nAKIAIOSFODNN7EXAMPLE", first_finding.description)
        self.assertEqual(
            "714ed3e4e289ad35a089e0a888e8d0120b6a6083b1090a189cbc6a3227396240",
            first_finding.unique_id_from_tool,
        )

    def test_gitlab_secret_detection_report_parser_with_many_vuln_has_many_findings_v14(
        self,
    ):
        with (get_unit_tests_scans_path("gitlab_secret_detection_report") / "gitlab_secret_detection_report_3_vuln_v14.json").open(encoding="utf-8") as testfile:
            parser = GitlabSecretDetectionReportParser()
            findings = parser.get_findings(testfile, Test())
        self.validate_locations(findings)
        self.assertEqual(3, len(findings))

    def test_gitlab_secret_detection_report_parser_with_many_vuln_has_many_findings_v15(
        self,
    ):
        with (get_unit_tests_scans_path("gitlab_secret_detection_report") / "gitlab_secret_detection_report_3_vuln_v15.json").open(encoding="utf-8") as testfile:
            parser = GitlabSecretDetectionReportParser()
            findings = parser.get_findings(testfile, Test())
        self.validate_locations(findings)
        self.assertEqual(3, len(findings))

    def get_findings_without(self, *fields):
        with (get_unit_tests_scans_path("gitlab_secret_detection_report") / "gitlab_secret_detection_report_1_vuln_v15.json").open(encoding="utf-8") as testfile:
            data = json.load(testfile)
        for field in fields:
            data["vulnerabilities"][0].pop(field, None)
        return GitlabSecretDetectionReportParser().get_findings(io.StringIO(json.dumps(data)), Test())

    def test_gitlab_secret_detection_report_parser_without_name(self):
        findings = self.get_findings_without("message", "name")
        self.assertEqual(1, len(findings))
        self.assertEqual("Secret detected; please remove and revoke it if this is a leak.", findings[0].title)

    def test_gitlab_secret_detection_report_parser_without_description(self):
        findings = self.get_findings_without("description")
        self.assertEqual(1, len(findings))
        self.assertEqual(f"{findings[0].title}\nAKIAIOSFODNN7EXAMPLE", findings[0].description)

    def test_gitlab_secret_detection_report_parser_without_severity(self):
        findings = self.get_findings_without("severity")
        self.assertEqual(1, len(findings))
        self.assertEqual("Info", findings[0].severity)
