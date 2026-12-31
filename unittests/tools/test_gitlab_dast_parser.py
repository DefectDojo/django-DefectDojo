
import io
import json

from dojo.models import Test
from dojo.tools.gitlab_dast.parser import GitlabDastParser
from unittests.dojo_test_case import DojoTestCase, get_unit_tests_scans_path


class TestGitlabDastParser(DojoTestCase):
    def test_parse_file_with_no_vuln_has_no_findings(self):
        with (get_unit_tests_scans_path("gitlab_dast") / "gitlab_dast_zero_vul.json").open(encoding="utf-8") as testfile:
            parser = GitlabDastParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(0, len(findings))

    def test_parse_file_with_one_vuln_has_one_finding_v14(self):
        with (get_unit_tests_scans_path("gitlab_dast") / "gitlab_dast_one_vul_v14.json").open(encoding="utf-8") as testfile:
            parser = GitlabDastParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(1, len(findings))
            self.validate_locations(findings)

            finding = findings[0]
            self.assertEqual(
                "5ec00bbc-2e53-44cb-83e9-3d35365277e3", finding.unique_id_from_tool,
            )
            self.assertEqual(3, finding.scanner_confidence)
            # vulnerability does not have a name: fallback to using id as a title
            self.assertEqual("5ec00bbc-2e53-44cb-83e9-3d35365277e3", finding.title)
            self.assertIsInstance(finding.description, str)

            date = finding.date.strftime("%Y-%m-%dT%H:%M:%S.%f")
            self.assertEqual("2021-04-23T15:46:40.615000", date)
            self.assertIsNone(finding.references)  # should be None as there are no links

            self.assertEqual("High", finding.severity)
            self.assertEqual("", finding.mitigation)  # no solution proposed

            self.assertEqual(359, finding.cwe)

    def test_parse_file_with_one_vuln_has_one_finding_v15(self):
        with (get_unit_tests_scans_path("gitlab_dast") / "gitlab_dast_one_vul_v15.json").open(encoding="utf-8") as testfile:
            parser = GitlabDastParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(1, len(findings))
            self.validate_locations(findings)

            finding = findings[0]
            self.assertEqual(
                "5ec00bbc-2e53-44cb-83e9-3d35365277e3", finding.unique_id_from_tool,
            )
            self.assertEqual(None, finding.scanner_confidence)
            # vulnerability does not have a name: fallback to using id as a title
            self.assertEqual("5ec00bbc-2e53-44cb-83e9-3d35365277e3", finding.title)
            self.assertIsInstance(finding.description, str)

            date = finding.date.strftime("%Y-%m-%dT%H:%M:%S.%f")
            self.assertEqual("2021-04-23T15:46:40.615000", date)
            self.assertIsNone(finding.references)  # should be None as there are no links

            self.assertEqual("High", finding.severity)
            self.assertEqual("", finding.mitigation)  # no solution proposed

            self.assertEqual(359, finding.cwe)

    def test_parse_file_with_multiple_cwe_v15(self):
        with (get_unit_tests_scans_path("gitlab_dast") / "gitlab_dast_multiple_cwe_fabricated_v15.json").open(encoding="utf-8") as testfile:
            parser = GitlabDastParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(1, len(findings))
            finding = findings[0]
            self.assertEqual(359, finding.cwe)  # primary is the first CWE identifier
            self.assertEqual([359, 200], finding.unsaved_cwes)  # both CWE identifiers are kept

    def test_parse_file_with_cwe_prefix_in_value(self):
        # a CWE identifier whose value is written as "CWE-359" is read as 359, and one without a number is skipped
        with (get_unit_tests_scans_path("gitlab_dast") / "gitlab_dast_multiple_cwe_fabricated_v15.json").open(encoding="utf-8") as testfile:
            report = json.load(testfile)
        values = iter(["CWE-359", "NVD-CWE-noinfo"])
        for identifier in report["vulnerabilities"][0]["identifiers"]:
            if identifier["type"].lower() == "cwe":
                identifier["value"] = next(values)
        findings = GitlabDastParser().get_findings(io.StringIO(json.dumps(report)), Test())
        self.assertEqual(1, len(findings))
        self.assertEqual(359, findings[0].cwe)
        self.assertEqual([359], findings[0].unsaved_cwes)

    def test_parse_file_with_multiple_vuln_has_multiple_findings_v14(self):
        with (get_unit_tests_scans_path("gitlab_dast") / "gitlab_dast_many_vul_v14.json").open(encoding="utf-8") as testfile:
            parser = GitlabDastParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(10, len(findings))
            self.validate_locations(findings)

            # the first one is done above
            finding = findings[1]
            # must-have fields
            self.assertEqual(3, finding.scanner_confidence)
            self.assertIn("Content Security Policy (CSP)", finding.description)
            self.assertEqual(False, finding.static_finding)
            self.assertEqual(True, finding.dynamic_finding)

            # conditional fields
            date = finding.date.strftime("%Y-%m-%dT%H:%M:%S.%f")
            self.assertEqual("2021-04-23T15:46:40.644000", date)
            self.assertEqual(
                "87e98ddf-7d75-444a-be6d-45400151a0fe", finding.unique_id_from_tool,
            )
            # vulnerability does not have a name: fallback to using id as a title
            self.assertEqual(finding.unique_id_from_tool, finding.title)
            self.assertEqual(16, finding.cwe)
            self.assertIn("http://www.w3.org/TR/CSP/", finding.references)
            self.assertEqual("Medium", finding.severity)
            location = self.get_unsaved_locations(finding)[0]
            self.assertEqual(str(location), "http://api-server/v1/tree/10")
            self.assertEqual(location.host, "api-server")  # host port path
            self.assertEqual(location.port, 80)
            self.assertEqual(location.path, "v1/tree/10")
            self.assertIn("Ensure that your web server,", finding.mitigation)

    def test_parse_file_with_multiple_vuln_has_multiple_findings_v15(self):
        with (get_unit_tests_scans_path("gitlab_dast") / "gitlab_dast_many_vul_v15.json").open(encoding="utf-8") as testfile:
            parser = GitlabDastParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(10, len(findings))
            self.validate_locations(findings)

            # the first one is done above
            finding = findings[1]
            # must-have fields
            self.assertEqual(None, finding.scanner_confidence)
            self.assertIn("Content Security Policy (CSP)", finding.description)
            self.assertEqual(False, finding.static_finding)
            self.assertEqual(True, finding.dynamic_finding)

            # conditional fields
            date = finding.date.strftime("%Y-%m-%dT%H:%M:%S.%f")
            self.assertEqual("2021-04-23T15:46:40.644000", date)
            self.assertEqual(
                "87e98ddf-7d75-444a-be6d-45400151a0fe", finding.unique_id_from_tool,
            )
            # vulnerability does not have a name: fallback to using id as a title
            self.assertEqual(finding.unique_id_from_tool, finding.title)
            self.assertEqual(16, finding.cwe)
            self.assertIn("http://www.w3.org/TR/CSP/", finding.references)
            self.assertEqual("Medium", finding.severity)
            location = self.get_unsaved_locations(finding)[0]
            self.assertEqual(str(location), "http://api-server/v1/tree/10")
            self.assertEqual(location.host, "api-server")  # host port path
            self.assertEqual(location.port, 80)
            self.assertEqual(location.path, "v1/tree/10")
            self.assertIn("Ensure that your web server,", finding.mitigation)

    def test_parse_file_issue_12050(self):
        with (get_unit_tests_scans_path("gitlab_dast") / "issue_12050.json").open(encoding="utf-8") as testfile:
            parser = GitlabDastParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(1, len(findings))
            self.validate_locations(findings)
            # check req/resp
            finding = findings[0]
            self.assertEqual(1, len(finding.unsaved_req_resp))
            req_resp = finding.unsaved_req_resp[0]
            self.assertIn("req", req_resp)
            self.assertIsNotNone(req_resp["req"])
            self.assertIsInstance(req_resp["req"], str)
            self.assertIn("resp", req_resp)
            self.assertIsNotNone(req_resp["resp"])
            self.assertIsInstance(req_resp["resp"], str)

    def test_parse_file_with_missing_optional_fields_v15(self):
        with (get_unit_tests_scans_path("gitlab_dast") / "gitlab_dast_optional_fields_fabricated_v15.json").open(encoding="utf-8") as testfile:
            parser = GitlabDastParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(4, len(findings))
            self.validate_locations(findings)

            with self.subTest("only the required fields"):
                self.assertEqual("Info", findings[0].severity)
                self.assertIsNone(findings[0].references)
                self.assertFalse(hasattr(findings[0], "unsaved_req_resp"))

            with self.subTest("unknown severity"):
                self.assertEqual("Info", findings[1].severity)

            with self.subTest("evidence with a summary only"):
                self.assertEqual("Low", findings[2].severity)
                self.assertFalse(hasattr(findings[2], "unsaved_req_resp"))

            with self.subTest("evidence without a response"):
                self.assertEqual("High", findings[3].severity)
                req_resp = findings[3].unsaved_req_resp[0]
                self.assertIn("Request Method: GET", req_resp["req"])
                self.assertEqual("", req_resp["resp"])
