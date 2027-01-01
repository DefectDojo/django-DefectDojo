import io
import json

from dojo.models import Finding, Test
from dojo.tools.gitlab_dep_scan.parser import GitlabDepScanParser
from unittests.dojo_test_case import DojoTestCase, get_unit_tests_scans_path


class TestGitlabDepScanParser(DojoTestCase):

    def test_parse_file_with_no_vuln_has_no_findings(self):
        with (get_unit_tests_scans_path("gitlab_dep_scan") / "gl-dependency-scanning-report-0-vuln.json").open(encoding="utf-8") as testfile:
            parser = GitlabDepScanParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(0, len(findings))

    def test_parse_file_with_one_vuln_has_one_finding_v14(self):
        with (get_unit_tests_scans_path("gitlab_dep_scan") / "gl-dependency-scanning-report-1-vuln_v14.json").open(encoding="utf-8") as testfile:
            parser = GitlabDepScanParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(1, len(findings))

    def test_parse_file_with_one_vuln_has_one_finding_v15(self):
        with (get_unit_tests_scans_path("gitlab_dep_scan") / "gl-dependency-scanning-report-1-vuln_v15.json").open(encoding="utf-8") as testfile:
            parser = GitlabDepScanParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(1, len(findings))

    def test_parse_file_with_multiple_cwe_v15(self):
        with (get_unit_tests_scans_path("gitlab_dep_scan") / "gl-dependency-scanning-report-multiple-cwe-fabricated_v15.json").open(encoding="utf-8") as testfile:
            parser = GitlabDepScanParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(1, len(findings))
            finding = findings[0]
            self.assertEqual(776, finding.cwe)  # primary is the first CWE identifier
            self.assertEqual([776, 400], finding.unsaved_cwes)  # both CWE identifiers are kept

    def test_parse_file_with_cwe_prefix_in_value(self):
        # a CWE identifier whose value is written as "CWE-776" is read as 776, and one without a number is skipped
        with (get_unit_tests_scans_path("gitlab_dep_scan") / "gl-dependency-scanning-report-multiple-cwe-fabricated_v15.json").open(encoding="utf-8") as testfile:
            report = json.load(testfile)
        values = iter(["CWE-776", "NVD-CWE-noinfo"])
        for identifier in report["vulnerabilities"][0]["identifiers"]:
            if identifier["type"].lower() == "cwe":
                identifier["value"] = next(values)
        findings = GitlabDepScanParser().get_findings(io.StringIO(json.dumps(report)), Test())
        self.assertEqual(1, len(findings))
        self.assertEqual(776, findings[0].cwe)
        self.assertEqual([776], findings[0].unsaved_cwes)
        Finding._meta.get_field("cwe").get_prep_value(findings[0].cwe)

    def test_parse_file_with_two_vuln_has_one_missing_component__v14(self):
        with (get_unit_tests_scans_path("gitlab_dep_scan") / "gl-dependency-scanning-report-2-vuln-missing-component_v14.json").open(encoding="utf-8") as testfile:
            parser = GitlabDepScanParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(2, len(findings))
            finding = findings[0]
            self.assertEqual(None, finding.component_name)
            self.assertEqual(None, finding.component_version)
            finding = findings[1]
            self.assertEqual("golang.org/x/crypto", finding.component_name)
            self.assertEqual("v0.0.0-20190308221718-c2843e01d9a2", finding.component_version)

    def test_parse_file_with_two_vuln_has_one_missing_component__v15(self):
        with (get_unit_tests_scans_path("gitlab_dep_scan") / "gl-dependency-scanning-report-2-vuln-missing-component_v15.json").open(encoding="utf-8") as testfile:
            parser = GitlabDepScanParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(2, len(findings))
            finding = findings[0]
            self.assertEqual(None, finding.component_name)
            self.assertEqual(None, finding.component_version)
            finding = findings[1]
            self.assertEqual("golang.org/x/crypto", finding.component_name)
            self.assertEqual("v0.0.0-20190308221718-c2843e01d9a2", finding.component_version)

    def test_parse_file_with_multiple_vuln_has_multiple_findings_v14(self):
        with (get_unit_tests_scans_path("gitlab_dep_scan") / "gl-dependency-scanning-report-many-vuln_v14.json").open(encoding="utf-8") as testfile:
            parser = GitlabDepScanParser()
            findings = parser.get_findings(testfile, Test())
            self.assertGreater(len(findings), 2)

            self.assertEqual(1, len(findings[0].unsaved_vulnerability_ids))
            self.assertEqual("CVE-2020-29652", findings[0].unsaved_vulnerability_ids[0])

    def test_parse_file_with_multiple_vuln_has_multiple_findings_v15(self):
        with (get_unit_tests_scans_path("gitlab_dep_scan") / "gl-dependency-scanning-report-many-vuln_v15.json").open(encoding="utf-8") as testfile:
            parser = GitlabDepScanParser()
            findings = parser.get_findings(testfile, Test())
            self.assertGreater(len(findings), 2)

            self.assertEqual(1, len(findings[0].unsaved_vulnerability_ids))
            self.assertEqual("CVE-2020-29652", findings[0].unsaved_vulnerability_ids[0])
