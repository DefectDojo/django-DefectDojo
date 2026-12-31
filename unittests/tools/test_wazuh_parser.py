import io
import json

from dojo.models import Test
from dojo.tools.wazuh.parser import WazuhParser
from unittests.dojo_test_case import DojoTestCase, get_unit_tests_scans_path


class TestWazuhParser(DojoTestCase):

    def test_parse_v4_7_no_findings(self):
        with (get_unit_tests_scans_path("wazuh") / "v4-7_no_findings.json").open(encoding="utf-8") as testfile:
            parser = WazuhParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(0, len(findings))

    def test_parse_v4_7_one_finding(self):
        with (get_unit_tests_scans_path("wazuh") / "v4-7_one_finding.json").open(encoding="utf-8") as testfile:
            parser = WazuhParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(1, len(findings))
            self.validate_locations(findings)
            finding = findings[0]
            self.assertEqual("Medium", finding.severity)
            self.assertEqual("CVE-1234-123123", finding.unsaved_vulnerability_ids)
            self.assertEqual("asdf", finding.component_name)
            self.assertEqual("4.3.1", finding.component_version)
            self.assertEqual(5.5, finding.cvssv3_score)

    def test_parse_v4_7_many_finding(self):
        with (get_unit_tests_scans_path("wazuh") / "v4-7_many_findings.json").open(encoding="utf-8") as testfile:
            parser = WazuhParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(6, len(findings))
            self.validate_locations(findings)
            finding = findings[-1]
            self.assertEqual("2023-02-08", finding.date)

    def test_parse_v4_7_one_finding_with_location(self):
        with (get_unit_tests_scans_path("wazuh") / "v4-7_one_finding_with_endpoint.json").open(encoding="utf-8") as testfile:
            parser = WazuhParser()
            findings = parser.get_findings(testfile, Test())
            self.validate_locations(findings)
            self.assertEqual(1, len(findings))
            finding = findings[0]
            self.assertEqual("Medium", finding.severity)
            self.assertEqual("CVE-1234-1234", finding.unsaved_vulnerability_ids)
            self.assertEqual(6.5, finding.cvssv3_score)
            location = self.get_unsaved_locations(finding)[0]
            self.assertEqual("agent-1", location.host)
            self.assertEqual("asdf", finding.component_name)
            self.assertEqual("1", finding.component_version)
            self.assertEqual("2023-12-13", finding.date)

    def test_parse_v4_8_many_findings(self):
        with (get_unit_tests_scans_path("wazuh") / "v4-8_many_findings.json").open(encoding="utf-8") as testfile:
            parser = WazuhParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(10, len(findings))
            self.validate_locations(findings)
            self.assertEqual("CVE-2025-27558 affects (version: 6.8.0-60.63)", findings[0].title)
            self.assertEqual("Critical", findings[0].severity)
            self.assertEqual(9.1, findings[0].cvssv3_score)

    def test_parse_v4_8_missing_optional_fields(self):
        with (get_unit_tests_scans_path("wazuh") / "v4-8_missing_optional_fields.json").open(encoding="utf-8") as testfile:
            parser = WazuhParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(4, len(findings))
            self.validate_locations(findings)
            complete = findings[0]
            self.assertEqual("CVE-2025-1111 affects (version: 6.8.0-60.63)", complete.title)
            self.assertEqual("2025-05-21", complete.publish_date)
            no_publish_date = findings[1]
            self.assertEqual("CVE-2025-2222 affects (version: 6.8.0-60.63)", no_publish_date.title)
            self.assertIsNone(no_publish_date.publish_date)
            no_package_version = findings[2]
            self.assertEqual("CVE-2025-3333", no_package_version.title)
            self.assertEqual("linux-image-6.8.0-60-generic", no_package_version.component_name)
            self.assertIsNone(no_package_version.component_version)
            no_package = findings[3]
            self.assertEqual("CVE-2025-4444", no_package.title)
            self.assertIsNone(no_package.component_name)
            self.assertIsNone(no_package.component_version)

    def test_parse_v4_8_keeps_every_package_of_a_cve(self):
        with (get_unit_tests_scans_path("wazuh") / "v4-8_one_cve_many_packages.json").open(encoding="utf-8") as testfile:
            parser = WazuhParser()
            findings = parser.get_findings(testfile, Test())
            self.validate_locations(findings)
            # the last document repeats the first one, so it adds nothing
            self.assertEqual(
                [
                    ("CVE-2024-7264", "curl", "8.5.0-2ubuntu10.1"),
                    ("CVE-2024-7264", "libcurl4t64", "8.5.0-2ubuntu10.1"),
                    ("CVE-2025-27558", "linux-image-6.8.0-60-generic", "6.8.0-60.63"),
                    ("CVE-2025-27558", "linux-image-6.8.0-62-generic", "6.8.0-62.65"),
                ],
                [(finding.unsaved_vulnerability_ids[0], finding.component_name, finding.component_version) for finding in findings],
            )
            self.assertEqual(4, len({finding.unique_id_from_tool for finding in findings}))

    def test_parse_v4_8_hyphens_do_not_mix_up_packages(self):
        # joined with a hyphen, both would read "libfoo-1-2"
        packages = [("libfoo-1", "2"), ("libfoo", "1-2")]
        report = {"hits": {"hits": [
            {"_source": {
                "agent": {"id": "001"},
                "package": {"name": name, "version": version},
                "vulnerability": {"id": "CVE-2024-7264", "severity": "Medium"},
            }}
            for name, version in packages
        ]}}
        findings = WazuhParser().get_findings(io.StringIO(json.dumps(report)), Test())
        self.assertEqual(packages, [(finding.component_name, finding.component_version) for finding in findings])
        self.assertEqual(2, len({finding.unique_id_from_tool for finding in findings}))

    def test_parse_wazuh_abnormal_severity(self):
        with (get_unit_tests_scans_path("wazuh") / "wazuh_abnormal_severity.json").open(encoding="utf-8") as testfile:
            parser = WazuhParser()
            findings = parser.get_findings(testfile, Test())
            for finding in findings:
                self.assertEqual("Info", finding.severity)

    def test_parse_v4_8_many_findings_with_location(self):
        with (get_unit_tests_scans_path("wazuh") / "v4-8_many_findings.json").open(encoding="utf-8") as testfile:
            parser = WazuhParser()
            findings = parser.get_findings(testfile, Test())
            finding = findings[0]
            self.assertEqual(10, len(findings))
            self.validate_locations(findings)
            self.assertEqual("CVE-2025-27558 affects (version: 6.8.0-60.63)", findings[0].title)
            self.assertEqual("Critical", findings[0].severity)
            self.assertEqual(9.1, findings[0].cvssv3_score)
            location = self.get_unsaved_locations(finding)[0]
            self.assertEqual("myhost0", location.host)
            self.assertEqual("linux-image-6.8.0-60-generic", finding.component_name)
            self.assertEqual("6.8.0-60.63", finding.component_version)
            self.assertEqual("2025-06-30", finding.date)
