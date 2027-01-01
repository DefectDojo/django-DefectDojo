import io
import json

from dojo.models import Finding, Test
from dojo.tools.stackrox.parser import StackroxParser
from unittests.dojo_test_case import DojoTestCase, get_unit_tests_scans_path


class TestStackroxParser(DojoTestCase):

    def parse(self, filename):
        with (get_unit_tests_scans_path("stackrox") / filename).open(encoding="utf-8") as testfile:
            return StackroxParser().get_findings(testfile, Test())

    def parse_data(self, data):
        return StackroxParser().get_findings(io.StringIO(json.dumps(data)), Test())

    def dedupe_keys(self, findings):
        return {(f.vuln_id_from_tool, f.component_name, f.component_version) for f in findings}

    def test_no_vuln(self):
        self.assertEqual(0, len(self.parse("no_vuln.json")))

    def test_legacy_scanned_image_without_components(self):
        self.assertEqual(0, len(self.parse_data({"scan": {"operatingSystem": "debian:12"}})))

    def test_one_vuln(self):
        findings = self.parse("one_vuln.json")
        self.assertEqual(1, len(findings))
        finding = findings[0]
        self.assertEqual("CVE-2021-44832: log4j-core 2.17.0", finding.title)
        self.assertEqual("Medium", finding.severity)
        self.assertEqual("CVE-2021-44832", finding.vuln_id_from_tool)
        self.assertEqual(["CVE-2021-44832"], finding.unsaved_vulnerability_ids)
        self.assertEqual("log4j-core", finding.component_name)
        self.assertEqual("2.17.0", finding.component_version)
        self.assertEqual("Upgrade log4j-core to version 2.17.1.", finding.mitigation)
        self.assertTrue(finding.fix_available)
        self.assertEqual("2.17.1", finding.fix_version)
        self.assertEqual("https://nvd.nist.gov/vuln/detail/CVE-2021-44832", finding.references)
        self.assertIn("**CVSS score:** 6.6", finding.description)
        # The CVSS version of the score is not in this format
        self.assertIsNone(finding.cvssv3_score)
        self.assertTrue(finding.static_finding)
        self.assertFalse(finding.dynamic_finding)

    def test_many_vulns(self):
        findings = self.parse("many_vulns.json")
        self.assertEqual(6, len(findings))
        for finding in findings:
            with self.subTest(finding=finding.title):
                self.assertIn(finding.severity, Finding.SEVERITIES)
        severities = [finding.severity for finding in findings]
        self.assertEqual(1, severities.count("Critical"))
        self.assertEqual(3, severities.count("High"))
        self.assertEqual(1, severities.count("Medium"))
        self.assertEqual(1, severities.count("Low"))

    def test_versions_of_one_package_are_separate_findings(self):
        findings = [f for f in self.parse("many_vulns.json") if f.component_name == "glibc"]
        self.assertEqual({"2.36", "2.37"}, {f.component_version for f in findings})

    def test_component_without_version(self):
        """An empty string would give another hash code on reimport than the saved None."""
        for filename in ("many_vulns.json", "legacy_many_vulns.json"):
            with self.subTest(filename=filename):
                finding = next(f for f in self.parse(filename) if f.component_name == "apt")
                self.assertIsNone(finding.component_version)
                self.assertEqual("CVE-2011-3374: apt", finding.title)

    def test_legacy_one_vuln(self):
        findings = self.parse("legacy_one_vuln.json")
        # The same jar is in two places in the image
        self.assertEqual(1, len(findings))
        finding = findings[0]
        self.assertEqual(2, finding.nb_occurences)
        self.assertEqual("app/lib/log4j-core-2.14.1.jar", finding.file_path)
        self.assertIn("**Location:** app/lib/log4j-core-2.14.1.jar", finding.description)
        self.assertIn("**Location:** opt/agent/log4j-core-2.14.1.jar", finding.description)
        self.assertEqual("CVE-2021-44228: log4j-core 2.14.1", finding.title)
        self.assertEqual("Critical", finding.severity)
        self.assertTrue(finding.description.startswith("JNDI features used in configuration"))
        self.assertIn("**Image:** registry.example.com/shop/backend:1.4.2", finding.description)
        self.assertEqual("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", finding.cvssv3)
        self.assertEqual(10.0, finding.cvssv3_score)
        self.assertEqual(0.94358, finding.epss_score)
        self.assertEqual(0.99957, finding.epss_percentile)
        self.assertTrue(finding.known_exploited)

    def test_both_formats_give_the_same_findings(self):
        """many_vulns.json and legacy_many_vulns.json are two reports of the same scan."""
        findings = self.parse("many_vulns.json")
        legacy_findings = self.parse("legacy_many_vulns.json")
        self.assertEqual(len(findings), len(legacy_findings))
        self.assertEqual(self.dedupe_keys(findings), self.dedupe_keys(legacy_findings))
        self.assertEqual(
            {f.title: f.severity for f in findings},
            {f.title: f.severity for f in legacy_findings},
        )

    def test_legacy_optional_fields(self):
        vulnerabilities = [
            # A CVSS v2 score has no scoreVersion, and a vulnerability without a rating has no severity
            {"cve": "CVE-2000-0001", "cvss": 5},
            {"cve": "CVE-2000-0002", "cvss": 7.5, "scoreVersion": "V3", "severity": "IMPORTANT_VULNERABILITY_SEVERITY"},
            {"cve": "CVE-2000-0003", "severity": "LOW_VULNERABILITY_SEVERITY", "state": "FALSE_POSITIVE"},
        ]
        findings = self.parse_data({"scan": {"components": [{"name": "a"}, {"name": "b", "version": "1", "vulns": vulnerabilities}]}})
        self.assertEqual(3, len(findings))

        with self.subTest("CVSS v2, no severity and no fix"):
            self.assertEqual("Info", findings[0].severity)
            self.assertIsNone(findings[0].cvssv3_score)
            self.assertIsNone(findings[0].mitigation)
            self.assertFalse(findings[0].fix_available)
            self.assertFalse(findings[0].known_exploited)

        with self.subTest("CVSS v3 score without a vector"):
            self.assertEqual("High", findings[1].severity)
            self.assertIsNone(findings[1].cvssv3)
            self.assertEqual(7.5, findings[1].cvssv3_score)
            self.assertFalse(findings[1].false_p)

        with self.subTest("marked as false positive in StackRox"):
            self.assertTrue(findings[2].false_p)
            self.assertFalse(findings[2].active)

    def test_other_json_is_rejected(self):
        reports = {
            "list": [],
            "roxctl image check": {"results": [], "summary": {"TOTAL": 0}},
            "image that was not scanned": {"name": {"fullName": "registry.example.com/shop/backend:1.4.2"}, "notes": ["MISSING_SCAN_DATA"]},
        }
        for name, report in reports.items():
            with self.subTest(report=name), self.assertRaisesMessage(ValueError, "roxctl image scan"):
                self.parse_data(report)
