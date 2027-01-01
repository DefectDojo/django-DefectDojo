from datetime import datetime, timedelta, timezone
from pathlib import Path

from dojo.models import Test
from dojo.tools.cyberwatch_galeax.parser import CyberwatchGaleaxParser
from unittests.dojo_test_case import DojoTestCase

# The date the report gives for the host in one_cve.json: "fixed_at": "2025-01-20T19:25:39.791+01:00"
FIXED_AT = datetime(2025, 1, 20, 19, 25, 39, 791000, tzinfo=timezone(timedelta(hours=1)))


class TestCyberwatchGaleaxParser(DojoTestCase):

    def setUp(self):
        self.parser = CyberwatchGaleaxParser()
        self.test = Test()

    def test_no_findings(self):
        testfile = Path("unittests/scans/cyberwatch_galeax/no_findings.json")
        with testfile.open("rb") as file:
            findings = self.parser.get_findings(file, self.test)
            self.assertEqual(0, len(findings))

    def test_one_security_issue(self):
        testfile = Path("unittests/scans/cyberwatch_galeax/one_security_issue.json")
        with testfile.open("rb") as file:
            findings = self.parser.get_findings(file, self.test)
            self.assertEqual(1, len(findings))
            self.validate_locations(findings)
            finding = findings[0]
            self.assertEqual("Security Issue - Fingerprint Web Application Framework", finding.title)
            self.assertEqual("Info", finding.severity)
            self.assertEqual("No mitigation provided.", finding.mitigation)
            self.assertEqual("", finding.references)
            locations = [e.host for e in self.get_unsaved_locations(finding)]
            self.assertEqual(2, len(locations))
            self.assertTrue(all(host == "host" for host in locations))

    def test_one_cve(self):
        testfile = Path("unittests/scans/cyberwatch_galeax/one_cve.json")
        with testfile.open("rb") as file:
            findings = self.parser.get_findings(file, self.test)
            self.assertEqual(1, len(findings))
            self.validate_locations(findings)
            finding = findings[0]
            self.assertEqual("CVE-2023-42366", finding.title)
            self.assertEqual("Medium", finding.severity)
            self.assertIn("CVSS Base vector:", finding.description)
            self.assertIn("CVE Published At: 2023-11-27T23:15:07.420+01:00", finding.description)
            self.assertIn("Exploit Code Maturity: proof_of_concept", finding.description)
            self.assertTrue(finding.mitigation.startswith("Fixed At:"))
            self.assertFalse(finding.active)
            self.assertEqual(FIXED_AT, finding.mitigated)
            self.assertEqual(f"Fixed At: {FIXED_AT}", finding.mitigation)
            self.assertEqual(0.00044, finding.epss_score)
            self.assertEqual("Updated At: 2024-12-06T14:15:19.530+01:00", finding.references)
            self.assertEqual(787, finding.cwe)
            self.assertEqual([787, "118", "664", "119"], finding.unsaved_cwes)
            self.assertEqual(1, len(self.get_unsaved_locations(finding)))
            # Validate locations
            locations = [e.host for e in self.get_unsaved_locations(finding)]
            self.assertIn("computer_name", locations)

    def test_one_cve_state_does_not_change_between_imports(self):
        """The same report imported twice must give the same finding, so a reimport does not rewrite it."""
        testfile = Path("unittests/scans/cyberwatch_galeax/one_cve.json")
        with testfile.open("rb") as file:
            first = self.parser.get_findings(file, self.test)[0]
        with testfile.open("rb") as file:
            second = self.parser.get_findings(file, self.test)[0]
        self.assertEqual(first.mitigated, second.mitigated)
        self.assertEqual(first.mitigation, second.mitigation)

    def test_one_cve_on_a_vulnerable_host_is_not_mitigated(self):
        testfile = Path("unittests/scans/cyberwatch_galeax/one_cve_active_server.json")
        with testfile.open("rb") as file:
            findings = self.parser.get_findings(file, self.test)
        self.assertEqual(1, len(findings))
        finding = findings[0]
        self.assertEqual("CVE-2023-42366", finding.title)
        self.assertTrue(finding.active)
        self.assertIsNone(finding.mitigated)
        self.assertEqual("No mitigation provided.", finding.mitigation)

    def test_cve_with_affected_products(self):
        """A CVE that lists affected products imports, one finding per product."""
        testfile = Path("unittests/scans/cyberwatch_galeax/cve_with_products.json")
        with testfile.open("rb") as file:
            findings = self.parser.get_findings(file, self.test)
        self.assertEqual(2, len(findings))
        self.validate_locations(findings)
        by_title = {finding.title: finding for finding in findings}

        fixed = by_title["CVE-2024-0001 on openssl"]
        self.assertEqual("High", fixed.severity)
        self.assertEqual("openssl", fixed.component_name)
        self.assertEqual("3.0.11", fixed.component_version)
        self.assertFalse(fixed.active)
        self.assertEqual(FIXED_AT, fixed.mitigated)
        self.assertEqual(["host-a"], [location.host for location in self.get_unsaved_locations(fixed)])

        vulnerable = by_title["CVE-2024-0002 on log4j"]
        self.assertEqual("Critical", vulnerable.severity)
        self.assertEqual("log4j", vulnerable.component_name)
        self.assertEqual("2.17.1", vulnerable.component_version)
        self.assertTrue(vulnerable.active)
        self.assertIsNone(vulnerable.mitigated)
        self.assertEqual("No mitigation provided.", vulnerable.mitigation)
        self.assertEqual(["host-b"], [location.host for location in self.get_unsaved_locations(vulnerable)])

    def test_mixed_findings(self):
        testfile = Path("unittests/scans/cyberwatch_galeax/mixed_findings.json")
        with testfile.open("rb") as file:
            findings = self.parser.get_findings(file, self.test)

            self.assertEqual(3, len(findings))
            self.validate_locations(findings)

            cve_findings = [f for f in findings if f.title.startswith("CVE-")]
            security_issues = [f for f in findings if f.title.startswith("Security Issue")]

            self.assertEqual(1, len(cve_findings))
            self.assertEqual(2, len(security_issues))

            cve_finding = cve_findings[0]
            self.assertEqual("CVE-2023-42366", cve_finding.title)
            self.assertEqual("Medium", cve_finding.severity)
            self.assertIn("CVE Published At:", cve_finding.description)
            self.assertIn("Updated At: 2024-12-06T14:15:19.530+01:00", cve_finding.references)
            self.assertEqual(0.00044, cve_finding.epss_score)
            self.assertEqual(787, cve_finding.cwe)
            self.assertIsNone(cve_finding.component_name)
            self.assertEqual(1, len(self.get_unsaved_locations(cve_finding)))

            for sec_issue in security_issues:
                self.assertTrue(sec_issue.title.startswith("Security Issue - "))
                self.assertIn(sec_issue.severity, ["Critical", "High", "Medium", "Low", "Info"])
                self.assertTrue(len(self.get_unsaved_locations(sec_issue)) > 0)
                self.assertIsNotNone(sec_issue.description)
                self.assertIsNotNone(sec_issue.mitigation)
                self.assertIsNotNone(sec_issue.impact)
                self.assertIsNotNone(sec_issue.references)
