import io

from dojo.models import Finding, Test
from dojo.tools.cve_lite_cli.parser import CveLiteCliParser
from unittests.dojo_test_case import DojoTestCase, get_unit_tests_scans_path


class TestCveLiteCliParser(DojoTestCase):
    def parse(self, filename):
        with (get_unit_tests_scans_path("cve_lite_cli") / filename).open(encoding="utf-8") as file:
            return list(CveLiteCliParser().get_findings(file, Test()))

    def test_scan_type_metadata(self):
        parser = CveLiteCliParser()
        self.assertEqual(["CVE Lite CLI Scan"], parser.get_scan_types())
        self.assertEqual("CVE Lite CLI Scan", parser.get_label_for_scan_types("CVE Lite CLI Scan"))
        self.assertIn("--json", parser.get_description_for_scan_types("CVE Lite CLI Scan"))

    def test_no_vuln(self):
        self.assertEqual(0, len(self.parse("no_vuln.json")))

    def test_one_vuln(self):
        findings = self.parse("one_vuln.json")
        self.assertEqual(1, len(findings))
        finding = findings[0]

        self.assertEqual("ms: Vercel ms Inefficient Regular Expression Complexity vulnerability", finding.title)
        self.assertEqual("Medium", finding.severity)
        self.assertIn(finding.severity, Finding.SEVERITIES)
        self.assertEqual("ms", finding.component_name)
        self.assertEqual("1.0.0", finding.component_version)
        self.assertEqual("GHSA-w9mr-4mfr-499f", finding.vuln_id_from_tool)
        self.assertEqual(["GHSA-w9mr-4mfr-499f", "CVE-2017-20162"], finding.unsaved_vulnerability_ids)
        self.assertEqual("https://osv.dev/vulnerability/GHSA-w9mr-4mfr-499f", finding.references)
        self.assertEqual("package-lock.json", finding.file_path)
        self.assertEqual("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L", finding.cvssv3)
        self.assertEqual(5.3, finding.cvssv3_score)
        self.assertEqual(0.01107, finding.epss_score)
        self.assertEqual(0.67436, finding.epss_percentile)
        self.assertTrue(finding.fix_available)
        self.assertEqual("2.0.0", finding.fix_version)
        self.assertTrue(finding.static_finding)
        self.assertFalse(finding.dynamic_finding)

        self.assertIn("**Installed version:** 1.0.0", finding.description)
        self.assertIn("**Relationship:** direct", finding.description)
        self.assertIn("**Dependency paths:** project > ms", finding.description)
        self.assertIn("**Priority signal:** low_priority", finding.description)
        self.assertEqual(
            "Upgrade ms to 2.0.0+ in this project.\nFix command: `npm install ms@2.0.0`",
            finding.mitigation,
        )

    def test_many_vulns(self):
        """Three vulnerable packages carrying ten advisories between them: one finding per advisory."""
        findings = self.parse("many_vulns.json")
        self.assertEqual(10, len(findings))
        self.assertEqual({"minimist", "debug", "lodash"}, {finding.component_name for finding in findings})
        for finding in findings:
            with self.subTest(vuln_id=finding.vuln_id_from_tool):
                self.assertIn(finding.severity, Finding.SEVERITIES)
                self.assertTrue(finding.vuln_id_from_tool.startswith("GHSA-"))
                self.assertEqual(finding.vuln_id_from_tool, finding.unsaved_vulnerability_ids[0])
                self.assertEqual("package-lock.json", finding.file_path)

    def test_severity_comes_from_the_advisory_not_the_package(self):
        """The minimist 0.0.8 package entry is critical, but only one of its two advisories is."""
        findings = {f.vuln_id_from_tool: f for f in self.parse("many_vulns.json")}
        self.assertEqual("Medium", findings["GHSA-vh95-rmgr-6w4m"].severity)
        self.assertEqual("Critical", findings["GHSA-xvch-5gv4-984h"].severity)
        self.assertEqual("Low", findings["GHSA-gxpj-cx7g-858c"].severity)

    def test_unknown_severity_falls_back_to_the_cvss_vector(self):
        """GHSA-jf85-cpcp-j695 is reported with severity "unknown" and a CVSS 3.1 vector that scores 7.5."""
        finding = next(f for f in self.parse("many_vulns.json") if f.vuln_id_from_tool == "GHSA-jf85-cpcp-j695")
        self.assertEqual("High", finding.severity)
        self.assertEqual(7.5, finding.cvssv3_score)
        # No CVE alias, so there is no EPSS entry to attach.
        self.assertEqual(["GHSA-jf85-cpcp-j695"], finding.unsaved_vulnerability_ids)
        self.assertIsNone(finding.epss_score)

    def test_transitive_dependency(self):
        finding = next(f for f in self.parse("many_vulns.json") if f.vuln_id_from_tool == "GHSA-xvch-5gv4-984h")
        self.assertEqual("0.0.8", finding.component_version)
        self.assertIn("**Relationship:** transitive", finding.description)
        self.assertIn("**Dependency paths:** project > mkdirp > minimist", finding.description)
        self.assertIn("Fix command: `npm install mkdirp@0.5.2`", finding.mitigation)
        self.assertEqual("0.2.4", finding.fix_version)

    def test_development_dependency(self):
        finding = next(f for f in self.parse("many_vulns.json") if f.component_name == "debug")
        self.assertIn("**Development dependency:** yes", finding.description)

    def test_epss_is_matched_by_cve(self):
        finding = next(f for f in self.parse("many_vulns.json") if f.vuln_id_from_tool == "GHSA-35jh-r3h4-6jhm")
        self.assertEqual(["GHSA-35jh-r3h4-6jhm", "CVE-2021-23337"], finding.unsaved_vulnerability_ids)
        self.assertEqual(0.20608, finding.epss_score)
        self.assertEqual(0.97628, finding.epss_percentile)

    def test_missing_optional_fields(self):
        report = '{"findings": [{"package": "left-pad", "vulnerabilities": [{"id": "GHSA-0000-0000-0000"}]}]}'
        findings = CveLiteCliParser().get_findings(io.StringIO(report), Test())
        self.assertEqual(1, len(findings))
        finding = findings[0]
        self.assertEqual("left-pad: GHSA-0000-0000-0000", finding.title)
        self.assertEqual("Info", finding.severity)
        self.assertIsNone(finding.component_version)
        self.assertIsNone(finding.mitigation)
        self.assertIsNone(finding.file_path)
        self.assertFalse(finding.fix_available)
        self.assertIsNone(finding.fix_version)

    def test_other_json_is_rejected(self):
        for report in ("[]", '{"advisories": {}}', '{"findings": {}}', "not json"):
            with self.subTest(report=report), self.assertRaises(ValueError):
                CveLiteCliParser().get_findings(io.StringIO(report), Test())
