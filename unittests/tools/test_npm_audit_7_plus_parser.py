
import json
from io import StringIO

from dojo.models import Test
from dojo.tools.npm_audit_7_plus.parser import NpmAudit7PlusParser
from unittests.dojo_test_case import DojoTestCase, get_unit_tests_scans_path


class TestNpmAudit7PlusParser(DojoTestCase):
    def test_advisory_without_scoring_metadata(self):
        with (get_unit_tests_scans_path("npm_audit_7_plus") / "one_vuln.json").open(encoding="utf-8") as testfile:
            report = json.load(testfile)
        advisory = report["vulnerabilities"]["debug"]["via"][0]
        del advisory["cwe"]
        del advisory["cvss"]

        for metadata in ({}, {"cwe": None, "cvss": None}):
            with self.subTest(metadata=metadata):
                report["vulnerabilities"]["debug"]["via"][0] = {**advisory, **metadata}
                findings = NpmAudit7PlusParser().get_findings(StringIO(json.dumps(report)), Test())
                self.assertEqual(1, len(findings))
                self.assertEqual(advisory["title"], findings[0].title)
                self.assertEqual("High", findings[0].severity)
                self.assertEqual(0, findings[0].cwe)
                self.assertFalse(findings[0].cvssv3)

    def test_score_without_vector_keeps_the_cwe(self):
        with (get_unit_tests_scans_path("npm_audit_7_plus") / "one_vuln.json").open(encoding="utf-8") as testfile:
            report = json.load(testfile)
        del report["vulnerabilities"]["debug"]["via"][0]["cvss"]["vectorString"]

        findings = NpmAudit7PlusParser().get_findings(StringIO(json.dumps(report)), Test())
        self.assertEqual(400, findings[0].cwe)
        self.assertFalse(findings[0].cvssv3)

    def test_npm_audit_7_plus_parser_with_no_vuln_has_no_findings(self):
        testfile = (get_unit_tests_scans_path("npm_audit_7_plus") / "no_vuln.json").open(encoding="utf-8")
        parser = NpmAudit7PlusParser()
        findings = parser.get_findings(testfile, Test())
        testfile.close()
        self.assertEqual(0, len(findings))

    def test_npm_audit_7_plus_parser_with_one_vuln_has_one_findings(self):
        testfile = (get_unit_tests_scans_path("npm_audit_7_plus") / "one_vuln.json").open(encoding="utf-8")
        parser = NpmAudit7PlusParser()
        findings = parser.get_findings(testfile, Test())
        testfile.close()
        self.assertEqual(1, len(findings))
        with self.subTest(i=0):
            finding = findings[0]
            self.assertEqual("High", finding.severity)
            self.assertEqual(400, finding.cwe)
            self.assertIsNotNone(finding.description)
            self.assertGreater(len(finding.description), 0)
            self.assertEqual("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L", finding.cvssv3)

    def test_npm_audit_7_plus_parser_with_many_vuln_has_many_findings(self):
        testfile = (get_unit_tests_scans_path("npm_audit_7_plus") / "many_vulns.json").open(encoding="utf-8")
        parser = NpmAudit7PlusParser()
        findings = parser.get_findings(testfile, Test())
        testfile.close()
        self.assertEqual(6, len(findings))
        with self.subTest(i=0):
            finding = findings[0]
            self.assertEqual("Medium", finding.severity)
            self.assertEqual(1035, finding.cwe)
            self.assertIsNotNone(finding.description)
            self.assertGreater(len(finding.description), 0)
            self.assertEqual("@vercel/fun", finding.title)

    def test_npm_audit_7_plus_parser_multiple_cwes_per_finding(self):
        # a single via entry can report multiple CWEs, e.g. "cwe": ["CWE-400","CWE-1333"]
        testfile = (get_unit_tests_scans_path("npm_audit_7_plus") / "multiple_cwes_fabricated.json").open(encoding="utf-8")
        parser = NpmAudit7PlusParser()
        findings = parser.get_findings(testfile, Test())
        testfile.close()
        self.assertEqual(1, len(findings))
        with self.subTest(i=0):
            finding = findings[0]
            self.assertEqual("High", finding.severity)
            self.assertEqual(400, finding.cwe)
            self.assertEqual([400, 1333], finding.unsaved_cwes)

    def test_npm_audit_7_plus_parser_issue_10801(self):
        testfile = (get_unit_tests_scans_path("npm_audit_7_plus") / "issue_10801.json").open(encoding="utf-8")
        parser = NpmAudit7PlusParser()
        findings = parser.get_findings(testfile, Test())
        testfile.close()
        self.assertEqual(1, len(findings))
        with self.subTest(i=0):
            finding = findings[0]
            self.assertEqual("Medium", finding.severity)
            self.assertEqual(0, finding.cwe)
