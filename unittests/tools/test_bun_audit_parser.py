import io
import json

from dojo.models import Finding, Test
from dojo.tools.bun_audit.parser import BunAuditParser
from unittests.dojo_test_case import DojoTestCase, get_unit_tests_scans_path


class TestBunAuditParser(DojoTestCase):
    def parse(self, filename):
        with (get_unit_tests_scans_path("bun_audit") / filename).open(encoding="utf-8") as file:
            return list(BunAuditParser().get_findings(file, Test()))

    def parse_json(self, payload):
        return list(BunAuditParser().get_findings(io.StringIO(json.dumps(payload)), Test()))

    def test_scan_type_metadata(self):
        parser = BunAuditParser()
        self.assertEqual(["Bun Audit Scan"], parser.get_scan_types())
        self.assertEqual("Bun Audit Scan", parser.get_label_for_scan_types("Bun Audit Scan"))
        self.assertIn("registry advisory", parser.get_description_for_scan_types("Bun Audit Scan"))

    def test_no_vuln(self):
        """A clean project prints an empty JSON object."""
        self.assertEqual(0, len(self.parse("bun_audit_no_vuln.json")))

    def test_one_vuln(self):
        """One declared dependency, one advisory."""
        self.assertEqual(1, len(self.parse("bun_audit_one_vuln.json")))

    def test_one_vuln_field_mapping(self):
        """Full field mapping, from a real `bun audit --json` run against a pinned version."""
        finding = self.parse("bun_audit_one_vuln.json")[0]

        self.assertEqual("minimist: Prototype Pollution in minimist", finding.title)
        self.assertEqual("Critical", finding.severity)
        self.assertIn(finding.severity, Finding.SEVERITIES)
        self.assertEqual("minimist", finding.component_name)
        self.assertEqual("GHSA-xvch-5gv4-984h", finding.vuln_id_from_tool)
        self.assertEqual(["GHSA-xvch-5gv4-984h"], finding.unsaved_vulnerability_ids)
        self.assertEqual(
            "https://github.com/advisories/GHSA-xvch-5gv4-984h",
            finding.references,
        )
        self.assertTrue(finding.static_finding)
        self.assertFalse(finding.dynamic_finding)
        self.assertEqual(1321, finding.cwe)
        self.assertEqual("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", finding.cvssv3)
        self.assertEqual(9.8, finding.cvssv3_score)
        self.assertIn("**Vulnerable versions:** >=1.0.0 <1.2.6", finding.description)
        self.assertIn("**Advisory:** GHSA-xvch-5gv4-984h", finding.description)
        self.assertEqual("Upgrade minimist to a version outside >=1.0.0 <1.2.6.", finding.mitigation)

    def test_the_cwe_list_becomes_a_number(self):
        """The advisory reports "CWE-1321" inside a list; DefectDojo's cwe field is an integer."""
        finding = self.parse("bun_audit_one_vuln.json")[0]
        self.assertEqual(1321, finding.cwe)

    def test_component_version_is_not_invented(self):
        """
        The registry response carries the vulnerable range, not the version bun matched.

        Nothing in the report says which version was installed, so nothing may be filled in.
        """
        for finding in self.parse("bun_audit_many_vuln.json"):
            self.assertIsNone(finding.component_version)

    def test_many_vuln(self):
        findings = self.parse("bun_audit_many_vuln.json")
        self.assertEqual(61, len(findings))
        self.assertEqual(
            {"axios", "lodash", "minimist", "tar"},
            {finding.component_name for finding in findings},
        )

    def test_severities_come_from_the_registry(self):
        """Gate: the four registry severities all appear, mapped, with nothing invented."""
        severities = {finding.severity for finding in self.parse("bun_audit_many_vuln.json")}
        self.assertEqual({"Critical", "High", "Medium", "Low"}, severities)

    def test_no_cve_is_invented(self):
        """
        The bun report has no CVE field at all, only GitHub advisory ids.

        Every identifier attached must therefore be a GHSA, never a fabricated CVE.
        """
        for finding in self.parse("bun_audit_many_vuln.json"):
            for identifier in finding.unsaved_vulnerability_ids or []:
                self.assertTrue(identifier.startswith("GHSA-"), identifier)

    def test_advisory_without_the_optional_fields(self):
        """A registry entry with no CWE, no CVSS and an unknown severity still produces a finding."""
        findings = self.parse_json({"some-lib": [{"id": 42, "title": "Something bad"}]})

        self.assertEqual(1, len(findings))
        finding = findings[0]
        self.assertEqual("some-lib: Something bad", finding.title)
        self.assertEqual("Medium", finding.severity)
        self.assertEqual("42", finding.vuln_id_from_tool)
        self.assertIsNone(finding.cwe)
        self.assertIsNone(finding.references)
        self.assertFalse(finding.cvssv3)
        self.assertIsNone(finding.cvssv3_score)
        self.assertIsNone(finding.unsaved_vulnerability_ids)

    def test_a_registry_score_of_zero_without_a_vector_is_not_a_score(self):
        """
        The registry reports {"score": 0, "vectorString": null} when it has no CVSS at all.

        Twenty-one advisories in the real fixture have exactly this shape. A 0.0 must not be
        shown next to them: that is a measured zero, not a missing score.
        """
        findings = self.parse_json({"no-cvss-lib": [{
            "id": 7,
            "title": "No CVSS for this advisory",
            "severity": "high",
            "cvss": {"score": 0, "vectorString": None},
        }]})

        self.assertEqual(1, len(findings))
        self.assertFalse(findings[0].cvssv3)
        self.assertIsNone(findings[0].cvssv3_score)

    def test_no_score_is_reported_without_its_vector(self):
        """Gate over the real report: a score only ever travels with the vector it came from."""
        findings = self.parse("bun_audit_many_vuln.json")

        scored = [f for f in findings if f.cvssv3_score is not None]
        self.assertEqual(40, len(scored))
        for finding in scored:
            self.assertTrue(finding.cvssv3, f"{finding.title} has a score but no vector")
        self.assertNotIn(0.0, [f.cvssv3_score for f in findings])

    def test_the_same_advisory_listed_twice_is_one_finding(self):
        advisory = {
            "id": 1,
            "url": "https://github.com/advisories/GHSA-aaaa-bbbb-cccc",
            "title": "Duplicate",
            "severity": "high",
        }
        findings = self.parse_json({"dup-lib": [advisory, advisory]})
        self.assertEqual(1, len(findings))

    def test_a_package_value_that_is_not_a_list_is_skipped(self):
        findings = self.parse_json({"odd-lib": {"id": 1}, "real-lib": [{"id": 2, "title": "Real"}]})
        self.assertEqual(1, len(findings))
        self.assertEqual("real-lib", findings[0].component_name)

    def test_a_report_that_is_not_an_object_raises(self):
        """A JSON array is not a bun audit report, and must fail as a parser error, not a crash."""
        with self.assertRaises(TypeError):
            self.parse_json([{"id": 1}])
