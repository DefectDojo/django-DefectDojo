from dojo.models import Test
from dojo.tools.nsp.parser import NspParser, get_item
from unittests.dojo_test_case import DojoTestCase, get_unit_tests_scans_path


class TestNspParser(DojoTestCase):
    def test_parse_none(self):
        parser = NspParser()
        with (get_unit_tests_scans_path("nsp") / "none.json").open(encoding="utf-8") as test_file:
            findings = parser.get_findings(test_file, Test())
        self.assertEqual(0, len(findings))

    def test_parse_ok(self):
        parser = NspParser()
        with (get_unit_tests_scans_path("nsp") / "scan.json").open(encoding="utf-8") as test_file:
            findings = parser.get_findings(test_file, Test())
        self.assertEqual(9, len(findings))

        # Count each type of finding to check afterwards
        codeExec = 0
        dos = 0

        for finding in findings:
            if finding.title.startswith("Remote Code Execution"):
                self.assertEqual(findings[0].severity, "High")
                self.assertEqual(findings[0].references, "https://nodesecurity.io/advisories/521")
                codeExec += 1
            elif finding.title.startswith("Regular Expression Denial of Service"):
                self.assertEqual(findings[0].severity, "High")
                self.assertIn(finding.references, [
                    "https://nodesecurity.io/advisories/106",
                    "https://nodesecurity.io/advisories/526",
                    "https://nodesecurity.io/advisories/534",
                    "https://nodesecurity.io/advisories/535",
                ])
                dos += 1
            else:
                self.fail("Unexpected NSP finding.")

        self.assertEqual(codeExec, 1)
        self.assertEqual(dos, 8)

    def test_severity_on_score_boundaries(self):
        """A score on a CVSS band boundary gets that band's severity, as in CVSS v3.1"""
        for score, severity in [
            (3.9, "Low"),
            (4.0, "Medium"),
            (6.9, "Medium"),
            (7.0, "High"),
            (8.9, "High"),
            (9.0, "Critical"),
        ]:
            with self.subTest(score=score):
                node = {
                    "title": "Prototype Pollution",
                    "module": "lodash",
                    "version": "4.17.4",
                    "vulnerable_versions": "<4.17.5",
                    "patched_versions": ">=4.17.5",
                    "path": ["app", "lodash"],
                    "overview": "overview",
                    "recommendation": "Update to 4.17.5 or later.",
                    "advisory": "https://nodesecurity.io/advisories/577",
                    "cvss_score": score,
                    "cvss_vector": "",
                }
                self.assertEqual(severity, get_item(node, Test()).severity)
