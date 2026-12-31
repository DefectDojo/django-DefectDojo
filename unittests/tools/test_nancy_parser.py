
from dojo.models import Test
from dojo.tools.nancy.parser import NancyParser
from unittests.dojo_test_case import DojoTestCase, get_unit_tests_scans_path


class TestNancyParser(DojoTestCase):
    def test_references_are_scoped_to_each_advisory(self):
        with (get_unit_tests_scans_path("nancy") / "nancy_many_findings.json").open(encoding="utf-8") as testfile:
            findings = NancyParser().get_findings(testfile, Test())

        etcd = [finding for finding in findings if finding.component_name == "golang/github.com/etcd-io/etcd"]
        self.assertEqual(3, len(etcd))
        self.assertEqual(
            [
                "https://ossindex.sonatype.org/component/pkg:golang/github.com/etcd-io/etcd@3.3.0",
                "https://ossindex.sonatype.org/vuln/8a190129-526c-4ee0-b663-92f38139c165",
            ],
            etcd[1].references.splitlines(),
        )

    def test_nancy_parser_with_no_vuln_has_no_findings(self):
        with (get_unit_tests_scans_path("nancy") / "nancy_no_findings.json").open(encoding="utf-8") as testfile:
            parser = NancyParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(0, len(findings))

    def test_nancy_parser_with_one_vuln_has_one_findings(self):
        with (get_unit_tests_scans_path("nancy") / "nancy_one_findings.json").open(encoding="utf-8") as testfile:
            parser = NancyParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(1, len(findings))
            with self.subTest(i=0):
                finding = findings[0]
                self.assertEqual("Medium", finding.severity)
                self.assertIsNotNone(finding.description)
                self.assertGreater(len(finding.description), 0)
                self.assertEqual(None, finding.cve)
                self.assertEqual("CVE-2017-1000070", finding.unsaved_vulnerability_ids[0])
                self.assertEqual("CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", finding.cvssv3)

    def test_nancy_plus_parser_with_many_vuln_has_many_findings(self):
        with (get_unit_tests_scans_path("nancy") / "nancy_many_findings.json").open(encoding="utf-8") as testfile:
            parser = NancyParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(13, len(findings))
            with self.subTest(i=0):
                finding = findings[0]
                self.assertEqual(0, finding.cwe)
                self.assertIsNotNone(finding.description)
                self.assertGreater(len(finding.description), 0)

    def test_nancy_issue_12860(self):
        with (get_unit_tests_scans_path("nancy") / "issue_12860.json").open(encoding="utf-8") as testfile:
            parser = NancyParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(5, len(findings))
            with self.subTest(i=0):
                finding = findings[0]
                self.assertEqual("[CVE-2025-58058] CWE-770: Allocation of Resources Without Limits or Throttling", finding.title)
                finding = findings[3]
                self.assertEqual("[CVE-2024-45337] CWE-863: Incorrect Authorization", finding.title)
