import io
import json

from dojo.models import Test
from dojo.tools.osv_scanner.parser import OSVScannerParser
from unittests.dojo_test_case import DojoTestCase, get_unit_tests_scans_path


class TestOSVScannerParser(DojoTestCase):

    def parse_vulnerability(self, vulnerability):
        report = {
            "results": [{
                "packages": [{
                    "package": {"name": "brotli", "version": "1.2.0", "ecosystem": "PyPI"},
                    "vulnerabilities": [vulnerability],
                }],
            }],
        }
        return OSVScannerParser().get_findings(io.StringIO(json.dumps(report)), Test())[0]

    def test_no_findings(self):
        # A valid OSV report with an empty results array is a successful empty scan.
        with (get_unit_tests_scans_path("osv_scanner") / "no_findings.json").open(encoding="utf-8") as testfile:
            parser = OSVScannerParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual([], findings)

    def test_invalid_report_structure_is_rejected(self):
        cases = {
            "missing results": {},
            "unexpected top-level object": {"unexpected": True},
            "top-level array": [],
            "null results": {"results": None},
            "results object": {"results": {}},
            "empty result": {"results": [{}]},
            "result without packages": {"results": [{"source": {"path": "x"}}]},
            "null packages": {"results": [{"packages": None}]},
            "null package": {"results": [{"packages": [{"package": None}]}]},
            "package as a string": {"results": [{"packages": [{"package": "pkg"}]}]},
            "null vulnerabilities": {"results": [{"packages": [{"package": {"name": "pkg"}, "vulnerabilities": None}]}]},
        }
        for name, payload in cases.items():
            with (
                self.subTest(name=name),
                self.assertRaisesMessage(ValueError, "Invalid OSV scan report"),
            ):
                OSVScannerParser().get_findings(io.StringIO(json.dumps(payload)), Test())

    def test_empty_report_containers_are_accepted(self):
        cases = {
            "empty results": {"results": []},
            "empty packages": {"results": [{"packages": []}]},
            "package without vulnerabilities": {"results": [{"packages": [{"package": {"name": "pkg"}}]}]},
            "package with empty vulnerabilities": {"results": [{"packages": [{"package": {"name": "pkg", "version": "1.0.0", "ecosystem": "npm"}, "vulnerabilities": []}]}]},
            "empty package": {"results": [{"packages": [{}]}]},
            "package without name": {"results": [{"packages": [{"package": {}}]}]},
        }
        for name, payload in cases.items():
            with self.subTest(name=name):
                findings = OSVScannerParser().get_findings(io.StringIO(json.dumps(payload)), Test())
                self.assertEqual([], findings)

    def test_commit_only_package_is_imported(self):
        # osv-scanner reports a source repository as a package with an empty name, version
        # and ecosystem and only a commit. Rejecting it would fail the whole import.
        payload = {
            "results": [{
                "source": {"path": "/repo", "type": "git"},
                "packages": [{
                    "package": {"name": "", "version": "", "ecosystem": "", "commit": "f5f3c22f3ed5a6804a2a8d9ee9fa43044cfa24a6"},
                    "vulnerabilities": [{"id": "OSV-2020-1", "summary": "A commit-level advisory", "details": "details"}],
                }],
            }],
        }
        findings = OSVScannerParser().get_findings(io.StringIO(json.dumps(payload)), Test())
        self.assertEqual(1, len(findings))
        self.assertEqual("OSV-2020-1_", findings[0].title)

    def test_malformed_json_is_rejected(self):
        fixtures = (
            "truncated.json",
            "malformed.json",
            "zero_byte.json",
            "trailing_garbage.json",
        )
        for fixture in fixtures:
            with self.subTest(fixture=fixture):
                with (
                    (get_unit_tests_scans_path("osv_scanner") / fixture).open(encoding="utf-8") as testfile,
                    self.assertRaisesMessage(ValueError, "Invalid JSON in OSV scan report") as raised,
                ):
                    OSVScannerParser().get_findings(testfile, Test())
                self.assertIsInstance(raised.exception.__cause__, json.JSONDecodeError)

    def test_some_findings(self):
        with (get_unit_tests_scans_path("osv_scanner") / "some_findings.json").open(encoding="utf-8") as testfile:
            parser = OSVScannerParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(1, len(findings))
            finding = findings[0]
            self.assertEqual(finding.cwe, 506)
            self.assertEqual(finding.title, "MAL-2023-1035_flot-axis")
            self.assertEqual(finding.cve, None)
            self.assertEqual(finding.unsaved_vulnerability_ids[0], "MAL-2023-1035")
            self.assertEqual(finding.severity, "Low")

    def test_cvss_vectors_populate_scores_and_derive_severity(self):
        cvssv3 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        cvssv4 = "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
        finding = self.parse_vulnerability({
            "id": "PYSEC-2026-4322",
            "database_specific": {"severity": None},
            "severity": [
                {"type": "CVSS_V3", "score": cvssv3},
                {"type": "CVSS_V4", "score": cvssv4},
            ],
        })

        self.assertEqual("Critical", finding.severity)
        self.assertEqual(cvssv3, finding.cvssv3)
        self.assertEqual(9.8, finding.cvssv3_score)
        self.assertEqual(cvssv4, finding.cvssv4)
        self.assertEqual(9.2, finding.cvssv4_score)

    def test_database_specific_severity_takes_precedence_over_cvss(self):
        cvssv4 = "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
        finding = self.parse_vulnerability({
            "id": "PYSEC-2026-4322",
            "database_specific": {"severity": "LOW"},
            "severity": [{"type": "CVSS_V4", "score": cvssv4}],
        })

        self.assertEqual("Low", finding.severity)
        self.assertEqual(cvssv4, finding.cvssv4)
        self.assertEqual(9.2, finding.cvssv4_score)

    def test_group_max_severity_matches_vulnerability_alias(self):
        report = {
            "results": [{
                "packages": [{
                    "package": {"name": "brotli", "version": "1.2.0", "ecosystem": "PyPI"},
                    "vulnerabilities": [{
                        "id": "PYSEC-2026-4322",
                        "aliases": ["CVE-2026-111497"],
                        "database_specific": {"severity": None},
                    }],
                    "groups": [{"ids": ["OTHER-ID"], "aliases": ["CVE-2026-111497"], "max_severity": "9.2"}],
                }],
            }],
        }
        finding = OSVScannerParser().get_findings(io.StringIO(json.dumps(report)), Test())[0]
        self.assertEqual("Critical", finding.severity)

    def test_database_specific_severity_takes_precedence_over_group_score(self):
        report = {
            "results": [{
                "packages": [{
                    "package": {"name": "brotli"},
                    "vulnerabilities": [{"id": "CVE-2026-111497", "database_specific": {"severity": "LOW"}}],
                    "groups": [{"ids": ["CVE-2026-111497"], "max_severity": "9.2"}],
                }],
            }],
        }
        finding = OSVScannerParser().get_findings(io.StringIO(json.dumps(report)), Test())[0]
        self.assertEqual("Low", finding.severity)

    def test_group_max_severity_uses_cvss_score_bands(self):
        cases = (("0", "Info"), ("0.1", "Low"), ("4", "Medium"), ("7", "High"), ("9", "Critical"))
        for score, severity in cases:
            with self.subTest(score=score):
                report = {
                    "results": [{
                        "packages": [{
                            "package": {"name": "brotli"},
                            "vulnerabilities": [{"id": "CVE-2026-111497"}],
                            "groups": [{"ids": ["CVE-2026-111497"], "max_severity": score}],
                        }],
                    }],
                }
                finding = OSVScannerParser().get_findings(io.StringIO(json.dumps(report)), Test())[0]
                self.assertEqual(severity, finding.severity)

    def test_cvss_v2_vector_sets_severity_without_failing_import(self):
        # Finding has no CVSS v2 fields: a v2-only advisory takes its severity from the
        # vector and keeps the v3 and v4 fields empty.
        finding = self.parse_vulnerability({
            "id": "PYSEC-2014-1",
            "database_specific": {},
            "severity": [{"type": "CVSS_V2", "score": "AV:N/AC:L/Au:N/C:C/I:C/A:C"}],
        })

        self.assertEqual("High", finding.severity)
        self.assertIsNone(finding.cvssv3)
        self.assertIsNone(finding.cvssv4)

    def test_invalid_cvss_vector_does_not_fail_import(self):
        finding = self.parse_vulnerability({
            "id": "PYSEC-2026-4322",
            "database_specific": None,
            "severity": [{"type": "CVSS_V4", "score": "CVSS:4.0/not-a-vector"}],
        })

        self.assertEqual("Low", finding.severity)
        self.assertIsNone(finding.cvssv4)

    def test_multi_cwe(self):
        with (get_unit_tests_scans_path("osv_scanner") / "multi_cwe_fabricated.json").open(encoding="utf-8") as testfile:
            parser = OSVScannerParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(1, len(findings))
            finding = findings[0]
            self.assertEqual(finding.cwe, 79)
            self.assertEqual(["CWE-79", "CWE-89"], finding.unsaved_cwes)

    def test_many_findings(self):
        with (get_unit_tests_scans_path("osv_scanner") / "many_findings.json").open(encoding="utf-8") as testfile:
            parser = OSVScannerParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(66, len(findings))
            finding = findings[0]
            self.assertEqual(finding.title, "GHSA-25mq-v84q-4j7r_guzzlehttp/guzzle")
            self.assertEqual(finding.cve, None)
            self.assertEqual(finding.unsaved_vulnerability_ids[0], "GHSA-25mq-v84q-4j7r")
            self.assertEqual(finding.severity, "High")
            finding = findings[3]
            self.assertEqual(finding.static_finding, True)
            self.assertEqual(finding.title, "GHSA-q559-8m2m-g699_guzzlehttp/guzzle")
            self.assertEqual(finding.file_path, "/tmpcardmarket-api/composer.lock")
            self.assertEqual(finding.component_name, "guzzlehttp/guzzle")
            finding = findings[17]
            self.assertEqual(finding.references, "https://nvd.nist.gov/vuln/detail/CVE-2021-45115\nhttps://docs.djangoproject.com/en/4.0/releases/security\nhttps://github.com/django/django\nhttps://groups.google.com/forum/#!forum/django-announce\nhttps://lists.fedoraproject.org/archives/list/package-announce@lists.fedoraproject.org/message/B4SQG2EAF4WCI2SLRL6XRDJ3RPK3ZRDV\nhttps://security.netapp.com/advisory/ntap-20220121-0005\nhttps://www.djangoproject.com/weblog/2022/jan/04/security-releases\n")
            self.assertEqual(finding.title, "GHSA-53qw-q765-4fww_django")
            self.assertEqual(finding.mitigation, "**Upgrade to versions**:\n\tECOSYSTEM :\n\t\t- 2.2.26\n")

    # Regression: the OSV `aliases` (the CVE for a GHSA-keyed advisory) were dropped, so an
    # OSV finding carried only the OSV id and never its CVE.
    def test_aliases_become_vulnerability_ids(self):
        with (get_unit_tests_scans_path("osv_scanner") / "many_findings.json").open(encoding="utf-8") as testfile:
            findings = OSVScannerParser().get_findings(testfile, Test())
        expected = {
            0: ["GHSA-25mq-v84q-4j7r", "CVE-2022-31090"],
            17: ["GHSA-53qw-q765-4fww", "BIT-django-2021-45115", "CVE-2021-45115", "PYSEC-2022-1"],
        }
        for index, vulnerability_ids in expected.items():
            with self.subTest(finding=index):
                parsed = findings[index].unsaved_vulnerability_ids
                self.assertEqual(vulnerability_ids, parsed, msg=f"finding {index}: expected {vulnerability_ids}, parsed {parsed}")
        with self.subTest("a non-CVE id keeps its GHSA alias"):
            with (get_unit_tests_scans_path("osv_scanner") / "some_findings.json").open(encoding="utf-8") as testfile:
                finding = OSVScannerParser().get_findings(testfile, Test())[0]
            self.assertEqual(["MAL-2023-1035", "GHSA-8348-2q94-ffjx"], finding.unsaved_vulnerability_ids)

    def test_malformed_aliases_are_ignored(self):
        def parse(aliases):
            vulnerability = {"id": "GHSA-jfh8-c2jp-5v3q"}
            if aliases != "absent":
                vulnerability["aliases"] = aliases
            report = {"results": [{"packages": [{"package": {"name": "log4j-core"}, "vulnerabilities": [vulnerability]}]}]}
            return OSVScannerParser().get_findings(io.StringIO(json.dumps(report)), Test())[0].unsaved_vulnerability_ids

        cases = {
            "absent": ["GHSA-jfh8-c2jp-5v3q"],
            "null": ["GHSA-jfh8-c2jp-5v3q"],
            "a string, not a list": ["GHSA-jfh8-c2jp-5v3q"],
            "non-strings and blanks dropped, whitespace stripped": ["GHSA-jfh8-c2jp-5v3q", "CVE-2021-44228"],
        }
        inputs = {
            "absent": "absent",
            "null": None,
            "a string, not a list": "CVE-2021-44228",
            "non-strings and blanks dropped, whitespace stripped": [5, {"x": 1}, None, " ", " CVE-2021-44228 ", "GHSA-jfh8-c2jp-5v3q"],
        }
        for name, expected in cases.items():
            with self.subTest(name):
                self.assertEqual(expected, parse(inputs[name]))
