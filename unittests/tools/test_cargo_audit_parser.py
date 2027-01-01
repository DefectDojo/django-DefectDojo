from dojo.models import Test
from dojo.tools.cargo_audit.parser import CargoAuditParser
from unittests.dojo_test_case import DojoTestCase, get_unit_tests_scans_path


class TestCargoAuditParser(DojoTestCase):

    def test_parse_no_findings(self):
        with (get_unit_tests_scans_path("cargo_audit") / "no_findings.json").open(encoding="utf-8") as testfile:
            parser = CargoAuditParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(0, len(findings))

    def test_parse_many_findings(self):
        with (get_unit_tests_scans_path("cargo_audit") / "many_findings.json").open(encoding="utf-8") as testfile:
            parser = CargoAuditParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(4, len(findings))

            with self.subTest(i=0):
                finding = findings[0]
                self.assertEqual("[arc-swap 0.4.7] Dangling reference in `access::Map` with Constant", finding.title)
                self.assertEqual("High", finding.severity)
                self.assertIsNotNone(finding.description)
                self.assertEqual(["dangling reference"], finding.unsaved_tags)
                self.assertEqual("arc-swap", finding.component_name)
                self.assertEqual("0.4.7", finding.component_version)
                self.assertEqual("RUSTSEC-2020-0091", finding.vuln_id_from_tool)
                self.assertEqual("2020-12-10", finding.publish_date)
                self.assertEqual(1, finding.nb_occurences)
                self.assertEqual(2, len(finding.unsaved_vulnerability_ids))
                self.assertEqual("RUSTSEC-2020-0091", finding.unsaved_vulnerability_ids[0])
                self.assertEqual("CVE-2020-35711", finding.unsaved_vulnerability_ids[1])

            with self.subTest(i=1):
                finding = findings[1]
                self.assertEqual("[hyper 0.13.9] Multiple Transfer-Encoding headers misinterprets request payload", finding.title)
                self.assertEqual("High", finding.severity)
                self.assertIsNotNone(finding.description)
                self.assertEqual(["http", "request-smuggling"], finding.unsaved_tags)
                self.assertEqual("hyper", finding.component_name)
                self.assertEqual("0.13.9", finding.component_version)
                self.assertEqual("RUSTSEC-2021-0020", finding.vuln_id_from_tool)
                self.assertEqual("2021-02-05", finding.publish_date)
                self.assertEqual(1, finding.nb_occurences)
                self.assertEqual(2, len(finding.unsaved_vulnerability_ids))
                self.assertEqual("RUSTSEC-2021-0020", finding.unsaved_vulnerability_ids[0])
                self.assertEqual("CVE-2021-21299", finding.unsaved_vulnerability_ids[1])

            with self.subTest(i=2):
                finding = findings[2]
                self.assertEqual("[smallvec 0.6.13] Buffer overflow in SmallVec::insert_many", finding.title)
                self.assertEqual("High", finding.severity)
                self.assertIsNotNone(finding.description)
                self.assertEqual(["buffer-overflow", "heap-overflow", "unsound"], finding.unsaved_tags)
                self.assertEqual("smallvec", finding.component_name)
                self.assertEqual("0.6.13", finding.component_version)
                self.assertEqual("RUSTSEC-2021-0003", finding.vuln_id_from_tool)
                self.assertEqual("2021-01-08", finding.publish_date)
                self.assertEqual(1, finding.nb_occurences)
                self.assertEqual(2, len(finding.unsaved_vulnerability_ids))
                self.assertEqual("RUSTSEC-2021-0003", finding.unsaved_vulnerability_ids[0])
                self.assertEqual("CVE-2021-25900", finding.unsaved_vulnerability_ids[1])

            with self.subTest(i=3):
                finding = findings[3]
                self.assertEqual("[smallvec 1.5.0] Buffer overflow in SmallVec::insert_many", finding.title)
                self.assertEqual("High", finding.severity)
                self.assertIsNotNone(finding.description)
                self.assertEqual(["buffer-overflow", "heap-overflow", "unsound"], finding.unsaved_tags)
                self.assertEqual("smallvec", finding.component_name)
                self.assertEqual("1.5.0", finding.component_version)
                self.assertEqual("RUSTSEC-2021-0003", finding.vuln_id_from_tool)
                self.assertEqual("2021-01-08", finding.publish_date)
                self.assertEqual(1, finding.nb_occurences)
                self.assertEqual(2, len(finding.unsaved_vulnerability_ids))
                self.assertEqual("RUSTSEC-2021-0003", finding.unsaved_vulnerability_ids[0])
                self.assertEqual("CVE-2021-25900", finding.unsaved_vulnerability_ids[1])

    def test_parse_cvss_findings(self):
        with (get_unit_tests_scans_path("cargo_audit") / "many_findings_cvss.json").open(encoding="utf-8") as testfile:
            parser = CargoAuditParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(10, len(findings))
            findings_by_id = {finding.vuln_id_from_tool: finding for finding in findings}

            with self.subTest("CVSS v3.1 vector, severity derived as High"):
                finding = findings_by_id["RUSTSEC-2026-0047"]
                self.assertEqual("High", finding.severity)
                self.assertEqual("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N", finding.cvssv3)
                self.assertEqual(7.5, finding.cvssv3_score)
                self.assertIsNone(finding.cvssv4)
                self.assertIsNone(finding.cvssv4_score)

            with self.subTest("CVSS v3.1 vector, severity derived as Medium"):
                finding = findings_by_id["RUSTSEC-2026-0045"]
                self.assertEqual("Medium", finding.severity)
                self.assertEqual("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:N", finding.cvssv3)
                self.assertEqual(5.9, finding.cvssv3_score)

            with self.subTest("CVSS v4.0 vector, severity derived as Critical"):
                finding = findings_by_id["RUSTSEC-2026-0141"]
                self.assertEqual("Critical", finding.severity)
                self.assertEqual("CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:N/SC:L/SI:L/SA:N", finding.cvssv4)
                self.assertEqual(9.1, finding.cvssv4_score)
                self.assertIsNone(finding.cvssv3)
                self.assertIsNone(finding.cvssv3_score)

            with self.subTest("No CVSS vector, severity falls back to High"):
                finding = findings_by_id["RUSTSEC-2026-0044"]
                self.assertEqual("High", finding.severity)
                self.assertIsNone(finding.cvssv3)
                self.assertIsNone(finding.cvssv3_score)
                self.assertIsNone(finding.cvssv4)
                self.assertIsNone(finding.cvssv4_score)

    def test_parse_missing_and_null_fields(self):
        with (get_unit_tests_scans_path("cargo_audit") / "missing_and_null_fields.json").open(
            encoding="utf-8",
        ) as testfile:
            parser = CargoAuditParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(2, len(findings))

            with self.subTest("All optional fields missing or null"):
                finding = findings[0]
                self.assertEqual("[example-crate 1.0.0] Advisory with missing and null optional fields", finding.title)
                self.assertEqual("High", finding.severity)
                self.assertEqual("RUSTSEC-2026-0001", finding.vuln_id_from_tool)
                self.assertEqual(["RUSTSEC-2026-0001"], finding.unsaved_vulnerability_ids)
                self.assertEqual([], finding.unsaved_tags)
                self.assertEqual("", finding.references)
                self.assertEqual("No information about patched version", finding.mitigation)
                self.assertIsNone(finding.publish_date)

            with self.subTest("Null affected functions, versions, and references"):
                finding = findings[1]
                self.assertEqual("[other-crate 0.2.0] Advisory with null affected functions and references", finding.title)
                self.assertEqual("https://example.com/advisory/2", finding.references)
                self.assertEqual("No information about patched version", finding.mitigation)
                self.assertEqual(["RUSTSEC-2026-0002"], finding.unsaved_vulnerability_ids)
                self.assertEqual([], finding.unsaved_tags)

    def test_parse_no_patched_version(self):
        with (get_unit_tests_scans_path("cargo_audit") / "no_patched_version.json").open(encoding="utf-8") as testfile:
            parser = CargoAuditParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(1, len(findings))
            finding = findings[0]
            self.assertEqual("RUSTSEC-2020-0043", finding.vuln_id_from_tool)
            self.assertEqual("No information about patched version", finding.mitigation)
