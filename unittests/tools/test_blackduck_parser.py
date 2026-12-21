from io import BytesIO
from zipfile import ZipFile

from dojo.models import Test
from dojo.tools.blackduck.parser import BlackduckParser
from unittests.dojo_test_case import DojoTestCase, get_unit_tests_scans_path


class TestBlackduckHubParser(DojoTestCase):
    def test_blackduck_csv_parser_has_no_finding(self):
        with (get_unit_tests_scans_path("blackduck") / "no_vuln.csv").open(encoding="utf-8") as testfile:
            parser = BlackduckParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(0, len(findings))

    def test_blackduck_csv_parser_has_one_finding(self):
        with (get_unit_tests_scans_path("blackduck") / "one_vuln.csv").open(encoding="utf-8") as testfile:
            parser = BlackduckParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(1, len(findings))

    def test_blackduck_csv_parser_has_many_findings(self):
        with (get_unit_tests_scans_path("blackduck") / "many_vulns.csv").open(encoding="utf-8") as testfile:
            parser = BlackduckParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(24, len(findings))
            findings = list(findings)
            self.assertEqual(1, len(findings[10].unsaved_vulnerability_ids))
            self.assertEqual("CVE-2007-3386", findings[10].unsaved_vulnerability_ids[0])
            self.assertEqual(findings[4].component_name, "Apache Tomcat")
            self.assertEqual(findings[2].component_name, "Apache HttpComponents Client")
            self.assertEqual(findings[4].component_version, "5.5.23")
            self.assertEqual(findings[2].component_version, "4.5.2")

    def test_blackduck_csv_parser_new_format_has_many_findings(self):
        with (get_unit_tests_scans_path("blackduck") / "many_vulns_new_format.csv").open(encoding="utf-8") as testfile:
            parser = BlackduckParser()
            findings = parser.get_findings(testfile, Test())
            findings = list(findings)
            self.assertEqual(9, len(findings))
            self.assertEqual(findings[0].component_name, "kryo")
            self.assertEqual(findings[2].component_name, "jackson-databind")
            self.assertEqual(findings[0].component_version, "3.0.3")
            self.assertEqual(findings[2].component_version, "2.9.9.3")

    def test_blackduck_enhanced_has_many_findings(self):
        with (get_unit_tests_scans_path("blackduck") / "blackduck_enhanced_py3_unittest.zip").open(mode="rb") as testfile:
            parser = BlackduckParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(11, len(findings))

    def test_blackduck_enhanced_zip_upload(self):
        with (get_unit_tests_scans_path("blackduck") / "blackduck_enhanced_py3_unittest_v2.zip").open(mode="rb") as testfile:
            parser = BlackduckParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(11, len(findings))

    def test_blackduck_zip_keeps_findings_without_source_locations(self):
        report = BytesIO()
        with ZipFile(report, "w") as archive:
            archive.writestr(
                "security.csv",
                "Component id,Component name,Component version name,Vulnerability id,Security Risk\n"
                "one,First package,1.0,CVE-2024-1000,HIGH\n"
                "two,Second package,2.0,CVE-2024-1001,MEDIUM\n",
            )
            archive.writestr("source.csv", "Component id,Path\none,/src/first.jar\n")
        report.seek(0)

        findings = BlackduckParser().get_findings(report, Test())

        self.assertEqual(
            {finding.unsaved_vulnerability_ids[0]: finding.file_path for finding in findings},
            {"CVE-2024-1000": "/src/first.jar", "CVE-2024-1001": ""},
        )
