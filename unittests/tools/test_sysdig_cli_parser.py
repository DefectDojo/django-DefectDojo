
import json

from django.core.files.uploadedfile import SimpleUploadedFile

from dojo.models import Test
from dojo.tools.sysdig_cli.parser import SysdigCLIParser
from unittests.dojo_test_case import DojoTestCase, get_unit_tests_scans_path


class TestSysdigParsers(DojoTestCase):

    def test_sysdig_parser_with_many_vuln_has_many_findings_cli(self):
        with (get_unit_tests_scans_path("sysdig_cli") / "sysdig_reports_many_vul.csv").open(encoding="utf-8") as testfile:
            parser = SysdigCLIParser()
            findings = parser.get_findings(testfile, Test())
            self.validate_locations(findings)
            # Verify each CVE appears exactly once
            all_vuln_ids = [vid for f in findings for vid in f.unsaved_vulnerability_ids]
            self.assertEqual(1, all_vuln_ids.count("CVE-2023-5752"), "CVE-2023-5752 should appear exactly once")
            self.assertEqual(1, all_vuln_ids.count("CVE-2024-49766"), "CVE-2024-49766 should appear exactly once")
            for finding in findings:
                if "CVE-2023-5752" in finding.unsaved_vulnerability_ids:
                    self.assertEqual(finding.severity, "Info")  # Negligible maps to Info
                if "CVE-2024-49766" in finding.unsaved_vulnerability_ids:
                    self.assertEqual(finding.severity, "Info")  # Other maps to Info

            self.assertEqual(31, len(findings))
            finding = findings[0]
            self.assertEqual("CVE-2013-7459 - pycrypto", finding.title)
            self.assertEqual("pycrypto", finding.component_name)
            self.assertEqual("2.6.1", finding.component_version)
            self.assertEqual("Critical", finding.severity)
            self.assertEqual("CVE-2013-7459", finding.unsaved_vulnerability_ids[0])
            self.assertEqual(9.8, finding.cvssv3_score)
            self.assertEqual("https://nvd.nist.gov/vuln/detail/CVE-2013-7459", finding.references)
            self.assertEqual("0.00587", finding.epss_score)

    def test_sysdig_parser_json_with_many_findings_cli(self):
        with (get_unit_tests_scans_path("sysdig_cli") / "sysdig_reports_many_vul.json").open(encoding="utf-8") as testfile:
            parser = SysdigCLIParser()
            findings = parser.get_findings(testfile, Test())
            self.validate_locations(findings)
            # Verify each CVE appears exactly once
            all_vuln_ids = [vid for f in findings for vid in f.unsaved_vulnerability_ids]
            self.assertEqual(1, all_vuln_ids.count("CVE-2024-49766"), "CVE-2024-49766 should appear exactly once")
            self.assertEqual(1, all_vuln_ids.count("CVE-2024-49767"), "CVE-2024-49767 should appear exactly once")
            for finding in findings:
                if "CVE-2024-49766" in finding.unsaved_vulnerability_ids:
                    self.assertEqual(finding.severity, "Info")  # Negligible maps to Info
                if "CVE-2024-49767" in finding.unsaved_vulnerability_ids:
                    self.assertEqual(finding.severity, "Info")  # Other maps to Info

            self.assertEqual(31, len(findings))
            finding = findings[0]
            self.assertEqual("CVE-2023-50782 - cryptography - v42.0.0", finding.title)
            self.assertEqual("cryptography", finding.component_name)
            self.assertEqual("1.7.1", finding.component_version)
            self.assertEqual("High", finding.severity)
            self.assertEqual("CVE-2023-50782", finding.unsaved_vulnerability_ids[0])
            self.assertEqual(7.5, finding.cvssv3_score)

    def test_sysdig_parser_json_opened_as_an_upload(self):
        # An import hands the parser an uploaded file, which reads bytes. Opened as text, a report reads str.
        report = get_unit_tests_scans_path("sysdig_cli") / "sysdig_reports_many_vul.json"
        with report.open(encoding="utf-8") as testfile:
            from_text = SysdigCLIParser().get_findings(testfile, Test())
        upload = SimpleUploadedFile(report.name, report.read_bytes(), content_type="application/json")

        findings = SysdigCLIParser().get_findings(upload, Test())

        self.validate_locations(findings)
        self.assertEqual(31, len(findings))
        self.assertEqual([finding.title for finding in from_text], [finding.title for finding in findings])
        self.assertEqual("CVE-2023-50782 - cryptography - v42.0.0", findings[0].title)
        self.assertEqual("High", findings[0].severity)
        self.assertEqual(["CVE-2023-50782"], findings[0].unsaved_vulnerability_ids)
        self.assertEqual(7.5, findings[0].cvssv3_score)

    def test_sysdig_parser_json_upload_without_vulnerabilities(self):
        content = {"info": {}, "scanner": {}, "result": {"packages": [{"name": "zlib", "type": "os", "version": "1.3"}]}}
        upload = SimpleUploadedFile("sysdig.json", json.dumps(content).encode())

        self.assertEqual([], SysdigCLIParser().get_findings(upload, Test()))

    def test_sysdig_parser_json_upload_of_another_report_is_refused(self):
        for content, message in (
            ({"data": []}, "it looks like a Sysdig Vulnerability Report"),
            ({"vulnerabilities": []}, "expected data result element"),
            ({"result": None}, "expected a list of packages"),
            ({"result": {"packages": {}}}, "expected a list of packages"),
        ):
            with self.subTest(content=content):
                upload = SimpleUploadedFile("other.json", json.dumps(content).encode())
                with self.assertRaisesMessage(ValueError, message):
                    SysdigCLIParser().get_findings(upload, Test())
