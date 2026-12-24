from dojo.tools.hcl_asoc_sast.parser import HCLASoCSASTParser
from unittests.dojo_test_case import DojoTestCase, get_unit_tests_scans_path


class TestHCLASoCSASTParser(DojoTestCase):

    def test_no_findings(self):
        my_file_handle = (get_unit_tests_scans_path("hcl_asoc_sast") / "no_issues.xml").open(encoding="utf-8")
        parser = HCLASoCSASTParser()
        findings = parser.get_findings(my_file_handle, None)
        my_file_handle.close()
        self.assertEqual(0, len(findings))

    def test_one_finding(self):
        my_file_handle = (get_unit_tests_scans_path("hcl_asoc_sast") / "one_issue.xml").open(encoding="utf-8")
        parser = HCLASoCSASTParser()
        findings = parser.get_findings(my_file_handle, None)
        my_file_handle.close()
        self.assertEqual(1, len(findings))
        self.assertEqual(findings[0].title, "PrivilegeEscalation")
        self.assertEqual(findings[0].severity, "High")
        self.assertEqual(findings[0].cwe, 266)

    def test_many_findings(self):
        my_file_handle = (get_unit_tests_scans_path("hcl_asoc_sast") / "many_issues.xml").open(encoding="utf-8")
        parser = HCLASoCSASTParser()
        findings = parser.get_findings(my_file_handle, None)
        my_file_handle.close()
        self.assertEqual(83, len(findings))
        self.assertEqual(findings[0].title, "Authentication Bypass")
        self.assertEqual(findings[2].title, "Configuration")
        self.assertEqual(findings[0].severity, "High")
        self.assertEqual(findings[9].severity, "High")
        self.assertEqual(findings[9].file_path, "sample-php/src/adminEditCodeLanguageForm.php")
        self.assertEqual(findings[5].line, 48)
        self.assertEqual(findings[9].cwe, 79)

    def test_missing_optional_fields(self):
        with (get_unit_tests_scans_path("hcl_asoc_sast") / "missing_optional_fields.xml").open(encoding="utf-8") as file:
            findings = HCLASoCSASTParser().get_findings(file, None)
        self.assertEqual(3, len(findings))
        self.assertEqual(findings[1].cwe, 89)
        self.assertEqual(findings[1].line, 42)
        for finding in (findings[0], findings[2]):
            self.assertEqual(finding.severity, "Info")
            self.assertEqual(finding.cwe, 0)
            self.assertIsNone(finding.line)
            self.assertIsNone(finding.file_path)
