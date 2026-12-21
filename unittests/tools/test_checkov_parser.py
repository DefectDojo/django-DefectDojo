import io
import json

from dojo.models import Finding, Test
from dojo.tools.checkov.parser import CheckovParser
from unittests.dojo_test_case import DojoTestCase, get_unit_tests_scans_path


class TestCheckovParser(DojoTestCase):

    def test_parse_file_with_no_vuln_has_no_findings(self):
        with (get_unit_tests_scans_path("checkov") / "checkov-report-0-vuln.json").open(encoding="utf-8") as testfile:
            parser = CheckovParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(0, len(findings))

    def test_parse_file_with_no_vuln_has_no_findings_v2(self):
        with (get_unit_tests_scans_path("checkov") / "checkov2-report-0-vuln.json").open(encoding="utf-8") as testfile:
            parser = CheckovParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(0, len(findings))

    def test_parse_file_with_one_vuln_has_one_finding(self):
        with (get_unit_tests_scans_path("checkov") / "checkov-report-1-vuln.json").open(encoding="utf-8") as testfile:
            parser = CheckovParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(1, len(findings))

    def test_parse_file_with_multiple_vuln_has_multiple_findings(self):
        with (get_unit_tests_scans_path("checkov") / "checkov-report-many-vuln.json").open(encoding="utf-8") as testfile:
            parser = CheckovParser()
            findings = parser.get_findings(testfile, Test())
            self.assertGreater(len(findings), 2)

    def test_parse_file_with_multiple_check_type_has_multiple_check_type(self):
        with (get_unit_tests_scans_path("checkov") / "checkov-report-multiple-check_type.json").open(encoding="utf-8") as testfile:
            parser = CheckovParser()
            findings = parser.get_findings(testfile, Test())

            # Number of findings
            self.assertEqual(13, len(findings))
            terraform_findings_amount = 0
            dockerfile_findings_amount = 0
            for finding in findings:
                if "Check Type: terraform" in finding.description:
                    terraform_findings_amount += 1
                elif "Check Type: dockerfile" in finding.description:
                    dockerfile_findings_amount += 1
            self.assertEqual(11, terraform_findings_amount)
            self.assertEqual(2, dockerfile_findings_amount)

            # Terraform
            first_terraform_finding = findings[0]
            self.assertEqual("Medium", first_terraform_finding.severity)
            self.assertEqual(
                "Check Type: terraform\n"
                "Check Id: CKV_AWS_161\n"
                "Ensure RDS database has IAM authentication enabled\n",
                first_terraform_finding.description,
            )
            self.assertEqual("/aws/db-app.tf", first_terraform_finding.file_path)
            self.assertEqual(1, first_terraform_finding.line)
            self.assertEqual("aws_db_instance.default", first_terraform_finding.component_name)
            self.assertEqual("", first_terraform_finding.mitigation)
            self.assertEqual("", first_terraform_finding.references)

            # Dockerfile
            first_dockerfile_finding = findings[11]
            self.assertEqual("Medium", first_dockerfile_finding.severity)
            self.assertEqual(
                "Check Type: dockerfile\n"
                "Check Id: CKV_DOCKER_3\n"
                "Ensure that a user for the container has been created\n",
                first_dockerfile_finding.description,
            )
            self.assertEqual("/aws/resources/Dockerfile", first_dockerfile_finding.file_path)
            self.assertEqual(0, first_dockerfile_finding.line)
            self.assertEqual("/aws/resources/Dockerfile.", first_dockerfile_finding.component_name)
            self.assertEqual("", first_dockerfile_finding.mitigation)
            self.assertEqual(
                "https://docs.bridgecrew.io/docs/ensure-that-a-user-for-the-container-has-been-created",
                first_dockerfile_finding.references,
            )

    def test_parse_file_with_specified_severity(self):
        with (get_unit_tests_scans_path("checkov") / "checkov-report-severity.json").open(encoding="utf-8") as testfile:
            parser = CheckovParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(4, len(findings))
            self.assertEqual("Medium", findings[0].severity)
            self.assertEqual("Medium", findings[1].severity)
            self.assertEqual("Low", findings[2].severity)
            self.assertEqual("High", findings[3].severity)

    def test_parse_file_null_and_invalid_optional_fields(self):
        payload = (
            '[{"check_type": "terraform", "results": null},'
            '{"check_type": "terraform", "results": {"failed_checks": null}},'
            '{"check_type": "terraform", "results": {"failed_checks": [{'
            '"check_id": "CKV_AWS_1", '
            '"check_name": "Sample check", '
            '"file_path": "/main.tf", '
            '"file_line_range": [], '
            '"resource": "aws_s3_bucket.example", '
            '"severity": "UNKNOWN", '
            '"guideline": null, '
            '"benchmarks": {"CIS": [{"name": "1.1"}]}'
            '}]}}]'
        )
        findings = CheckovParser().get_findings(io.StringIO(payload), Test())
        self.assertEqual(1, len(findings))
        finding = findings[0]
        self.assertIsNone(finding.line)
        self.assertEqual("Info", finding.severity)
        self.assertIn(finding.severity, Finding.SEVERITIES)
        self.assertEqual("", finding.references)
        self.assertIn("- CIS # 1.1 :", finding.mitigation)

    def test_skip_malformed_reports_and_checks(self):
        reports = [
            None,
            {"results": {"failed_checks": True}},
            {"results": {"failed_checks": [None, {"check_name": "Valid check"}]}},
        ]
        findings = CheckovParser().get_findings(io.StringIO(json.dumps(reports)), Test())
        self.assertEqual(["Valid check"], [finding.title for finding in findings])

    def test_skip_malformed_benchmark_groups(self):
        check = {
            "check_name": "Sample check",
            "benchmarks": {"CIS": 1, "NIST": [None, {"name": "AC-1", "description": "Policy"}]},
        }
        report = {"results": {"failed_checks": [check]}}
        findings = CheckovParser().get_findings(io.StringIO(json.dumps(report)), Test())
        self.assertEqual(1, len(findings))
        self.assertIn("- NIST # AC-1 : Policy", findings[0].mitigation)
