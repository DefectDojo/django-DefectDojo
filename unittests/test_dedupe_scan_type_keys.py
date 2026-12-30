import io
import json

from django.conf import settings
from django.test import override_settings

from dojo.models import Finding, Test, Test_Type
from dojo.tools.github_secrets_detection_report.parser import GithubSecretsDetectionReportParser
from dojo.tools.php_symfony_security_check.parser import PhpSymfonySecurityCheckParser
from unittests.dojo_test_case import DojoTestCase, get_unit_tests_scans_path

EXPECTED = {
    GithubSecretsDetectionReportParser: ("hash_code", ["vuln_id_from_tool", "title", "file_path", "line"]),
    PhpSymfonySecurityCheckParser: ("hash_code", ["title", "vulnerability_ids"]),
}


# Regression: the GitHub secrets entries were keyed under a name that no parser produces.
class TestDedupeScanTypeKeys(DojoTestCase):

    def setUp(self):
        super().setUp()
        # The *_SHIPPED maps hold the open source values, without environment or plugin overrides.
        shipped = override_settings(
            DEDUPLICATION_ALGORITHM_PER_PARSER=settings.DEDUPLICATION_ALGORITHM_PER_PARSER_SHIPPED,
            HASHCODE_FIELDS_PER_SCANNER=settings.HASHCODE_FIELDS_PER_SCANNER_SHIPPED,
            FINDING_COMPUTE_HASH_METHOD=None,
        )
        shipped.enable()
        self.addCleanup(shipped.disable)

    def scan_test(self, scan_type):
        return Test(test_type=Test_Type(name=scan_type), scan_type=scan_type)

    def test_scan_types_resolve_to_the_intended_configuration(self):
        for parser, (algorithm, fields) in EXPECTED.items():
            for scan_type in parser().get_scan_types():
                with self.subTest(scan_type=scan_type):
                    test = self.scan_test(scan_type)
                    self.assertEqual(algorithm, test.deduplication_algorithm)
                    self.assertEqual(fields, test.hash_code_fields)

    def test_github_secrets_hash_code_survives_a_state_change(self):
        report = get_unit_tests_scans_path("github_secrets_detection_report") / "github_secrets_detection_report_many_vul.json"
        with report.open(encoding="utf-8") as testfile:
            findings = GithubSecretsDetectionReportParser().get_findings(testfile, Test())
        for finding in findings:
            finding.test = self.scan_test("Github Secrets Detection Report Scan")
        self.assertEqual(3, len({finding.compute_hash_code() for finding in findings}))

        finding = findings[1]
        changed = Finding(
            test=finding.test,
            title=finding.title,
            file_path=finding.file_path,
            line=finding.line,
            vuln_id_from_tool=finding.vuln_id_from_tool,
            severity="Info",
            description=finding.description.replace("**Alert State**: open", "**Alert State**: resolved"),
        )
        self.assertNotEqual(finding.description, changed.description)
        self.assertEqual(finding.compute_hash_code(), changed.compute_hash_code())

    def test_github_secrets_alerts_without_a_file_get_their_own_hash_code(self):
        location = {"issue_body_url": "https://api.github.com/repos/octocat/Hello-World/issues/1"}
        for first_location in (location, None):
            with self.subTest(first_location=first_location):
                alerts = [
                    {"number": number, "secret_type": "adafruit_io_key", "first_location_detected": first_location}
                    for number in (1, 2)
                ]
                findings = GithubSecretsDetectionReportParser().get_findings(io.StringIO(json.dumps(alerts)), Test())
                for finding in findings:
                    finding.test = self.scan_test("Github Secrets Detection Report Scan")
                self.assertEqual(2, len({finding.compute_hash_code() for finding in findings}))
