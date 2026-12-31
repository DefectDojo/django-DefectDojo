import json
from io import StringIO

from dojo.models import Test
from dojo.tools.cloudflare_insights.parser import CloudflareInsightsParser
from unittests.dojo_test_case import DojoTestCase, get_unit_tests_scans_path


class TestCloudflareInsightsParser(DojoTestCase):

    def test_subject_hosts_in_csv_and_json(self):
        for subject, host in (
            ("https://[2001:db8::1]:8443/path", "2001:db8::1"),
            ("[2001:db8::2]:8080", "2001:db8::2"),
            ("2001:db8::3", "2001:db8::3"),
            ("example.org:443/path", "example.org"),
        ):
            for report in (f"subject\n{subject}\n", json.dumps([{"subject": subject}])):
                for enabled in (False, True):
                    with self.subTest(subject=subject, report=report, locations=enabled), self.settings(
                        V3_FEATURE_LOCATIONS=enabled,
                    ):
                        findings = CloudflareInsightsParser().get_findings(StringIO(report), Test())
                        self.assertEqual(1, len(findings))
                        finding = findings[0]
                        if enabled:
                            self.assertEqual(host, finding.unsaved_locations[0].data["host"])
                        else:
                            self.assertEqual(host, finding.unsaved_endpoints[0].host)

    def test_cloudflare_insights_parser_with_one_finding(self):
        with (get_unit_tests_scans_path("cloudflare_insights") / "one_finding.csv").open(encoding="utf-8") as testfile:
            parser = CloudflareInsightsParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(1, len(findings))
            finding = findings[0]
            self.assertEqual("Exposed infrastructure: domain.com", finding.title)
            self.assertEqual("Medium", finding.severity)

    def test_cloudflare_insights_parser_with_many_findings(self):
        with (get_unit_tests_scans_path("cloudflare_insights") / "many_findings.csv").open(encoding="utf-8") as testfile:
            parser = CloudflareInsightsParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(14, len(findings))
            finding = findings[0]
            self.assertEqual("Exposed infrastructure: domain1.com", finding.title)
            self.assertEqual("Medium", finding.severity)

    def test_cloudflare_insights_parser_with_one_finding_json(self):
        with (get_unit_tests_scans_path("cloudflare_insights") / "one_finding.json").open(encoding="utf-8") as testfile:
            parser = CloudflareInsightsParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(1, len(findings))
            finding = findings[0]
            self.assertEqual("configuration_suggestion: domain.com", finding.title)
            self.assertEqual("Low", finding.severity)

    def test_cloudflare_insights_parser_with_many_findings_json(self):
        with (get_unit_tests_scans_path("cloudflare_insights") / "many_findings.json").open(encoding="utf-8") as testfile:
            parser = CloudflareInsightsParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(3, len(findings))
            finding = findings[0]
            self.assertEqual("configuration_suggestion: test.de", finding.title)
            self.assertEqual("Low", finding.severity)
