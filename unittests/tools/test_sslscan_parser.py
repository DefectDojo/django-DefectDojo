
from dojo.models import Test
from dojo.tools.sslscan.parser import SslscanParser
from unittests.dojo_test_case import DojoTestCase, get_unit_tests_scans_path


class TestSslscanParser(DojoTestCase):

    def test_parse_file_with_no_vuln_has_no_findings(self):
        with (get_unit_tests_scans_path("sslscan") / "sslscan_no_vuln.xml").open(encoding="utf-8") as testfile:
            parser = SslscanParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(0, len(findings))

    def test_parse_file_with_one_vuln_has_one_findings(self):
        with (get_unit_tests_scans_path("sslscan") / "sslscan_one_vuln.xml").open(encoding="utf-8") as testfile:
            parser = SslscanParser()
            findings = parser.get_findings(testfile, Test())
            self.validate_locations(findings)
            self.assertEqual(1, len(findings))

    def test_parse_file_with_multiple_vuln_has_multiple_finding(self):
        with (get_unit_tests_scans_path("sslscan") / "sslscan_many_vuln.xml").open(encoding="utf-8") as testfile:
            parser = SslscanParser()
            findings = parser.get_findings(testfile, Test())
            self.validate_locations(findings)
            self.assertEqual(2, len(findings))

    def test_same_finding_on_different_hosts(self):
        with (get_unit_tests_scans_path("sslscan") / "sslscan_same_vuln_different_hosts.xml").open(encoding="utf-8") as testfile:
            parser = SslscanParser()
            findings = parser.get_findings(testfile, Test())
            self.validate_locations(findings)
            # The same weak cipher on two hosts is two findings, one per host.
            # The repeated entry for the first host still merges into its finding.
            self.assertEqual(2, len(findings))
            hosts = [self.get_unsaved_locations(finding)[0].host for finding in findings]
            self.assertEqual(hosts, ["host-a.example.com", "host-b.example.com"])
