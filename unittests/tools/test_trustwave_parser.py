
from dojo.models import Engagement, Product, Test
from dojo.tools.trustwave.parser import TrustwaveParser
from unittests.dojo_test_case import DojoTestCase, get_unit_tests_scans_path


def sample_path(file_name):
    return get_unit_tests_scans_path("trustwave") / file_name


class TestTrustwaveParser(DojoTestCase):

    def test_many_vulns(self):
        test = Test()
        test.engagement = Engagement()
        test.engagement.product = Product()
        with sample_path("many_vulns.csv").open(encoding="utf-8") as test_file:
            parser = TrustwaveParser()
            findings = parser.get_findings(test_file, test)
            self.validate_locations(findings)
            self.assertEqual(len(findings), 4)
            # finding 0
            finding = findings[0]
            self.assertEqual("High", finding.severity)
            self.assertEqual(1, len(finding.unsaved_vulnerability_ids))
            self.assertEqual("CVE-3011-123", finding.unsaved_vulnerability_ids[0])
            # finding 1
            finding = findings[1]
            self.assertEqual("Tom and Jerry  vulnerable to Mouse Traps", finding.title)
            self.assertEqual("Medium", finding.severity)
            self.assertEqual(1, len(finding.unsaved_vulnerability_ids))
            self.assertEqual("CVE-3011-321", finding.unsaved_vulnerability_ids[0])
            self.assertEqual(1, len(self.get_unsaved_locations(finding)))
            location = self.get_unsaved_locations(finding)[0]
            self.assertEqual("192.168.0.58", location.host)
            self.assertEqual("tcp", location.protocol)
            self.assertEqual(80, location.port)
            # finding 2
            finding = findings[2]
            self.assertEqual("Medium", finding.severity)
            self.assertEqual(1, len(finding.unsaved_vulnerability_ids))
            self.assertEqual("CVE-3011-313", finding.unsaved_vulnerability_ids[0])
            # finding 3
            finding = findings[3]
            self.assertEqual("Critical", finding.severity)
            self.assertEqual(1, len(finding.unsaved_vulnerability_ids))
            self.assertEqual("CVE-3011-32", finding.unsaved_vulnerability_ids[0])
            self.assertEqual("Tom and Jerry versions 4 and 5 is vulnerable to Denial of Service (DoS) remote attack via the ever so long running series the simpsons", finding.description)
            self.assertEqual("This vulnerability was addressed in Tom and Jerry Reboot 12.0 Affected users should upgrade to the latest stable version of Tom and Jerry.", finding.mitigation)
            self.assertEqual(1, len(self.get_unsaved_locations(finding)))
            location = self.get_unsaved_locations(finding)[0]
            self.assertEqual("www.example43.com", location.host)
            self.assertEqual("tcp", location.protocol)
            self.assertEqual(443, location.port)

    def test_same_finding_on_different_hosts(self):
        test = Test()
        test.engagement = Engagement()
        test.engagement.product = Product()
        with sample_path("same_vuln_different_hosts.csv").open(encoding="utf-8") as test_file:
            parser = TrustwaveParser()
            findings = parser.get_findings(test_file, test)
            self.validate_locations(findings)
            # The same vulnerability on two hosts is two findings. The repeated
            # row for the first host still merges into that host's finding.
            self.assertEqual(len(findings), 2)
            hosts = [self.get_unsaved_locations(finding)[0].host for finding in findings]
            self.assertEqual(hosts, ["host-a.example.com", "host-b.example.com"])
            self.assertEqual(findings[0].nb_occurences, 2)
            self.assertEqual(findings[1].nb_occurences, 1)
