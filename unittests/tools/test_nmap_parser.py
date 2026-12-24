import datetime

from dojo.models import Test
from dojo.tools.nmap.parser import NmapParser
from unittests.dojo_test_case import DojoTestCase, get_unit_tests_scans_path, skip_unless_v3


class TestNmapParser(DojoTestCase):

    def test_parse_file_with_no_open_ports_has_no_findings(self):
        with (get_unit_tests_scans_path("nmap") / "nmap_0port.xml").open(encoding="utf-8") as testfile:
            parser = NmapParser()
            findings = parser.get_findings(testfile, Test())
            self.validate_locations(findings)
            self.assertEqual(0, len(findings))

    def test_parse_file_with_single_open_ports_has_single_finding(self):
        with (get_unit_tests_scans_path("nmap") / "nmap_1port.xml").open(encoding="utf-8") as testfile:
            parser = NmapParser()
            findings = parser.get_findings(testfile, Test())
            self.validate_locations(findings)
            self.assertEqual(1, len(findings))

            with self.subTest(i=0):
                finding = findings[0]
                self.assertEqual("Info", finding.severity)
                self.assertEqual("Open port: 5432/tcp", finding.title)
                self.assertEqual(datetime.datetime(2014, 3, 29, 14, 46, 56), finding.date)
                self.assertEqual(1, len(self.get_unsaved_locations(finding)))
                location = self.get_unsaved_locations(finding)[0]
                self.assertEqual("localhost.localdomain", location.host)
                self.assertEqual(5432, location.port)
                self.assertEqual("tcp", location.protocol)

    def test_parse_file_with_multiple_open_ports_has_multiple_finding(self):
        with (get_unit_tests_scans_path("nmap") / "nmap_multiple_port.xml").open(encoding="utf-8") as testfile:
            parser = NmapParser()
            findings = parser.get_findings(testfile, Test())
            self.validate_locations(findings)
            self.assertEqual(13, len(findings))

            with self.subTest(i=0):
                finding = findings[0]
                self.assertEqual("Info", finding.severity)
                self.assertEqual("Open port: 21/tcp", finding.title)
                self.assertEqual(datetime.datetime(2016, 5, 16, 17, 56, 59), finding.date)
                self.assertEqual(1, len(self.get_unsaved_locations(finding)))
                location = self.get_unsaved_locations(finding)[0]
                self.assertEqual("mocha2005.mochahost.com", location.host)
                self.assertEqual(21, location.port)
                self.assertEqual("tcp", location.protocol)

    @skip_unless_v3
    def test_parse_file_with_os_detection_attaches_host_os(self):
        with (get_unit_tests_scans_path("nmap") / "nmap_os_detection.xml").open(encoding="utf-8") as testfile:
            parser = NmapParser()
            findings = parser.get_findings(testfile, Test())
            self.validate_locations(findings)
            self.assertEqual(2, len(findings))
            locations = {
                location.host: location
                for finding in findings
                for location in self.get_unsaved_locations(finding)
            }
            # The highest-accuracy OS match is used, next to the host's reported names
            self.assertEqual(
                {
                    "os": "Microsoft Windows Server 2019",
                    "reported_host": {"hostname": "win-dc01.corp.example", "ip": ["10.0.0.10"]},
                },
                locations["win-dc01.corp.example"].get_association_data().relationship_data,
            )
            # A host without OS detection gets no association data
            self.assertFalse(locations["10.0.0.20"].get_association_data())

    def test_parse_file_with_script_vulner(self):
        with (get_unit_tests_scans_path("nmap") / "nmap_script_vulners.xml").open(encoding="utf-8") as testfile:
            parser = NmapParser()
            findings = parser.get_findings(testfile, Test())
            self.validate_locations(findings)
            self.assertEqual(3, len(findings))

            self.assertEqual("Medium", findings[0].severity)
            self.assertEqual(1, len(findings[0].unsaved_vulnerability_ids))
            self.assertEqual("CVE-2018-15919", findings[0].unsaved_vulnerability_ids[0])
            self.assertEqual("openssh", findings[0].component_name)
            self.assertEqual("7.4", findings[0].component_version)
            self.assertEqual(datetime.datetime(2020, 2, 17, 9, 7, 25), findings[0].date)

            self.assertEqual("Medium", findings[1].severity)
            self.assertEqual(1, len(findings[0].unsaved_vulnerability_ids))
            self.assertEqual("CVE-2017-15906", findings[1].unsaved_vulnerability_ids[0])
            self.assertEqual("openssh", findings[1].component_name)
            self.assertEqual("7.4", findings[1].component_version)
            self.assertEqual(datetime.datetime(2020, 2, 17, 9, 7, 25), findings[1].date)

            self.assertEqual("Info", findings[2].severity)
            self.assertEqual(datetime.datetime(2020, 2, 17, 9, 7, 25), findings[2].date)

    def test_parse_issue4406(self):
        with (get_unit_tests_scans_path("nmap") / "issue4406.xml").open(encoding="utf-8") as testfile:
            parser = NmapParser()
            findings = parser.get_findings(testfile, Test())
            self.validate_locations(findings)
            self.assertEqual(67, len(findings))
            with self.subTest(i=0):
                finding = findings[0]
                self.assertEqual("Medium", finding.severity)
                self.assertEqual("openssh", finding.component_name)
                self.assertEqual("7.4", finding.component_version)
                self.assertEqual(datetime.datetime(2021, 4, 29, 9, 26, 36), finding.date)
                self.assertEqual("MSF:ILITIES/UBUNTU-CVE-2019-6111/", finding.vuln_id_from_tool)
            with self.subTest(i=22):
                finding = findings[22]
                self.assertEqual("Medium", finding.severity)
                self.assertEqual(1, len(finding.unsaved_vulnerability_ids))
                self.assertEqual("CVE-2019-6111", finding.unsaved_vulnerability_ids[0])
                self.assertEqual("openssh", finding.component_name)
                self.assertEqual("7.4", finding.component_version)
                self.assertEqual(datetime.datetime(2021, 4, 29, 9, 26, 36), finding.date)
            with self.subTest(i=27):
                finding = findings[27]
                self.assertEqual("Medium", finding.severity)
                self.assertEqual("EXPLOITPACK:EBDBC5685E3276D648B4D14B75563283", finding.title)
                self.assertEqual(datetime.datetime(2021, 4, 29, 9, 26, 36), finding.date)
                self.assertEqual("EXPLOITPACK:EBDBC5685E3276D648B4D14B75563283", finding.vuln_id_from_tool)
            with self.subTest(i=48):
                finding = findings[48]
                self.assertEqual("Info", finding.severity)
                self.assertEqual("Open port: 9100/tcp", finding.title)
                self.assertEqual(datetime.datetime(2021, 4, 29, 9, 26, 36), finding.date)
                self.assertEqual(1, len(self.get_unsaved_locations(finding)))
                location = self.get_unsaved_locations(finding)[0]
                self.assertEqual("ip-10-250-195-71.eu-west-1.compute.internal", location.host)
                self.assertEqual(9100, location.port)
                self.assertEqual("tcp", location.protocol)
            with self.subTest(i=66):
                finding = findings[66]
                self.assertEqual("Info", finding.severity)
                self.assertEqual("Open port: 31641/tcp", finding.title)
                self.assertEqual(datetime.datetime(2021, 4, 29, 9, 26, 36), finding.date)
                self.assertEqual(1, len(self.get_unsaved_locations(finding)))
                location = self.get_unsaved_locations(finding)[0]
                self.assertEqual("ip-10-250-195-71.eu-west-1.compute.internal", location.host)
                self.assertEqual(31641, location.port)
                self.assertEqual("tcp", location.protocol)
            with self.subTest(i=55):
                finding = findings[55]
                self.assertEqual("### Host\n\n**IP Address:** 10.250.195.71\n**PTR:** ip-10-250-195-71.eu-west-1.compute.internal\n\n\n**Port/Protocol:** 30150/tcp\n\n\n**Script ID:** fingerprint-strings\n**Script Output:** \n  GenericLines: \n    E_BAD_PROTOCOL\n\n\n", finding.description)

    def test_parse_issue12411(self):
        with (get_unit_tests_scans_path("nmap") / "issue12411.xml").open(encoding="utf-8") as testfile:
            parser = NmapParser()
            findings = parser.get_findings(testfile, Test())
            self.validate_locations(findings)
            self.assertEqual(2, len(findings))
            with self.subTest(i=0):
                finding = findings[0]
                description = """### Host

**IP Address:** 172.217.18.238
**user:** google.com
**PTR:** par10s10-in-f238.1e100.net
**custom:** lalala


**Port/Protocol:** 80/tcp




### Host

**IP Address:** 54.239.28.85
**user:** amazon.com


**Port/Protocol:** 80/tcp




"""
                self.assertEqual(description, finding.description)
                self.assertEqual("Info", finding.severity)

    @skip_unless_v3
    def test_host_with_a_name_and_an_ip_keeps_the_ip_on_the_reference(self):
        with (get_unit_tests_scans_path("nmap") / "nmap_1port.xml").open(encoding="utf-8") as testfile:
            findings = NmapParser().get_findings(testfile, Test())
        location = self.get_unsaved_locations(findings[0])[0]
        # The location is exactly what it was: the PTR name, never the IP.
        self.assertEqual("localhost.localdomain", location.host)
        self.assertEqual(5432, location.port)
        self.assertEqual("tcp", location.protocol)
        association = location.get_association_data()
        self.assertEqual("", association.relationship_type)
        self.assertEqual(
            {"reported_host": {"hostname": "localhost.localdomain", "ip": ["127.0.0.1"]}},
            association.relationship_data,
        )

    @skip_unless_v3
    def test_host_with_only_an_ip_has_no_association(self):
        with (get_unit_tests_scans_path("nmap") / "nmap_script_vulners.xml").open(encoding="utf-8") as testfile:
            findings = NmapParser().get_findings(testfile, Test())
        for finding in findings:
            for location in self.get_unsaved_locations(finding):
                self.assertEqual("192.168.0.1", location.host)
                self.assertFalse(location.get_association_data())

    def test_parse_issue16410(self):
        with (get_unit_tests_scans_path("nmap") / "issue16410.xml").open(encoding="utf-8") as testfile:
            parser = NmapParser()
            findings = parser.get_findings(testfile, Test())
            self.validate_locations(findings)
            self.assertEqual(1, len(findings))
            with self.subTest(i=0):
                finding = findings[0]
                self.assertEqual("Info", finding.severity)
                self.assertEqual("Open port: 80/tcp", finding.title)
                self.assertEqual(1, len(self.get_unsaved_locations(finding)))
                location = self.get_unsaved_locations(finding)[0]
                self.assertEqual("192.0.2.2", location.host)
                self.assertEqual(80, location.port)
                self.assertEqual("tcp", location.protocol)
