
from dojo.models import Engagement, Finding, Product, Test
from dojo.tools.tenable.parser import TenableParser
from dojo.tools.tenable.xml_format import TenableXMLParser
from unittests.dojo_test_case import DojoTestCase, get_unit_tests_scans_path, skip_unless_v3


class TestTenableParser(DojoTestCase):
    def create_test(self):
        test = Test()
        test.engagement = Engagement()
        test.engagement.product = Product()
        return test

    def test_parse_some_findings_nessus_legacy(self):
        with (get_unit_tests_scans_path("tenable/nessus") / "nessus_many_vuln.xml").open(encoding="utf-8") as testfile:
            parser = TenableParser()
            findings = parser.get_findings(testfile, self.create_test())
            self.validate_locations(findings)
            self.assertEqual(6, len(findings))
            finding = findings[5]
            self.assertEqual("Info", finding.severity)
            self.assertIsNone(finding.cwe)
            location = self.get_unsaved_locations(finding)[0]
            self.assertEqual("https", location.protocol)
            location = self.get_unsaved_locations(finding)[1]
            self.assertEqual("tcp", location.protocol)

    def test_parse_some_findings_csv_nessus_legacy(self):
        """Test one report provided by a user"""
        with (get_unit_tests_scans_path("tenable/nessus") / "nessus_many_vuln.csv").open(encoding="utf-8") as testfile:
            parser = TenableParser()
            findings = parser.get_findings(testfile, self.create_test())
            self.validate_locations(findings)
            self.assertEqual(4, len(findings))
            for i in [0, 1, 2, 3]:
                finding = findings[i]
                self.assertIn(finding.severity, Finding.SEVERITIES)
                self.assertEqual("Medium", finding.severity)
                self.assertEqual(0, finding.cwe)
            # check some data
            finding = findings[0]
            self.assertEqual(1, len(self.get_unsaved_locations(finding)))
            self.assertEqual("10.1.1.1", self.get_unsaved_locations(finding)[0].host)
            self.assertEqual("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N/E:P/RL:O/RC:C", finding.cvssv3)
            # TODO: work on component attributes for Nessus CSV parser
            self.assertIsNotNone(finding.component_name)
            self.assertEqual("md5", finding.component_name)
            self.assertEqual(1, len(finding.unsaved_vulnerability_ids))
            self.assertEqual("CVE-2004-2761", finding.unsaved_vulnerability_ids[0])
            # this vuln have 'CVE-2013-2566,CVE-2015-2808' as CVE
            finding = findings[3]
            self.assertEqual(2, len(finding.unsaved_vulnerability_ids))
            self.assertEqual("CVE-2013-2566", finding.unsaved_vulnerability_ids[0])
            self.assertEqual("CVE-2015-2808", finding.unsaved_vulnerability_ids[1])

    def test_parse_some_findings_csv2_nessus_legacy(self):
        """Test that use default columns of Nessus Pro 8.13.1 (#257)"""
        with (get_unit_tests_scans_path("tenable/nessus") / "nessus_many_vuln2-default.csv").open(encoding="utf-8") as testfile:
            parser = TenableParser()
            findings = parser.get_findings(testfile, self.create_test())
            self.validate_locations(findings)
            self.assertEqual(29, len(findings))
            finding = findings[0]
            self.assertIn(finding.severity, Finding.SEVERITIES)
            self.assertEqual("Info", finding.severity)
            self.assertEqual(0, len(finding.unsaved_vulnerability_ids))
            self.assertEqual(0, finding.cwe)
            self.assertEqual("HTTP Server Type and Version", finding.title)
            finding = findings[25]
            self.assertIn(finding.severity, Finding.SEVERITIES)
            self.assertEqual("SSL Certificate Signed Using Weak Hashing Algorithm (Known CA)", finding.title)
            self.assertEqual("Info", finding.severity)
            self.assertEqual(1, len(finding.unsaved_vulnerability_ids))
            self.assertEqual("CVE-2004-2761", finding.unsaved_vulnerability_ids[0])

    def test_parse_some_findings_csv2_all_nessus_legacy(self):
        """Test that use a report with all columns of Nessus Pro 8.13.1 (#257)"""
        with (get_unit_tests_scans_path("tenable/nessus") / "nessus_many_vuln2-all.csv").open(encoding="utf-8") as testfile:
            parser = TenableParser()
            findings = parser.get_findings(testfile, self.create_test())
            self.validate_locations(findings)
            self.assertEqual(29, len(findings))
            finding = findings[0]
            self.assertIn(finding.severity, Finding.SEVERITIES)
            self.assertEqual("Info", finding.severity)
            self.assertEqual(0, len(finding.unsaved_vulnerability_ids))
            self.assertEqual(0, finding.cwe)
            self.assertEqual("HTTP Server Type and Version", finding.title)
            finding = findings[25]
            self.assertIn(finding.severity, Finding.SEVERITIES)
            self.assertEqual("SSL Certificate Signed Using Weak Hashing Algorithm (Known CA)", finding.title)
            self.assertEqual("Info", finding.severity)
            self.assertEqual(1, len(finding.unsaved_vulnerability_ids))
            self.assertEqual("CVE-2004-2761", finding.unsaved_vulnerability_ids[0])

    def test_parse_findings_all_nessus(self):
        """Test that use a report with all columns selected in generate CSV Report 2025-04-14"""
        with (get_unit_tests_scans_path("tenable/nessus") / "nessus-template.csv").open(encoding="utf-8") as testfile:
            parser = TenableParser()
            findings = parser.get_findings(testfile, self.create_test())
            self.validate_locations(findings)
            self.assertEqual(5, len(findings))
            finding = findings[0]
            self.assertEqual("SSL Medium Strength Cipher Suites Supported (SWEET32)", finding.title)
            self.assertIn(finding.severity, Finding.SEVERITIES)
            self.assertEqual("High", finding.severity)
            self.assertEqual(1, len(finding.unsaved_vulnerability_ids))
            self.assertEqual(["CVE-2016-2183"], finding.unsaved_vulnerability_ids)
            self.assertEqual(0, finding.cwe)
            self.assertEqual(0.3833, finding.epss_score)
            finding = findings[1]
            self.assertEqual("HTTP TRACE / TRACK Methods Allowed", finding.title)
            self.assertIn(finding.severity, Finding.SEVERITIES)
            self.assertEqual("Medium", finding.severity)
            self.assertEqual(["CVE-2003-1567"], finding.unsaved_vulnerability_ids)
            self.assertEqual(0, finding.cwe)
            # self.assertEqual(16, finding.cwe)
            self.assertEqual(0.8269, finding.epss_score)

    def test_parse_some_findings_csv_bytes_nessus_legacy(self):
        """This tests is designed to test the parser with different read modes"""
        with (get_unit_tests_scans_path("tenable/nessus") / "nessus_many_vuln2-all.csv").open(encoding="utf-8") as testfile:
            parser = TenableParser()
            findings = parser.get_findings(testfile, self.create_test())
            self.validate_locations(findings)
        with (get_unit_tests_scans_path("tenable/nessus") / "nessus_many_vuln2-all.csv").open(encoding="utf-8") as testfile:
            parser = TenableParser()
            findings = parser.get_findings(testfile, self.create_test())
            self.validate_locations(findings)
        with (get_unit_tests_scans_path("tenable/nessus") / "nessus_many_vuln2-all.csv").open("rb") as testfile:
            parser = TenableParser()
            findings = parser.get_findings(testfile, self.create_test())
            self.validate_locations(findings)

    def test_parse_some_findings_samples_nessus_legacy(self):
        """Test that come from samples repo"""
        with (get_unit_tests_scans_path("tenable/nessus") / "nessus_v_unknown.xml").open(encoding="utf-8") as testfile:
            parser = TenableParser()
            findings = parser.get_findings(testfile, self.create_test())
            self.validate_locations(findings)
            self.assertEqual(32, len(findings))

            finding = findings[0]
            self.assertIn(finding.severity, Finding.SEVERITIES)
            self.assertEqual("Info", finding.severity)
            self.assertEqual(0, len(finding.unsaved_vulnerability_ids))
            self.assertEqual("Nessus Scan Information", finding.title)

            finding = findings[25]
            self.assertIn(finding.severity, Finding.SEVERITIES)
            self.assertEqual("Nessus SYN scanner", finding.title)
            self.assertEqual("Info", finding.severity)
            self.assertEqual(0, len(finding.unsaved_vulnerability_ids))
            location = self.get_unsaved_locations(finding)[26]
            self.assertEqual("http", location.protocol)
            location = self.get_unsaved_locations(finding)[37]
            self.assertEqual("tcp", location.protocol)

            finding = findings[9]
            self.assertEqual(7, len(finding.unsaved_vulnerability_ids))
            for vulnerability_id in finding.unsaved_vulnerability_ids:
                self.assertEqual("CVE-2005-1794", vulnerability_id)

    def test_parse_some_findings_with_cvssv3_nessus_legacy(self):
        """Test with cvssv3"""
        with (get_unit_tests_scans_path("tenable/nessus") / "nessus_with_cvssv3.nessus").open(encoding="utf-8") as testfile:
            parser = TenableParser()
            findings = parser.get_findings(testfile, self.create_test())
            self.validate_locations(findings)
            self.assertEqual(48, len(findings))
            finding = findings[3]
            self.assertEqual("Medium", finding.severity)
            self.assertIsNone(finding.cwe)
            location = self.get_unsaved_locations(finding)[0]
            self.assertEqual("http", location.protocol)
            self.assertEqual("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", finding.cvssv3)

    def test_parse_some_findings_with_nessus_with_cwe(self):
        with (get_unit_tests_scans_path("tenable/nessus") / "nessus_with_cwe-.nessus").open(encoding="utf-8") as testfile:
            parser = TenableParser()
            findings = parser.get_findings(testfile, self.create_test())
            self.validate_locations(findings)
            finding = findings[0]
            self.assertEqual(94, finding.cwe)

    def test_parse_many_findings_xml_nessus_was_legacy(self):
        with (get_unit_tests_scans_path("tenable/nessus_was") / "nessus_was_many_vuln.xml").open(encoding="utf-8") as testfile:
            parser = TenableParser()
            findings = parser.get_findings(testfile, self.create_test())
            self.validate_locations(findings)
            self.assertEqual(5, len(findings))
            for i in [0, 1, 2, 3, 4]:
                finding = findings[i]
                self.assertEqual("http", self.get_unsaved_locations(finding)[0].protocol)
                self.assertIsNone(finding.cwe)

            finding = findings[0]
            self.assertEqual("High", finding.severity)
            self.assertEqual("Cross-Site Scripting (XSS)", finding.title)
            self.assertEqual(None, finding.cwe)
            # self.assertEqual(79, finding.cwe)

    def test_parse_one_findings_xml_nessus_was_legacy(self):
        with (get_unit_tests_scans_path("tenable/nessus_was") / "nessus_was_one_vuln.xml").open(encoding="utf-8") as testfile:
            parser = TenableParser()
            findings = parser.get_findings(testfile, self.create_test())
            self.validate_locations(findings)
            self.assertEqual(1, len(findings))
            finding = findings[0]
            self.assertEqual("http", self.get_unsaved_locations(finding)[0].protocol)
            self.assertEqual(None, finding.cwe)
            # self.assertEqual(79, finding.cwe)
            self.assertEqual("High", finding.severity)
            self.assertEqual("Cross-Site Scripting (XSS)", finding.title)

    def test_parse_no_findings_xml_nessus_was_legacy(self):
        with (get_unit_tests_scans_path("tenable/nessus_was") / "nessus_was_no_vuln.xml").open(encoding="utf-8") as testfile:
            parser = TenableParser()
            findings = parser.get_findings(testfile, self.create_test())
            self.validate_locations(findings)
            self.assertEqual(0, len(findings))

    def test_parse_many_findings_csv_nessus_was_legacy(self):
        with (get_unit_tests_scans_path("tenable/nessus_was") / "nessus_was_many_vuln.csv").open(encoding="utf-8") as testfile:
            parser = TenableParser()
            findings = parser.get_findings(testfile, self.create_test())
            self.validate_locations(findings)
            self.assertEqual(5, len(findings))
            for i in [0, 1, 2, 3, 4]:
                finding = findings[i]
                self.assertIn(finding.severity, Finding.SEVERITIES)
                self.assertEqual("google.com", self.get_unsaved_locations(finding)[0].host)
                self.assertEqual(0, len(finding.unsaved_vulnerability_ids))
            finding = findings[0]
            self.assertEqual("7.1", finding.cvssv3_score)
            self.assertEqual("High", finding.severity)
            self.assertEqual("http", self.get_unsaved_locations(finding)[0].protocol)
            self.assertEqual(0, finding.cwe)

    def test_parse_one_findings_csv_nessus_was_legacy(self):
        with (get_unit_tests_scans_path("tenable/nessus_was") / "nessus_was_one_vuln.csv").open(encoding="utf-8") as testfile:
            parser = TenableParser()
            findings = parser.get_findings(testfile, self.create_test())
            self.validate_locations(findings)
            self.assertEqual(1, len(findings))
            finding = findings[0]
            self.assertIn(finding.severity, Finding.SEVERITIES)
            self.assertEqual("google.com", self.get_unsaved_locations(finding)[0].host)
            self.assertEqual(0, len(finding.unsaved_vulnerability_ids))
            self.assertEqual("7.1", finding.cvssv3_score)
            self.assertEqual("High", finding.severity)
            self.assertEqual("http", self.get_unsaved_locations(finding)[0].protocol)

    def test_parse_no_findings_csv_nessus_was_legacy(self):
        with (get_unit_tests_scans_path("tenable/nessus_was") / "nessus_was_no_vuln.csv").open(encoding="utf-8") as testfile:
            parser = TenableParser()
            findings = parser.get_findings(testfile, self.create_test())
            self.assertEqual(0, len(findings))

    def test_parse_many_tenable_vulns(self):
        with (get_unit_tests_scans_path("tenable") / "tenable_many_vuln.csv").open(encoding="utf-8") as testfile:
            parser = TenableParser()
            findings = parser.get_findings(testfile, self.create_test())
            self.validate_locations(findings)
            self.assertEqual(9, len(findings))
            finding = findings[0]
            self.assertIn(finding.severity, Finding.SEVERITIES)
            self.assertEqual("High", finding.severity)
            self.assertEqual("ip-127-0-0-1.us-west-2.compute.internal", self.get_unsaved_locations(finding)[0].host)
            self.assertEqual("Amazon Linux 2 : kernel (ALAS-2023-2050)", finding.title)
            self.assertEqual("tcp", self.get_unsaved_locations(finding)[0].protocol)
            self.assertEqual(None, self.get_unsaved_locations(finding)[0].port)
            self.assertIn("https://alas.aws.amazon.com/AL2/ALAS-2023-2050.html", finding.references)
            self.assertEqual(1, len(finding.unsaved_vulnerability_ids))
            for vulnerability_id in finding.unsaved_vulnerability_ids:
                self.assertEqual("CVE-2023-32233", vulnerability_id)

    def test_parse_issue_6992(self):
        with (get_unit_tests_scans_path("tenable/nessus") / "issue_6992.nessus").open(encoding="utf-8") as testfile:
            parser = TenableParser()
            findings = parser.get_findings(testfile, self.create_test())
            self.validate_locations(findings)
            self.assertEqual(1, len(findings))
            self.assertEqual("High", findings[0].severity)

    def test_parse_nessus_new(self):
        with (get_unit_tests_scans_path("tenable/nessus") / "nessus_new.csv").open(encoding="utf-8") as testfile:
            parser = TenableParser()
            findings = parser.get_findings(testfile, self.create_test())
            self.assertEqual(99, len(findings))
            finding = findings[0]
            self.assertEqual("Blah1".lower(), self.get_unsaved_locations(finding)[0].host.lower())
            self.assertEqual("Network daemons not managed by the package system", finding.title)
            self.assertEqual("Low", finding.severity)
            self.assertEqual("3.1", finding.cvssv3_score)
            self.assertEqual("SSH Weak Key Exchange Algorithms Enabled", findings[4].title)

    def test_parse_issue_9612(self):
        with (get_unit_tests_scans_path("tenable") / "issue_9612.csv").open(encoding="utf-8") as testfile:
            parser = TenableParser()
            findings = parser.get_findings(testfile, self.create_test())
            self.validate_locations(findings)
            self.assertEqual(2, len(findings))
            self.assertEqual("Critical", findings[0].severity)

    def test_parse_issue_11102(self):
        with (get_unit_tests_scans_path("tenable") / "issue_11102.csv").open(encoding="utf-8") as testfile:
            parser = TenableParser()
            findings = parser.get_findings(testfile, self.create_test())
            self.validate_locations(findings)
            self.assertEqual(2, len(findings))
            self.assertEqual("Reconfigure the affected application if possible to avoid use of medium strength ciphers.", findings[0].mitigation)

    def test_parse_issue_11127(self):
        with (get_unit_tests_scans_path("tenable") / "issue_11102.csv").open(encoding="utf-8") as testfile:
            parser = TenableParser()
            findings = parser.get_findings(testfile, self.create_test())
            self.validate_locations(findings)
            reference = """https://www.openssl.org/blog/blog/2016/08/24/sweet32/
https://sweet32.info
Tenable Plugin ID: 42873
Plugin Information: N/A
Plugin Publication Date: Nov 23, 2009 12:00:00 UTC
Plugin Modification Date: Feb 3, 2021 12:00:00 UTC"""
            self.assertEqual(reference, findings[0].references)

    @skip_unless_v3
    def test_nessus_host_with_fqdn_and_ip_keeps_the_ip_on_the_reference(self):
        with (get_unit_tests_scans_path("tenable/nessus") / "nessus_many_vuln.xml").open(encoding="utf-8") as testfile:
            findings = TenableParser().get_findings(testfile, self.create_test())
        for finding in findings:
            for location in self.get_unsaved_locations(finding):
                # The location's host is the FQDN, as before.
                self.assertEqual("preprod.boardvantage.net", location.host)
                self.assertEqual(
                    {"reported_host": {"hostname": "preprod.boardvantage.net", "ip": ["12.233.108.201"]}},
                    location.get_association_data().relationship_data,
                )

    @skip_unless_v3
    def test_nessus_reported_host_takes_ipv6_and_skips_a_name_as_ip(self):
        with (get_unit_tests_scans_path("tenable/nessus") / "nessus_reported_host.nessus").open(encoding="utf-8") as testfile:
            findings = TenableParser().get_findings(testfile, self.create_test())
        self.assertEqual(2, len(findings))
        by_title = {finding.title: finding for finding in findings}

        named = self.get_unsaved_locations(by_title["Named host check"])
        self.assertEqual(1, len(named))
        self.assertEqual("host-b.example.com", named[0].host)
        self.assertEqual(443, named[0].port)
        self.assertEqual(
            {"reported_host": {"hostname": "host-b.example.com", "ip": ["2001:db8::1"]}},
            named[0].get_association_data().relationship_data,
        )

    @skip_unless_v3
    def test_nessus_host_scanned_by_name_keeps_its_ip_on_the_reference(self):
        # A host scanned by its name: the ReportHost name is the hostname, host-ip is there, and there is no
        # host-fqdn tag. The location keeps the name, as before, and the IP rides the reference.
        with (get_unit_tests_scans_path("tenable/nessus") / "nessus_reported_host_by_name.nessus").open(encoding="utf-8") as testfile:
            findings = TenableParser().get_findings(testfile, self.create_test())
        self.assertEqual(1, len(findings))
        locations = self.get_unsaved_locations(findings[0])
        self.assertEqual(1, len(locations))
        self.assertEqual("host-c.example.com", locations[0].host)
        self.assertEqual(
            {"reported_host": {"hostname": "host-c.example.com", "ip": ["192.0.2.20"]}},
            locations[0].get_association_data().relationship_data,
        )

    @skip_unless_v3
    def test_nessus_host_with_only_an_ip_has_no_association(self):
        with (get_unit_tests_scans_path("tenable/nessus") / "nessus_reported_host.nessus").open(encoding="utf-8") as testfile:
            findings = TenableParser().get_findings(testfile, self.create_test())
        by_title = {finding.title: finding for finding in findings}

        ip_only = self.get_unsaved_locations(by_title["Address only check"])
        self.assertEqual(1, len(ip_only))
        self.assertEqual("192.0.2.10", ip_only[0].host)
        self.assertFalse(ip_only[0].get_association_data())

    def test_nessus_cvss_severity_boundaries(self):
        """The ranges follow the CVSS v3 qualitative severity rating scale."""
        parser = TenableXMLParser()
        for score, severity in (
            ("0.0", "Info"),
            ("0.1", "Low"),
            ("3.9", "Low"),
            ("4.0", "Medium"),
            ("6.9", "Medium"),
            ("7.0", "High"),
            ("8.9", "High"),
            ("9.0", "Critical"),
        ):
            with self.subTest(score=score):
                self.assertEqual(severity, parser.get_cvss_severity(score))
