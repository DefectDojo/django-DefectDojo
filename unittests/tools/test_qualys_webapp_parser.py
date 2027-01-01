from defusedxml import ElementTree
from django.test import override_settings

from dojo.models import Test
from dojo.tools.qualys_webapp.parser import QualysWebAppParser, get_unique_vulnerabilities
from unittests.dojo_test_case import DojoTestCase, get_unit_tests_scans_path


class TestQualysWebAppParser(DojoTestCase):
    @override_settings(V3_FEATURE_LOCATIONS=True)
    def test_unique_id_keeps_host_without_a_usable_port(self):
        for address in ("example.org", "example.org:invalid", "example.org:65536"):
            with self.subTest(address=address):
                vulnerability = ElementTree.fromstring(f"""
                    <VULNERABILITY>
                        <QID>42</QID>
                        <UNIQUE_ID>123</UNIQUE_ID>
                        <URL>https://{address}/path</URL>
                    </VULNERABILITY>
                """)
                finding = get_unique_vulnerabilities([vulnerability], Test())["123"]
                location = finding.unsaved_locations[0].data
                self.assertEqual("example.org", location["host"])
                self.assertIsNone(location["port"])

    def test_unique_id_preserves_ipv6_host_and_port(self):
        vulnerability = ElementTree.fromstring("""
            <VULNERABILITY>
                <QID>42</QID>
                <UNIQUE_ID>123</UNIQUE_ID>
                <URL>https://[2001:db8::1]:8443/path?q=1#details</URL>
            </VULNERABILITY>
        """)
        for enabled in (True, False):
            with self.subTest(locations=enabled), self.settings(V3_FEATURE_LOCATIONS=enabled):
                finding = get_unique_vulnerabilities([vulnerability], Test())["123"]
                if enabled:
                    location = finding.unsaved_locations[0].data
                    self.assertEqual("2001:db8::1", location["host"])
                    self.assertEqual(8443, location["port"])
                else:
                    endpoint = finding.unsaved_endpoints[0]
                    self.assertEqual("2001:db8::1", endpoint.host)
                    self.assertEqual(8443, endpoint.port)
                    self.assertEqual("/path", endpoint.path)
                    self.assertEqual("q=1", endpoint.query)
                    self.assertEqual("details", endpoint.fragment)

    def test_qualys_webapp_parser_with_no_vuln_has_no_findings(self):
        testfile = (get_unit_tests_scans_path("qualys_webapp") / "qualys_webapp_no_vuln.xml").open(encoding="utf-8")
        parser = QualysWebAppParser()
        findings = parser.get_findings(testfile, Test())
        testfile.close()
        self.validate_locations(findings)
        # 6 non-info findings, 17 total
        self.assertEqual(0, len([x for x in findings if x.severity != "Info"]))
        self.assertEqual(17, len(findings))

    def test_qualys_webapp_parser_with_one_criticle_vuln_has_one_findings(self):
        testfile = (get_unit_tests_scans_path("qualys_webapp") / "qualys_webapp_one_vuln.xml").open(encoding="utf-8")
        parser = QualysWebAppParser()
        findings = parser.get_findings(testfile, Test())
        testfile.close()
        self.validate_locations(findings)
        # 8 non-info findings, 14 total
        self.assertEqual(1, len([x for x in findings if x.severity != "Info"]))
        self.assertEqual(14, len(findings))

    def test_qualys_webapp_parser_with_many_vuln_has_many_findings(self):
        testfile = (
            get_unit_tests_scans_path("qualys_webapp") / "qualys_webapp_many_vuln.xml").open(encoding="utf-8",
        )
        parser = QualysWebAppParser()
        findings = parser.get_findings(testfile, Test())
        testfile.close()
        self.validate_locations(findings)
        # 3 non-info findings, 21 total
        self.assertEqual(3, len([x for x in findings if x.severity != "Info"]))
        self.assertEqual(21, len(findings))

    def test_qualys_webapp_parser_info_is_vuln(self):
        testfile = (
            get_unit_tests_scans_path("qualys_webapp") / "qualys_webapp_many_vuln.xml").open(encoding="utf-8",
        )
        parser = QualysWebAppParser()
        findings = parser.get_findings(testfile, Test(), enable_weakness=True)
        testfile.close()
        self.validate_locations(findings)
        # 21 non-info findings, 21 total
        self.assertEqual(21, len([x for x in findings if x.severity != "Info"]))
        self.assertEqual(21, len(findings))

    def test_discussion_10239(self):
        testfile = (
            get_unit_tests_scans_path("qualys_webapp") / "discussion_10239.xml").open(encoding="utf-8",
        )
        parser = QualysWebAppParser()
        findings = parser.get_findings(testfile, Test(), enable_weakness=True)
        testfile.close()
        self.assertEqual(1, len(findings))
        finding = findings[0]
        self.assertEqual(finding.unsaved_req_resp[0].get("req"), "POST: https://example.com/vulnerable/path\nReferer:  https://example.com/\n\nHost:  www.example.com\n\nUser-Agent:  Mozilla/5.0 (Macintosh; Intel Mac OS X 10_14_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/12.1.1 Safari/605.1.15\n\nAccept:  */*\n\nContent-Length:  39\n\nContent-Type:  application/x-www-form-urlencoded REQUEST_ONE\n\nBODY: post_param=malicious_code_here\n")

    def test_default_settings_leave_unique_id_unset(self):
        with (get_unit_tests_scans_path("qualys_webapp") / "qualys_webapp_many_vuln.xml").open(encoding="utf-8") as testfile:
            findings = QualysWebAppParser().get_findings(testfile, Test())
        self.assertEqual(21, len(findings))
        self.assertTrue(all(finding.unique_id_from_tool is None for finding in findings))

    @override_settings(QUALYS_WAS_UNIQUE_ID=True)
    def test_unique_id_setting_sets_unique_id_from_tool(self):
        with (get_unit_tests_scans_path("qualys_webapp") / "qualys_webapp_many_vuln.xml").open(encoding="utf-8") as testfile:
            findings = QualysWebAppParser().get_findings(testfile, Test())
        self.assertGreater(len(findings), 0)
        unique_ids = [finding.unique_id_from_tool for finding in findings]
        self.assertTrue(all(unique_ids), unique_ids)
        self.assertEqual(len(unique_ids), len(set(unique_ids)))

    @override_settings(QUALYS_WAS_WEAKNESS_IS_VULN=True)
    def test_weakness_setting_includes_weaknesses(self):
        with (get_unit_tests_scans_path("qualys_webapp") / "qualys_webapp_many_vuln.xml").open(encoding="utf-8") as testfile:
            findings = QualysWebAppParser().get_findings(testfile, Test())
        self.validate_locations(findings)
        # 21 non-info findings, 21 total (matches the explicit enable_weakness=True test)
        self.assertEqual(21, len([x for x in findings if x.severity != "Info"]))
        self.assertEqual(21, len(findings))
