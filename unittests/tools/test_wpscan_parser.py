import datetime

from dojo.models import Test
from dojo.tools.wpscan.parser import WpscanParser
from unittests.dojo_test_case import DojoTestCase, get_unit_tests_scans_path


class TestWpscanParser(DojoTestCase):

    def test_parse_file_empty(self):
        """Report from the tool wich have no data"""
        with (get_unit_tests_scans_path("wpscan") / "empty.json").open(encoding="utf-8") as testfile:
            parser = WpscanParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(0, len(findings))

    def test_parse_file_exemple(self):
        with (get_unit_tests_scans_path("wpscan") / "sample.json").open(encoding="utf-8") as testfile:
            parser = WpscanParser()
            findings = parser.get_findings(testfile, Test())
            self.validate_locations(findings)
            self.assertEqual(4, len(findings))
            finding = findings[0]
            self.assertIsNone(finding.unique_id_from_tool)  # interesting findings are not vlunerability
            self.assertEqual("Info", finding.severity)  # it is not a vulnerability so severity should be 'Info'
            self.assertEqual("Interesting finding: Headers", finding.title)
            self.assertEqual(datetime.datetime(2021, 3, 26, 11, 50, 50, tzinfo=datetime.UTC), finding.date)

    def test_parse_file_with_no_vuln_has_no_findings(self):
        with (get_unit_tests_scans_path("wpscan") / "wordpress_no_vuln.json").open(encoding="utf-8") as testfile:
            parser = WpscanParser()
            findings = parser.get_findings(testfile, Test())
            self.validate_locations(findings)
            self.assertEqual(7, len(findings))

    def test_parse_file_with_one_vuln_has_one_findings(self):
        with (get_unit_tests_scans_path("wpscan") / "wordpress_one_vuln.json").open(encoding="utf-8") as testfile:
            parser = WpscanParser()
            findings = parser.get_findings(testfile, Test())
            self.validate_locations(findings)
            self.assertEqual(8, len(findings))
            finding = findings[0]
            self.assertEqual("8873", finding.unique_id_from_tool)
            self.assertNotEqual("Info", finding.severity)  # it is a vulnerability so not 'Info'
            self.assertEqual("YouTube Embed <= 11.8.1 - Cross-Site Request Forgery (CSRF)", finding.title)
            self.assertEqual(datetime.datetime(2019, 7, 2, 19, 11, 16, tzinfo=datetime.UTC), finding.date)

    def test_parse_file_with_multiple_vuln_has_multiple_finding(self):
        with (get_unit_tests_scans_path("wpscan") / "wordpress_many_vuln.json").open(encoding="utf-8") as testfile:
            parser = WpscanParser()
            findings = parser.get_findings(testfile, Test())
            self.validate_locations(findings)
            self.assertEqual(8, len(findings))
            finding = findings[0]
            self.assertEqual("8873", finding.unique_id_from_tool)
            self.assertNotEqual("Info", finding.severity)  # it is a vulnerability so not 'Info'
            self.assertEqual("YouTube Embed <= 11.8.1 - Cross-Site Request Forgery (CSRF)", finding.title)
            self.assertEqual(datetime.datetime(2019, 7, 2, 19, 11, 16, tzinfo=datetime.UTC), finding.date)

    def test_parse_file_with_multiple_vuln(self):
        with (get_unit_tests_scans_path("wpscan") / "wpscan.json").open(encoding="utf-8") as testfile:
            parser = WpscanParser()
            findings = parser.get_findings(testfile, Test())
            self.validate_locations(findings)
            self.assertEqual(6, len(findings))

            with self.subTest(i=0):
                finding = findings[0]
                self.assertEqual("7391118e-eef5-4ff8-a8ea-f6b65f442c63", finding.unique_id_from_tool)
                self.assertNotEqual("Info", finding.severity)  # it is a vulnerability so not 'Info'
                self.assertEqual("Contact Form 7 < 5.3.2 - Unrestricted File Upload", finding.title)
                self.assertEqual(1, len(finding.unsaved_vulnerability_ids))
                self.assertEqual("CVE-2020-35489", finding.unsaved_vulnerability_ids[0])
                self.assertEqual(datetime.datetime(2021, 3, 17, 12, 21, 6, tzinfo=datetime.UTC), finding.date)
                self.assertEqual("", finding.get_scanner_confidence_text())  # data are => 100%

            with self.subTest(i=4):
                finding = findings[4]
                self.assertIsNone(finding.unique_id_from_tool)  # interesting findings are not vlunerability
                self.assertEqual("Info", finding.severity)  # it is not a vulnerability so severity should be 'Info'
                self.assertEqual("Interesting finding: WordPress readme found: http://example/readme.html", finding.title)
                self.assertEqual(datetime.datetime(2021, 3, 17, 12, 21, 6, tzinfo=datetime.UTC), finding.date)
                self.assertEqual("", finding.get_scanner_confidence_text())  # data are => "confidence": 100,

    def test_parse_file_with_multiple_vuln_in_version(self):
        with (get_unit_tests_scans_path("wpscan") / "wordpress_vuln_version.json").open(encoding="utf-8") as testfile:
            parser = WpscanParser()
            findings = parser.get_findings(testfile, Test())
            self.validate_locations(findings)
            self.assertEqual(11, len(findings))

            with self.subTest(i=2):
                finding = findings[2]
                self.assertEqual("d40374cf-ee95-40b7-9dd5-dbb160b877b1", finding.unique_id_from_tool)
                self.assertNotEqual("Info", finding.severity)  # it is a vulnerability so not 'Info'
                self.assertEqual("WordPress 2.8.1-4.7.2 - Control Characters in Redirect URL Validation", finding.title)
                self.assertEqual("fixed in : 4.6.4", finding.mitigation)
                self.assertEqual(True, finding.fix_available)
                self.assertEqual("", finding.get_scanner_confidence_text())  # data are => 100%

    def test_parse_file_with_vuln_in_themes(self):
        """The active theme, its parent and the enumerated themes are read; the active theme is also enumerated"""
        with (get_unit_tests_scans_path("wpscan") / "wordpress_vuln_themes.json").open(encoding="utf-8") as testfile:
            parser = WpscanParser()
            findings = parser.get_findings(testfile, Test())
            self.validate_locations(findings)
            self.assertEqual(3, len(findings))

            with self.subTest("active theme, also listed in the enumerated themes"):
                finding = findings[0]
                self.assertEqual("Example Child < 1.3 - Reflected Cross-Site Scripting", finding.title)
                self.assertEqual("11111111-1111-4111-8111-111111111111", finding.unique_id_from_tool)
                self.assertEqual("Medium", finding.severity)
                self.assertEqual("example-child", finding.component_name)
                self.assertEqual("1.2", finding.component_version)
                self.assertIn("**Theme:** `example-child`", finding.description)
                self.assertIn("**Location:** `http://example.com/wp-content/themes/example-child/`", finding.description)
                self.assertEqual("fixed in : 1.3", finding.mitigation)
                self.assertEqual(["CVE-2024-0001"], finding.unsaved_vulnerability_ids)
                self.assertEqual(3, finding.scanner_confidence)
                self.assertEqual(1, finding.nb_occurences)

            with self.subTest("parent theme"):
                finding = findings[1]
                self.assertEqual("Example Parent < 2.1 - Unauthenticated SQL Injection", finding.title)
                self.assertEqual("example-parent", finding.component_name)
                self.assertEqual("2.0", finding.component_version)

            with self.subTest("enumerated theme without a detected version or a fix"):
                finding = findings[2]
                self.assertEqual("Example Other - Arbitrary File Upload", finding.title)
                self.assertEqual("example-other", finding.component_name)
                self.assertIsNone(finding.component_version)
                self.assertFalse(finding.fix_available)

    def test_parse_file_issue5774(self):
        with (get_unit_tests_scans_path("wpscan") / "issue5774.json").open(encoding="utf-8") as testfile:
            parser = WpscanParser()
            findings = parser.get_findings(testfile, Test())
            self.validate_locations(findings)
            self.assertEqual(59, len(findings))
            with self.subTest(i=0):
                finding = findings[0]
                self.assertEqual("16353d45-75d1-4820-b93f-daad90c322a8", finding.unique_id_from_tool)
                self.assertNotEqual("Info", finding.severity)
                self.assertEqual("All in One SEO Pack <= 2.9.1.1 - Authenticated Stored Cross-Site Scripting (XSS)", finding.title)
                self.assertEqual("fixed in : 2.10", finding.mitigation)
                self.assertEqual(True, finding.fix_available)
                self.assertEqual(7, finding.scanner_confidence)
                self.assertEqual("Tentative", finding.get_scanner_confidence_text())  # data are at 30%
            with self.subTest(i=19):
                finding = findings[19]
                self.assertEqual("WordPress 3.7-4.9.1 - MediaElement Cross-Site Scripting (XSS)", finding.title)
                self.assertEqual(2, len(finding.unsaved_vulnerability_ids))
                self.assertEqual("CVE-2018-5776", finding.unsaved_vulnerability_ids[0])
                self.assertEqual("CVE-2016-9263", finding.unsaved_vulnerability_ids[1])
            with self.subTest(i=30):
                finding = findings[0]
                self.assertEqual("16353d45-75d1-4820-b93f-daad90c322a8", finding.unique_id_from_tool)
                self.assertNotEqual("Info", finding.severity)
                self.assertEqual("All in One SEO Pack <= 2.9.1.1 - Authenticated Stored Cross-Site Scripting (XSS)", finding.title)
                self.assertEqual("fixed in : 2.10", finding.mitigation)
                self.assertEqual(True, finding.fix_available)
                self.assertEqual("Tentative", finding.get_scanner_confidence_text())  # data are at 30%

            with self.subTest(i=50):
                finding = findings[50]
                self.assertEqual("6a3ec618-c79e-4b9c-9020-86b157458ac5", finding.unique_id_from_tool)
                self.assertNotEqual("Info", finding.severity)
                self.assertEqual("WordPress 4.7-5.7 - Authenticated Password Protected Pages Exposure", finding.title)
                self.assertEqual("fixed in : 4.7.20", finding.mitigation)
                self.assertEqual(0, finding.scanner_confidence)
                finding.scanner_confidence = 1
                self.assertEqual("Certain", finding.get_scanner_confidence_text())  # data are => 100%

    def test_confidence(self):
        parser = WpscanParser()
        self.assertEqual(0, parser._get_scanner_confidence(100))
        self.assertEqual(5, parser._get_scanner_confidence(50))
        self.assertEqual(7, parser._get_scanner_confidence(30))
        self.assertEqual(10, parser._get_scanner_confidence(0))
