import io
import json

from dojo.models import Engagement, Finding, Product, Test
from dojo.tools.mobsf.parser import MobSFParser
from unittests.dojo_test_case import DojoTestCase, get_unit_tests_scans_path


class TestMobSFParser(DojoTestCase):

    def test_parse_file(self):
        test = Test()
        engagement = Engagement()
        engagement.product = Product()
        test.engagement = engagement
        testfile = (get_unit_tests_scans_path("mobsf") / "report1.json").open(encoding="utf-8")
        parser = MobSFParser()
        findings = parser.get_findings(testfile, test)
        testfile.close()
        self.assertEqual(73, len(findings))
        item = findings[0]
        self.assertEqual("android.permission.WRITE_EXTERNAL_STORAGE", item.title)
        self.assertEqual("High", item.severity)
        item = findings[2]
        self.assertEqual("android.permission.INTERNET", item.title)
        self.assertEqual("Info", item.severity)
        item = findings[3]
        self.assertEqual("Debug Enabled For App<br>[android:debuggable=true]", item.title)
        self.assertEqual("High", item.severity)
        item = findings[15]
        self.assertEqual("This shared object does not have RELRO enabled", item.title)
        self.assertEqual("High", item.severity)
        self.assertEqual("lib/armeabi-v7a/libdivajni.so", item.file_path)
        self.assertEqual(1, item.nb_occurences)
        item = findings[22]
        self.assertEqual("This shared object does not have a stack canary value added to the stack", item.title)
        self.assertEqual("High", item.severity)
        self.assertEqual(1, item.nb_occurences)

    def test_parse_file2(self):
        test = Test()
        engagement = Engagement()
        engagement.product = Product()
        test.engagement = engagement
        testfile = (get_unit_tests_scans_path("mobsf") / "report2.json").open(encoding="utf-8")
        parser = MobSFParser()
        findings = parser.get_findings(testfile, test)
        testfile.close()
        self.assertEqual(1022, len(findings))
        item = findings[1]
        self.assertEqual("Potential API Key found", item.title)
        self.assertEqual("Info", item.severity)

    def test_parse_file_3_1_9_android(self):
        test = Test()
        engagement = Engagement()
        engagement.product = Product()
        test.engagement = engagement
        testfile = (get_unit_tests_scans_path("mobsf") / "android.json").open(encoding="utf-8")
        parser = MobSFParser()
        findings = parser.get_findings(testfile, test)
        testfile.close()
        item = findings[1]
        self.assertEqual("android.permission.ACCESS_GPS", item.title)
        self.assertEqual("High", item.severity)
        item = findings[4]
        self.assertEqual("android.permission.ACCESS_LOCATION", item.title)
        self.assertEqual("High", item.severity)
        item = findings[7]
        self.assertEqual("android.permission.READ_PHONE_STATE", item.title)
        self.assertEqual("High", item.severity)
        item = findings[77]
        self.assertEqual("HTTPS Connection", item.title)
        self.assertEqual("Info", item.severity)
        self.assertEqual(1, item.nb_occurences)

    def test_parse_file_3_1_9_ios(self):
        test = Test()
        engagement = Engagement()
        engagement.product = Product()
        test.engagement = engagement
        testfile = (get_unit_tests_scans_path("mobsf") / "ios.json").open(encoding="utf-8")
        parser = MobSFParser()
        findings = parser.get_findings(testfile, test)
        testfile.close()
        self.assertEqual(11, len(findings))
        item = findings[2]
        self.assertEqual("NSLocationAlwaysUsageDescription", item.title)
        self.assertEqual("High", item.severity)
        item = findings[3]
        self.assertEqual("NSLocationWhenInUseUsageDescription", item.title)
        self.assertEqual("High", item.severity)
        item = findings[10]
        self.assertEqual("App is compiled with Automatic Reference Counting (ARC) flag. ARC is a compiler feature that provides automatic memory management of Objective-C objects and is an exploit mitigation mechanism against memory corruption vulnerabilities.", item.title)
        self.assertEqual("Info", item.severity)
        self.assertEqual(1, item.nb_occurences)

    def test_parse_file_mobsf_3_7_9(self):
        test = Test()
        engagement = Engagement()
        engagement.product = Product()
        test.engagement = engagement
        testfile = (get_unit_tests_scans_path("mobsf") / "mobsf_3_7_9.json").open(encoding="utf-8")
        parser = MobSFParser()
        findings = parser.get_findings(testfile, test)
        testfile.close()
        self.assertEqual(2, len(findings))
        self.assertEqual(findings[0].title, "The binary may contain the following insecure API(s) _memcpy\n, _strlen\n")
        self.assertEqual(findings[1].title, "The binary may use _malloc\n function instead of calloc")
        self.assertEqual(findings[0].severity, "High")
        self.assertEqual(findings[1].severity, "High")

    def test_parse_issue_9132(self):
        test = Test()
        engagement = Engagement()
        engagement.product = Product()
        test.engagement = engagement
        testfile = (get_unit_tests_scans_path("mobsf") / "issue_9132.json").open(encoding="utf-8")
        parser = MobSFParser()
        findings = parser.get_findings(testfile, test)
        testfile.close()
        self.assertEqual(37, len(findings))

    def test_parse_allsafe(self):
        test = Test()
        engagement = Engagement()
        engagement.product = Product()
        test.engagement = engagement
        testfile = (get_unit_tests_scans_path("mobsf") / "allsafe.json").open(encoding="utf-8")
        parser = MobSFParser()
        findings = parser.get_findings(testfile, test)
        testfile.close()
        self.assertEqual(93, len(findings))

    def test_parse_damnvulnrablebank(self):
        test = Test()
        engagement = Engagement()
        engagement.product = Product()
        test.engagement = engagement
        testfile = (get_unit_tests_scans_path("mobsf") / "damnvulnrablebank.json").open(encoding="utf-8")
        parser = MobSFParser()
        findings = parser.get_findings(testfile, test)
        testfile.close()
        self.assertEqual(80, len(findings))

    def test_parse_no_findings(self):
        with (get_unit_tests_scans_path("mobsf") / "no_findings.json").open(encoding="utf-8") as testfile:
            parser = MobSFParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(0, len(findings))

    def test_parse_many_findings(self):
        with (get_unit_tests_scans_path("mobsf") / "many_findings.json").open(encoding="utf-8") as testfile:
            parser = MobSFParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(8, len(findings))

            with self.subTest(i=0):
                finding = findings[0]
                self.assertEqual("android_certificate_transparency", finding.title)
                self.assertEqual("Low", finding.severity)
                self.assertEqual(1, finding.nb_occurences)
                self.assertIsNotNone(finding.description)
                self.assertEqual(295, finding.cwe)
                self.assertIsNotNone(finding.references)

            with self.subTest(i=1):
                finding = findings[1]
                self.assertEqual("android_kotlin_hardcoded", finding.title)
                self.assertEqual("Medium", finding.severity)
                self.assertEqual(1, finding.nb_occurences)
                self.assertIsNotNone(finding.description)
                self.assertEqual(798, finding.cwe)
                self.assertIsNotNone(finding.references)
                self.assertEqual("app/src/main/java/com/routes/domain/analytics/event/Signatures.kt", finding.file_path)
                self.assertEqual(10, finding.line)

            with self.subTest(i=2):
                finding = findings[2]
                self.assertEqual("android_kotlin_hardcoded", finding.title)
                self.assertEqual("Medium", finding.severity)
                self.assertEqual(1, finding.nb_occurences)
                self.assertIsNotNone(finding.description)
                self.assertEqual(798, finding.cwe)
                self.assertIsNotNone(finding.references)
                self.assertEqual("app/src/main/java/com/routes/domain/analytics/event/Signatures2.kt", finding.file_path)
                self.assertEqual(20, finding.line)

            with self.subTest(i=3):
                finding = findings[3]
                self.assertEqual("android_prevent_screenshot", finding.title)
                self.assertEqual("Low", finding.severity)
                self.assertEqual(1, finding.nb_occurences)
                self.assertIsNotNone(finding.description)
                self.assertEqual(200, finding.cwe)
                self.assertIsNotNone(finding.references)

            with self.subTest(i=4):
                finding = findings[4]
                self.assertEqual("android_root_detection", finding.title)
                self.assertEqual("Low", finding.severity)
                self.assertEqual(1, finding.nb_occurences)
                self.assertIsNotNone(finding.description)
                self.assertEqual(919, finding.cwe)
                self.assertIsNotNone(finding.references)

            with self.subTest(i=5):
                finding = findings[5]
                self.assertEqual("android_safetynet", finding.title)
                self.assertEqual("Low", finding.severity)
                self.assertEqual(1, finding.nb_occurences)
                self.assertIsNotNone(finding.description)
                self.assertEqual(353, finding.cwe)
                self.assertIsNotNone(finding.references)

            with self.subTest(i=6):
                finding = findings[6]
                self.assertEqual("android_ssl_pinning", finding.title)
                self.assertEqual("Low", finding.severity)
                self.assertEqual(1, finding.nb_occurences)
                self.assertIsNotNone(finding.description)
                self.assertEqual(295, finding.cwe)
                self.assertIsNotNone(finding.references)

            with self.subTest(i=7):
                finding = findings[7]
                self.assertEqual("android_tapjacking", finding.title)
                self.assertEqual("Low", finding.severity)
                self.assertEqual(1, finding.nb_occurences)
                self.assertIsNotNone(finding.description)
                self.assertEqual(200, finding.cwe)
                self.assertIsNotNone(finding.references)

    def test_parse_many_findings_cwe_lower(self):
        with (get_unit_tests_scans_path("mobsf") / "many_findings_cwe_lower.json").open(encoding="utf-8") as testfile:
            parser = MobSFParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(7, len(findings))

            with self.subTest(i=0):
                finding = findings[0]
                self.assertEqual("android_certificate_transparency", finding.title)
                self.assertEqual("Low", finding.severity)
                self.assertEqual(1, finding.nb_occurences)
                self.assertIsNotNone(finding.description)
                self.assertEqual(295, finding.cwe)
                self.assertIsNotNone(finding.references)

            with self.subTest(i=1):
                finding = findings[1]
                self.assertEqual("android_kotlin_hardcoded", finding.title)
                self.assertEqual("Medium", finding.severity)
                self.assertEqual(1, finding.nb_occurences)
                self.assertIsNotNone(finding.description)
                self.assertEqual(798, finding.cwe)
                self.assertIsNotNone(finding.references)
                self.assertEqual("app/src/main/java/com/routes/domain/analytics/event/Signatures.kt", finding.file_path)
                self.assertEqual(10, finding.line)

            with self.subTest(i=2):
                finding = findings[2]
                self.assertEqual("android_prevent_screenshot", finding.title)
                self.assertEqual("Low", finding.severity)
                self.assertEqual(1, finding.nb_occurences)
                self.assertIsNotNone(finding.description)
                self.assertEqual(200, finding.cwe)
                self.assertIsNotNone(finding.references)

            with self.subTest(i=3):
                finding = findings[3]
                self.assertEqual("android_root_detection", finding.title)
                self.assertEqual("Low", finding.severity)
                self.assertEqual(1, finding.nb_occurences)
                self.assertIsNotNone(finding.description)
                self.assertEqual(919, finding.cwe)
                self.assertIsNotNone(finding.references)

            with self.subTest(i=4):
                finding = findings[4]
                self.assertEqual("android_safetynet", finding.title)
                self.assertEqual("Low", finding.severity)
                self.assertEqual(1, finding.nb_occurences)
                self.assertIsNotNone(finding.description)
                self.assertEqual(353, finding.cwe)
                self.assertIsNotNone(finding.references)

            with self.subTest(i=5):
                finding = findings[5]
                self.assertEqual("android_ssl_pinning", finding.title)
                self.assertEqual("Low", finding.severity)
                self.assertEqual(1, finding.nb_occurences)
                self.assertIsNotNone(finding.description)
                self.assertEqual(295, finding.cwe)
                self.assertIsNotNone(finding.references)

            with self.subTest(i=6):
                finding = findings[6]
                self.assertEqual("android_tapjacking", finding.title)
                self.assertEqual("Low", finding.severity)
                self.assertEqual(1, finding.nb_occurences)
                self.assertIsNotNone(finding.description)
                self.assertEqual(200, finding.cwe)
                self.assertIsNotNone(finding.references)

    def test_parse_api_report_urls_and_empty_manifest_findings(self):
        payload = (
            '{"name": "sample.apk", "urls": [{"urls": ["https://a.example", "https://b.example"]}], '
            '"manifest_analysis": {"manifest_findings": [], "manifest_summary": {"high": 0}}}'
        )
        test = Test()
        findings = MobSFParser().get_findings(io.StringIO(payload), test)
        self.assertEqual(0, len(findings))
        self.assertIn("https://a.example", test.description)
        self.assertIn("https://b.example", test.description)

    def test_parse_api_report_manifest_analysis_list_and_severity_clamping(self):
        payload = (
            '{"manifest_analysis": ['
            '{"title": "Legacy manifest finding", "stat": "secure", "desc": "desc", "name": "comp"},'
            '{"title": "Warning manifest finding", "stat": "warning", "desc": "desc", "name": "comp2"},'
            '{"title": "Vuln manifest finding", "stat": "vulnerability", "desc": "desc", "name": "comp3"}'
            ']}'
        )
        findings = MobSFParser().get_findings(io.StringIO(payload), Test())
        self.assertEqual(3, len(findings))
        self.assertEqual("Info", findings[0].severity)
        self.assertEqual("Low", findings[1].severity)
        self.assertEqual("Medium", findings[2].severity)
        for finding in findings:
            self.assertIn(finding.severity, Finding.SEVERITIES)

    def test_manifest_non_string_severity_defaults_to_info(self):
        for rating in (None, 1):
            legacy = [{"title": "Legacy", "stat": rating, "desc": "desc", "name": "comp"}]
            current = {"manifest_findings": [{"title": "Current", "severity": rating, "description": "desc", "name": "comp"}]}
            for manifest in (legacy, current):
                with self.subTest(manifest=manifest):
                    payload = json.dumps({"manifest_analysis": manifest})
                    findings = MobSFParser().get_findings(io.StringIO(payload), Test())
                    self.assertEqual(1, len(findings))
                    self.assertEqual("Info", findings[0].severity)

    def test_parse_mobsfscan_missing_optional_metadata(self):
        payload = (
            '{"results": {"custom_rule": {"metadata": {"description": "d", "severity": "ERROR"}}}}'
        )
        findings = MobSFParser().get_findings(io.StringIO(payload), Test())
        self.assertEqual(1, len(findings))
        self.assertEqual("custom_rule", findings[0].title)
        self.assertEqual("High", findings[0].severity)
        self.assertIsNone(findings[0].cwe)
