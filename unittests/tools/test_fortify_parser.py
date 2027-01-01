
from dojo.models import Test
from dojo.tools.fortify.parser import FortifyParser, FortifyParserV2
from unittests.dojo_test_case import DojoTestCase, get_unit_tests_scans_path


class TestFortifyParser(DojoTestCase):
    def test_fortify_many_findings(self):
        with (get_unit_tests_scans_path("fortify") / "fortify_many_findings.xml").open(encoding="utf-8") as testfile:
            parser = FortifyParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(324, len(findings))
            self.validate_locations(findings)
            with self.subTest(i=0):
                finding = findings[0]
                self.assertEqual("Poor Logging Practice: Use of a System Output Stream - XXE.java: 81", finding.title)
                self.assertEqual("Low", finding.severity)
                self.assertEqual("src/main/java/org/joychou/controller/XXE.java", finding.file_path)
                self.assertEqual(81, finding.line)

    def test_fortify_few_findings(self):
        with (get_unit_tests_scans_path("fortify") / "fortify_few_findings.xml").open(encoding="utf-8") as testfile:
            parser = FortifyParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(2, len(findings))
            self.validate_locations(findings)
            with self.subTest(i=0):
                finding = findings[0]
                self.assertEqual("Privilege Management: Unnecessary Permission - AndroidManifest.xml: 11", finding.title)
                self.assertEqual("High", finding.severity)
                self.assertEqual("app/build/intermediates/bundle_manifest/developDebug/processDevelopDebugManifest/bundle-manifest/AndroidManifest.xml", finding.file_path)
            with self.subTest(i=1):
                self.assertEqual(11, finding.line)
                self.assertEqual("53C25D2FC6950554F16D3CEF9E41EF6F", finding.unique_id_from_tool)

    def test_fortify_few_findings_count_chart(self):
        with (get_unit_tests_scans_path("fortify") / "fortify_few_findings_count_chart.xml").open(encoding="utf-8") as testfile:
            parser = FortifyParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(3, len(findings))
            self.validate_locations(findings)
            with self.subTest(i=0):
                finding = findings[0]
                self.assertEqual("Privilege Management: Unnecessary Permission - AndroidManifest.xml: 11", finding.title)
                self.assertEqual("High", finding.severity)
                self.assertEqual("app/build/intermediates/bundle_manifest/developDebug/processDevelopDebugManifest/bundle-manifest/AndroidManifest.xml", finding.file_path)
                self.assertEqual(11, finding.line)
                self.assertEqual("53C25D2FC6950554F16D3CEF9E41EF6F", finding.unique_id_from_tool)

    def test_fortify_same_file_name_in_different_folders(self):
        with (get_unit_tests_scans_path("fortify") / "fortify_same_file_name.xml").open(encoding="utf-8") as testfile:
            parser = FortifyParser()
            findings = parser.get_findings(testfile, Test())
            self.validate_locations(findings)
            self.assertEqual(
                [
                    ("Cross-Site Scripting: Reflected - index.jsp: 12", "src/main/webapp/admin/index.jsp"),
                    ("Cross-Site Scripting: Reflected - index.jsp: 12", "src/main/webapp/shop/index.jsp"),
                ],
                [(finding.title, finding.file_path) for finding in findings],
            )

    def test_fortify_issue6260(self):
        with (get_unit_tests_scans_path("fortify") / "issue6260.xml").open(encoding="utf-8") as testfile:
            parser = FortifyParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(16, len(findings))
            self.validate_locations(findings)
            with self.subTest(i=0):
                finding = findings[0]
                self.assertEqual("Command Injection - command.java: 40", finding.title)
                self.assertEqual("Low", finding.severity)
                self.assertEqual("src/main/java/command.java", finding.file_path)
                self.assertEqual(40, finding.line)
                self.assertEqual("7A2F1C728BDDBB17C7CB31CEDF5D8F85", finding.unique_id_from_tool)

    def test_fortify_issue6082(self):
        with (get_unit_tests_scans_path("fortify") / "issue6082.xml").open(encoding="utf-8") as testfile:
            parser = FortifyParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(2, len(findings))
            self.validate_locations(findings)
            with self.subTest(i=0):
                finding = findings[0]
                self.assertEqual("Privacy Violation: Autocomplete - login.html: 19", finding.title)
                self.assertEqual("High", finding.severity)
                self.assertEqual("login.html", finding.file_path)
                self.assertEqual(19, finding.line)
                self.assertEqual("F46C9EF7203D77D83D3486BCDC78565F", finding.unique_id_from_tool)
            with self.subTest(i=1):
                finding = findings[1]
                self.assertEqual("Unreleased Resource: Database - MyContextListener.java: 28", finding.title)
                self.assertEqual("High", finding.severity)
                self.assertEqual("src/adrui/MyContextListener.java", finding.file_path)
                self.assertEqual(28, finding.line)
                self.assertEqual("B5B15F27E10F4D7799BD0ED1E6D34C5D", finding.unique_id_from_tool)

    def test_fortify_many_fdr_findings(self):
        with (get_unit_tests_scans_path("fortify") / "many_findings.fpr").open(encoding="utf-8") as testfile:
            parser = FortifyParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(61, len(findings))
            self.validate_locations(findings)
            # for i in range(len(findings)):
            #     print(f"{i}: {findings[i]}: {findings[i].severity}")

            with self.subTest(i=0):
                finding = findings[0]
                self.assertEqual("Cross-Site Request Forgery - category.html: 219 (114E5A67-3446-4DD5-B578-D0E6FDBB304E)", finding.title)
                self.assertEqual("Low", finding.severity)
                self.assertEqual("1B87289954501EF8FD3861819DD98C27", finding.unique_id_from_tool)
                self.assertEqual("public/category.html", finding.file_path)
                self.assertEqual(219, finding.line)
                self.assertEqual(352, finding.cwe)
            with self.subTest(i=1):
                finding = findings[50]
                self.assertEqual("Insecure Transport - footer.html: 104 (C72A3E77-8324-4FF9-B958-74FCDDF39D17)", finding.title)
                self.assertEqual("Medium", finding.severity)
                self.assertEqual("D739B2E51B127BDFA4FE07B5A7662A45", finding.unique_id_from_tool)
                self.assertEqual("public/footer.html", finding.file_path)
                self.assertEqual(104, finding.line)
                self.assertEqual(297, finding.cwe)

    def test_fortify_hello_world_fpr_findings(self):
        with (get_unit_tests_scans_path("fortify") / "hello_world.fpr").open(encoding="utf-8") as testfile:
            parser = FortifyParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(4, len(findings))
            self.validate_locations(findings)
            # for i in range(len(findings)):
            #     print(f"{i}: {findings[i]}: {findings[i].severity}")

            with self.subTest(i=0):
                finding = findings[0]
                self.assertEqual("Password Management - HelloWorld.java: 5 (720E3A66-55AC-4D2D-8DB9-DC30E120A52F)", finding.title)
                self.assertEqual("Low", finding.severity)
                self.assertEqual("A5338E223E737FF81F8A806C50A05969", finding.unique_id_from_tool)
                self.assertEqual("src/main/java/hello/HelloWorld.java", finding.file_path)
                self.assertEqual(5, finding.line)
                self.assertEqual(615, finding.cwe)
            with self.subTest(i=1):
                finding = findings[1]
                self.assertEqual("Password Management - HelloWorld.java: 13 (9C5BD1B5-C296-48d4-B5F5-5D2958661BC4)", finding.title)
                self.assertEqual("High", finding.severity)
                self.assertEqual("D3166922519EDD92D132761602EB71B4", finding.unique_id_from_tool)
                self.assertEqual("src/main/java/hello/HelloWorld.java", finding.file_path)
                self.assertEqual(13, finding.line)
                # altcategoryCWE lists two ids ("CWE ID 259,CWE ID 798"); we keep the first
                self.assertEqual(259, finding.cwe)

    def test_fortify_webinspect_4_2_many_findings(self):
        with (get_unit_tests_scans_path("fortify") / "webinspect_4_2_many_findings.xml").open(encoding="utf-8") as testfile:
            parser = FortifyParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(15, len(findings))
            self.validate_locations(findings)
            with self.subTest(i=0):
                finding = findings[0]
                self.assertEqual("Cookie Security: Cookie not Sent Over SSL", finding.title)
                self.assertEqual("Medium", finding.severity)

    def test_fortify_fpr_suppressed_finding(self):
        with (get_unit_tests_scans_path("fortify") / "fortify_suppressed_with_comments.fpr").open(encoding="utf-8") as testfile:
            parser = FortifyParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(4, len(findings))
            self.validate_locations(findings)
            # for i in range(len(findings)):
            #     print(f"{i}: {findings[i]}: {findings[i].active}")

            with self.subTest(i=0):
                finding = findings[0]
                self.assertEqual("Password Management - HelloWorld.java: 5 (720E3A66-55AC-4D2D-8DB9-DC30E120A52F)", finding.title)
                self.assertEqual("A5338E223E737FF81F8A806C50A05969", finding.unique_id_from_tool)
                self.assertTrue(finding.active)
                self.assertFalse(finding.false_p)
                self.assertEqual("", finding.impact)
            with self.subTest(i=1):
                # Present in audit.xml without suppressed="true" (audited but not suppressed).
                # Regression guard: previously compute_status used `in related_data.suppressed`,
                # which flipped every audited finding to false_p and closed the whole test on
                # reimport.
                finding = findings[1]
                self.assertEqual("D3166922519EDD92D132761602EB71B4", finding.unique_id_from_tool)
                self.assertTrue(finding.active)
                self.assertFalse(finding.false_p)
            with self.subTest(i=2):
                finding = findings[2]
                self.assertEqual("Build Misconfiguration - pom.xml: 1 (FF57412F-DD28-44DE-8F4F-0AD39620768C)", finding.title)
                self.assertEqual("87E3EC5CC8154C006783CC461A6DDEEB", finding.unique_id_from_tool)
                self.assertFalse(finding.active)
                self.assertTrue(finding.false_p)
                self.assertEqual("Threaded Comments:\n2025-03-10T20:52:28.964+05:30 - (testuser): Not an issue. Handled in server config to refer to internal Artifactory\n", finding.impact)

    def test_fortify_hello_world_fpr_rule_without_metainfo(self):
        with (get_unit_tests_scans_path("fortify") / "hello_world_no_metainfo.fpr").open(encoding="utf-8") as testfile:
            parser = FortifyParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(4, len(findings))
            self.validate_locations(findings)
            # for i in range(len(findings)):
            #     print(f"{i}: {findings[i]}: {findings[i].severity}")

            with self.subTest(i=0):
                finding = findings[0]
                self.assertEqual("Password Management - HelloWorld.java: 5 (720E3A66-55AC-4D2D-8DB9-DC30E120A52F)", finding.title)
                # Info as rule has no metainfo/impact
                self.assertEqual("Info", finding.severity)
                self.assertEqual("A5338E223E737FF81F8A806C50A05969", finding.unique_id_from_tool)
                self.assertEqual("src/main/java/hello/HelloWorld.java", finding.file_path)
                self.assertEqual(5, finding.line)
                # No rule/metainfo for this finding, so no CWE can be resolved
                # and the finding keeps the model default of 0
                self.assertEqual(0, finding.cwe)
            with self.subTest(i=1):
                finding = findings[1]
                self.assertEqual("Password Management - HelloWorld.java: 13 (9C5BD1B5-C296-48d4-B5F5-5D2958661BC4)", finding.title)
                self.assertEqual("High", finding.severity)
                self.assertEqual("D3166922519EDD92D132761602EB71B4", finding.unique_id_from_tool)
                self.assertEqual("src/main/java/hello/HelloWorld.java", finding.file_path)
                self.assertEqual(13, finding.line)
                self.assertEqual(259, finding.cwe)


class TestFortifyV2Parser(DojoTestCase):

    """
    Regression: the v1 FPR parser stores the snippet context StartLine (Fortify's
    reported line minus up to 3 context lines) instead of the reported SourceLocation
    line, which breaks file_path + line deduplication against other tools. The
    "Fortify Scan v2" scan type stores the reported line; v1 is intentionally left
    unchanged so existing hashcodes are unaffected.
    """

    def test_fortify_v2_scan_type(self):
        self.assertEqual(["Fortify Scan v2"], FortifyParserV2().get_scan_types())

    def test_fortify_v2_fpr_uses_true_source_location_line(self):
        with (get_unit_tests_scans_path("fortify") / "many_findings.fpr").open(encoding="utf-8") as testfile:
            parser = FortifyParserV2()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(61, len(findings))
            self.validate_locations(findings)
            finding = findings[0]
            # control: the description records Fortify's reported line verbatim
            self.assertIn("**SourceLocationLine:** 222", finding.description)
            # the stored line must match the reported line, not the snippet start (219)
            self.assertEqual(
                222, finding.line,
                msg=f"expected line=222 (SourceLocationLine), stored line={finding.line}",
            )
            self.assertEqual("Cross-Site Request Forgery - category.html: 222 (114E5A67-3446-4DD5-B578-D0E6FDBB304E)", finding.title)

    def test_fortify_v2_fpr_clamped_snippet(self):
        with (get_unit_tests_scans_path("fortify") / "hello_world.fpr").open(encoding="utf-8") as testfile:
            parser = FortifyParserV2()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(4, len(findings))
            with self.subTest(i=0):
                finding = findings[0]
                self.assertIn("**SourceLocationLine:** 8", finding.description)
                self.assertEqual(
                    8, finding.line,
                    msg=f"expected line=8 (SourceLocationLine), stored line={finding.line}",
                )
            with self.subTest(i=2):
                # near the top of a file the snippet start clamps to 1, so the v1
                # offset is not even constant: reported line 3, snippet start 1
                finding = findings[2]
                self.assertIn("**SourceLocationLine:** 3", finding.description)
                self.assertEqual(
                    3, finding.line,
                    msg=f"expected line=3 (SourceLocationLine), stored line={finding.line}",
                )

    def test_fortify_v2_xml_unchanged_from_v1(self):
        # the XML report path already uses the reported line in v1; v2 must match
        with (get_unit_tests_scans_path("fortify") / "fortify_many_findings.xml").open(encoding="utf-8") as testfile:
            parser = FortifyParserV2()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(324, len(findings))
            finding = findings[0]
            self.assertEqual("src/main/java/org/joychou/controller/XXE.java", finding.file_path)
            self.assertEqual(81, finding.line)
