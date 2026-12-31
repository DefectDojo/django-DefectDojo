import io
import time

from openpyxl import Workbook

from dojo.models import Test
from dojo.tools.dsop.parser import DsopParser
from unittests.dojo_test_case import DojoTestCase, get_unit_tests_scans_path


class TestDsopParser(DojoTestCase):
    def test_zero_findings(self):
        with (get_unit_tests_scans_path("dsop") / "zero_vuln.xlsx").open("rb") as testfile:
            parser = DsopParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(len(findings), 0)

    def test_many_findings(self):
        with (get_unit_tests_scans_path("dsop") / "many_vuln.xlsx").open("rb") as testfile:
            parser = DsopParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(len(findings), 4)
            finding = findings[0]
            self.assertEqual("Low", finding.severity)
            self.assertEqual(1, len(finding.unsaved_vulnerability_ids))
            self.assertEqual("CVE-2019-15587", finding.unsaved_vulnerability_ids[0])

    def oval_report(self, title):
        book = Workbook()
        book.active.title = "OpenSCAP - DISA Compliance"
        for name in ("Twistlock Vulnerability Results", "Anchore CVE Results", "Anchore Compliance Results"):
            book.create_sheet(name)
        sheet = book.create_sheet("OpenSCAP - OVAL Results")
        sheet.append(["id", "result", "title", "ref"])
        for _ in range(4):
            sheet.append(["oval:1", "true", title, "CVE-2026-0001"])
        report = io.BytesIO()
        book.save(report)
        report.seek(0)
        return report

    def test_long_oval_title_parses_in_linear_time(self):
        report = self.oval_report("(" * 32000)
        start = time.perf_counter()
        findings = DsopParser().get_findings(report, Test())
        self.assertLess(time.perf_counter() - start, 1)
        self.assertEqual(4, len(findings))

    def test_oval_title_severity(self):
        for title, severity in (
            ("RHSA-1: update (Important)", "High"),
            ("(x\nupdate (Moderate)", "Medium"),
            ("update (a) (b)", "a) (b"),
            ("update", "Info"),
            ("update (Important", "Info"),
        ):
            with self.subTest(title=title):
                self.assertEqual(severity, DsopParser().get_findings(self.oval_report(title), Test())[0].severity)
