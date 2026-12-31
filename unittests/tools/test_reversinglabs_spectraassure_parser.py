# ruff: noqa: RUF100
# ruff: noqa: I001
from django.conf import settings
from django.test import override_settings
from django.utils import timezone

from dojo.importers.default_importer import DefaultImporter
from dojo.importers.default_reimporter import DefaultReImporter
from dojo.models import (
    Development_Environment,
    Engagement,
    Finding,
    Product,
    Product_Type,
    System_Settings,
    Test,
    User,
)
from dojo.tools.reversinglabs_spectraassure.parser import ReversinglabsSpectraassureParser
from unittests.dojo_test_case import DojoTestCase, get_unit_tests_scans_path

"""
run with:

./run-unittest.sh --test-case
    unittests.tools.test_reversinglabs_spectraassure_parser.TestReversingLabsSpectraAssureParser

FD13-FullUSb.zip: finds no vulnerabilities
putty_win_x64-0.80.exe: finds only one vulnerability
HxDSetup_2.5.0.exe: has multiple components with the same name but different sha256 (different languages)

"""

_WHERE = "reversinglabs_spectraassure"

_FILES = [
    "FD13-FullUSB.zip-report.rl.json",  # No Vulnerabilities
    "putty_win_x64-0.80.exe-report.rl.json",  # One vulnerability
    "HxDSetup_2.5.0.exe-report.rl.json",  # Multiple with identical component name but different sha256
]


# mypy gives:  error: Class cannot subclass "DojoTestCase" (has type "Any")  [misc]
class TestReversingLabsSpectraAssureParser(DojoTestCase):  # type: ignore[misc]
    def common_checks(self, finding: Finding) -> None:
        self.assertLessEqual(len(finding.title), 250)
        self.assertIn(finding.severity, Finding.SEVERITIES)
        if finding.cwe:
            self.assertIsInstance(finding.cwe, int)
        self.assertEqual(True, finding.static_finding)  # by specification
        self.assertEqual(False, finding.dynamic_finding)  # by specification

    def test_parse_file_with_no_vuln(self) -> None:
        with (get_unit_tests_scans_path(_WHERE) / "FD13-FullUSB.zip-report.rl.json").open(encoding="utf-8") as testfile:
            parser = ReversinglabsSpectraassureParser()
            findings = parser.get_findings(
                testfile,
                Test(),
            )
            self.assertEqual(0, len(findings))
            for finding in findings:
                self.common_checks(finding)
                self.assertEqual(1, len(finding.unsaved_vulnerability_ids))

    def test_parse_file_with_one_vuln(self) -> None:
        with (get_unit_tests_scans_path(_WHERE) / "putty_win_x64-0.80.exe-report.rl.json").open(
            encoding="utf-8",
        ) as testfile:
            parser = ReversinglabsSpectraassureParser()
            findings = parser.get_findings(
                testfile,
                Test(),
            )
            self.assertEqual(1, len(findings))
            for finding in findings:
                self.common_checks(finding)
                self.assertEqual(1, len(finding.unsaved_vulnerability_ids))

    def test_parse_file_with_many_vulns(self) -> None:
        with (get_unit_tests_scans_path(_WHERE) / "HxDSetup_2.5.0.exe-report.rl.json").open(
            encoding="utf-8",
        ) as testfile:
            parser = ReversinglabsSpectraassureParser()
            findings = parser.get_findings(
                testfile,
                Test(),
            )
            self.assertEqual(12, len(findings))
            for finding in findings:
                self.common_checks(finding)
                self.assertEqual(1, len(finding.unsaved_vulnerability_ids))


# Regression: the parser set its own hash_code, so an import and a reimport stored different hash codes.
class TestReversingLabsSpectraAssureHashCode(DojoTestCase):
    def setUp(self) -> None:
        super().setUp()
        # The *_SHIPPED maps hold the open source values, without environment or plugin overrides.
        shipped = override_settings(
            DEDUPLICATION_ALGORITHM_PER_PARSER=settings.DEDUPLICATION_ALGORITHM_PER_PARSER_SHIPPED,
            HASHCODE_FIELDS_PER_SCANNER=settings.HASHCODE_FIELDS_PER_SCANNER_SHIPPED,
            FINDING_HASH_METHOD=None,
            FINDING_COMPUTE_HASH_METHOD=None,
            CELERY_TASK_ALWAYS_EAGER=True,
        )
        shipped.enable()
        self.addCleanup(shipped.disable)
        System_Settings.objects.update_or_create(id=1, defaults={"enable_deduplication": True})

        user, _ = User.objects.get_or_create(username="admin")
        environment, _ = Development_Environment.objects.get_or_create(name="Development")
        product_type, _ = Product_Type.objects.get_or_create(name="Spectra Assure")
        product = Product.objects.create(name="Spectra Assure", description="test", prod_type=product_type)
        self.engagement = Engagement.objects.create(
            product=product, target_start=timezone.now(), target_end=timezone.now(),
        )
        self.options = {
            "user": user,
            "lead": user,
            "scan_date": None,
            "environment": environment,
            "minimum_severity": "Info",
            "active": True,
            "verified": False,
            "scan_type": "ReversingLabs Spectra Assure",
        }

    def run_import(self, filename: str) -> Test:
        with (get_unit_tests_scans_path(_WHERE) / filename).open(encoding="utf-8") as scan:
            return DefaultImporter(engagement=self.engagement, **self.options).process_scan(scan)[0]

    def run_reimport(self, test: Test, filename: str) -> tuple[int, int]:
        with (get_unit_tests_scans_path(_WHERE) / filename).open(encoding="utf-8") as scan:
            result = DefaultReImporter(test=test, close_old_findings=True, **self.options).process_scan(scan)
        return result[2], result[3]

    def test_import_stores_the_configured_hash_code(self) -> None:
        test = self.run_import("HxDSetup_2.5.0.exe-report.rl.json")
        self.assertEqual(12, test.finding_set.count())
        for finding in test.finding_set.all():
            self.assertEqual(finding.compute_hash_code(), finding.hash_code)

    def test_reimport_of_the_same_report_changes_nothing(self) -> None:
        test = self.run_import("HxDSetup_2.5.0.exe-report.rl.json")
        new, closed = self.run_reimport(test, "HxDSetup_2.5.0.exe-report.rl.json")
        self.assertEqual((0, 0), (new, closed))
        self.assertEqual(12, test.finding_set.filter(active=True).count())

    def test_import_deduplicates_against_findings_from_a_reimport(self) -> None:
        reimported = self.run_import("FD13-FullUSB.zip-report.rl.json")
        new, closed = self.run_reimport(reimported, "HxDSetup_2.5.0.exe-report.rl.json")
        self.assertEqual((12, 0), (new, closed))
        imported = self.run_import("HxDSetup_2.5.0.exe-report.rl.json")
        self.assertEqual(12, imported.finding_set.count())
        self.assertEqual(12, imported.finding_set.filter(duplicate=True).count())
