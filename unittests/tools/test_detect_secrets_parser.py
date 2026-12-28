import datetime
import io

from dateutil.tz import tzlocal

from dojo.models import Test, get_current_date
from dojo.tools.detect_secrets.parser import DetectSecretsParser
from unittests.dojo_test_case import DojoTestCase, get_unit_tests_scans_path


class TestDetectSecretsParser(DojoTestCase):

    def test_parse_no_findings(self):
        with (get_unit_tests_scans_path("detect_secrets") / "no_findings.json").open(encoding="utf-8") as testfile:
            parser = DetectSecretsParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(0, len(findings))

    def test_parse_many_findings(self):
        with (get_unit_tests_scans_path("detect_secrets") / "many_findings.json").open(encoding="utf-8") as testfile:
            parser = DetectSecretsParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(4, len(findings))

            with self.subTest(i=0):
                finding = findings[0]
                self.assertEqual("Secret Keyword", finding.title)
                self.assertEqual("High", finding.severity)
                self.assertEqual(datetime.datetime(2021, 5, 19, 10, 40, 18, tzinfo=tzlocal()), finding.date)
                self.assertFalse(finding.verified)
                self.assertEqual("modules_images", finding.file_path)
                self.assertEqual(151, finding.line)
                self.assertEqual(1, finding.nb_occurences)
                self.assertEqual(798, finding.cwe)
                self.assertIsNotNone(finding.description)
                self.assertFalse(finding.false_p)

            with self.subTest(i=1):
                finding = findings[1]
                self.assertEqual("Secret Keyword", finding.title)
                self.assertEqual("High", finding.severity)
                self.assertEqual(datetime.datetime(2021, 5, 19, 10, 40, 18, tzinfo=tzlocal()), finding.date)
                self.assertFalse(finding.verified)
                self.assertEqual("modules_images", finding.file_path)
                self.assertEqual(156, finding.line)
                self.assertEqual(1, finding.nb_occurences)
                self.assertEqual(798, finding.cwe)
                self.assertIsNotNone(finding.description)
                self.assertFalse(finding.false_p)

            with self.subTest(i=2):
                finding = findings[2]
                self.assertEqual("Secret Keyword", finding.title)
                self.assertEqual("High", finding.severity)
                self.assertEqual(datetime.datetime(2021, 5, 19, 10, 40, 18, tzinfo=tzlocal()), finding.date)
                self.assertFalse(finding.verified)
                self.assertEqual("example/pkg/docker_registry_watcher/docker_config.go", finding.file_path)
                self.assertEqual(109, finding.line)
                self.assertEqual(1, finding.nb_occurences)
                self.assertEqual(798, finding.cwe)
                self.assertIsNotNone(finding.description)
                self.assertFalse(finding.false_p)

            with self.subTest(i=3):
                finding = findings[3]
                self.assertEqual("Secret Keyword", finding.title)
                self.assertEqual("High", finding.severity)
                self.assertEqual(datetime.datetime(2021, 5, 19, 10, 40, 18, tzinfo=tzlocal()), finding.date)
                self.assertFalse(finding.verified)
                self.assertEqual("example/pkg/docker_registry_watcher/docker_registry_watcher.go", finding.file_path)
                self.assertEqual(112, finding.line)
                self.assertEqual(1, finding.nb_occurences)
                self.assertEqual(798, finding.cwe)
                self.assertIsNotNone(finding.description)
                self.assertTrue(finding.false_p)

    def test_parse_missing_optional_fields(self):
        # Regression test for #17339: a report that omits "generated_at", has a
        # null file entry under "results", and items with missing/null "type",
        # "filename", "hashed_secret" and "is_verified" must parse without
        # raising UnboundLocalError or TypeError.
        with (get_unit_tests_scans_path("detect_secrets") / "missing_optional_fields.json").open(
            encoding="utf-8",
        ) as testfile:
            parser = DetectSecretsParser()
            findings = parser.get_findings(testfile, Test())

            # The null file entry contributes nothing; the two items under
            # app/config.py are kept.
            self.assertEqual(2, len(findings))
            for finding in findings:
                # Missing "generated_at" falls back to the current date instead
                # of leaving find_date unbound.
                self.assertEqual(get_current_date(), finding.date)
                # Missing "is_verified" becomes a boolean, never None.
                self.assertFalse(finding.verified)
                self.assertIsInstance(finding.verified, bool)
                self.assertEqual(798, finding.cwe)
                self.assertIsNotNone(finding.description)

            self.assertEqual("Secret Keyword", findings[0].title)
            # The fully-null item still yields a finding with safe defaults.
            self.assertEqual("", findings[1].title)
            self.assertEqual("", findings[1].file_path)

    def test_parse_missing_results(self):
        # "results" absent entirely must be treated as no findings, not iterated
        # over as None.
        testfile = io.StringIO('{"version": "1.5.0"}')
        findings = DetectSecretsParser().get_findings(testfile, Test())
        self.assertEqual(0, len(findings))

    def test_parse_null_results(self):
        # "results" explicitly null must also be treated as no findings.
        testfile = io.StringIO('{"version": "1.5.0", "results": null, "generated_at": null}')
        findings = DetectSecretsParser().get_findings(testfile, Test())
        self.assertEqual(0, len(findings))
