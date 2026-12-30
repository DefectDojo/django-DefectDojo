from dojo.models import Test
from dojo.tools.php_symfony_security_check.parser import PhpSymfonySecurityCheckParser
from unittests.dojo_test_case import DojoTestCase, get_unit_tests_scans_path


class TestPhpSymfonySecurityCheckerParser(DojoTestCase):

    def test_php_symfony_security_check_parser_with_no_vuln_has_no_findings(self):
        testfile = (
            get_unit_tests_scans_path("php_symfony_security_check") / "php_symfony_no_vuln.json").open(encoding="utf-8",
        )
        parser = PhpSymfonySecurityCheckParser()
        findings = parser.get_findings(testfile, Test())
        testfile.close()
        items = findings
        self.assertEqual(0, len(items))

    def test_php_symfony_security_check_parser_with_one_criticle_vuln_has_one_findings(
        self,
    ):
        testfile = (
            get_unit_tests_scans_path("php_symfony_security_check") / "php_symfony_one_vuln.json").open(encoding="utf-8",
        )
        parser = PhpSymfonySecurityCheckParser()
        findings = parser.get_findings(testfile, Test())
        testfile.close()
        self.assertEqual(1, len(findings))

    def test_php_symfony_security_check_parser_with_many_vuln_has_many_findings(self):
        testfile = (
            get_unit_tests_scans_path("php_symfony_security_check") / "php_symfony_many_vuln.json").open(encoding="utf-8",
        )
        parser = PhpSymfonySecurityCheckParser()
        findings = parser.get_findings(testfile, Test())
        testfile.close()
        items = findings
        self.assertEqual(8, len(items))
        self.assertEqual("symfony/cache", items[0].component_name)
        self.assertEqual("3.4.16", items[0].component_version)
        self.assertEqual(1, len(items[0].unsaved_vulnerability_ids))
        self.assertEqual("CVE-2019-10912", items[0].unsaved_vulnerability_ids[0])

    def test_php_symfony_security_check_parser_keeps_every_advisory_without_cve(self):
        with (
            get_unit_tests_scans_path("php_symfony_security_check") / "php_symfony_advisories_without_cve.json"
        ).open(encoding="utf-8") as testfile:
            findings = PhpSymfonySecurityCheckParser().get_findings(testfile, Test())
        self.assertEqual(
            [
                (
                    "symfony/symfony - (2.0.10, XML decoding attack vector through external entities)",
                    "https://symfony.com/blog/security-release-symfony-2-0-11-released",
                ),
                (
                    "symfony/symfony - (2.0.10, Security fixes related to the way XML is handled)",
                    "https://symfony.com/blog/security-release-symfony-2-0-17-released",
                ),
                (
                    "symfony/symfony - (2.0.10, Request::getClientIp() when the trust proxy mode is enabled)",
                    "https://symfony.com/blog/security-release-symfony-2-0-19-and-2-1-4",
                ),
            ],
            [(finding.title, finding.references) for finding in findings],
        )

    def test_php_symfony_security_check_parser_with_null_or_missing_cve(self):
        for advisory in (
            {"title": "One", "link": "https://example.com/1", "cve": ""},
            {"title": "One", "link": "https://example.com/1", "cve": None},
            {"title": "One", "link": "https://example.com/1"},
        ):
            with self.subTest(advisory=advisory):
                tree = {"acme/lib": {"version": "v1.0.0", "advisories": [advisory, advisory]}}
                findings = PhpSymfonySecurityCheckParser().get_items(tree, Test())
                self.assertEqual(["acme/lib - (1.0.0, )"], [finding.title for finding in findings])
                self.assertEqual("One", findings[0].description)

    def test_php_symfony_security_check_parser_merges_a_repeated_cve(self):
        advisory = {"title": "One", "link": "https://example.com/1", "cve": "CVE-2020-0001"}
        advisories = [advisory, {**advisory, "cve": "CVE-2020-0002"}, advisory]
        tree = {"acme/lib": {"version": "1.0.0", "advisories": advisories}}
        findings = PhpSymfonySecurityCheckParser().get_items(tree, Test())
        self.assertEqual(
            ["acme/lib - (1.0.0, CVE-2020-0001)", "acme/lib - (1.0.0, CVE-2020-0002)"],
            [finding.title for finding in findings],
        )
