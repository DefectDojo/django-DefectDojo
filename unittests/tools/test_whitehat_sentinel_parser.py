import time

from dojo.models import Test
from dojo.tools.whitehat_sentinel.parser import WhiteHatSentinelParser
from unittests.dojo_test_case import DojoTestCase, get_unit_tests_scans_path


class TestWhiteHatSentinelParser(DojoTestCase):

    def test_parse_file_with_no_vuln_has_no_findings(self):
        with self.assertRaises(ValueError), \
          (get_unit_tests_scans_path("whitehat_sentinel") / "empty_file.json").open(encoding="utf-8") as testfile:
            parser = WhiteHatSentinelParser()
            parser.get_findings(testfile, Test())

    def test_parse_file_with_one_vuln_has_one_findings(self):
        with (get_unit_tests_scans_path("whitehat_sentinel") / "one_vuln.json").open(encoding="utf-8") as testfile:
            parser = WhiteHatSentinelParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(1, len(findings))
            self.validate_locations(findings)

    def test_parse_file_with_multiple_vuln_has_multiple_finding(self):
        with (get_unit_tests_scans_path("whitehat_sentinel") / "many_vuln.json").open(encoding="utf-8") as testfile:
            parser = WhiteHatSentinelParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(3, len(findings))
            self.validate_locations(findings)

    def test_parse_file_with_invalid_data(self):
        with self.assertRaises(ValueError), \
          (get_unit_tests_scans_path("whitehat_sentinel") / "invalid_data.txt").open(encoding="utf-8") as testfile:
            parser = WhiteHatSentinelParser()
            parser.get_findings(testfile, Test())

    def test_long_solution_parses_in_linear_time(self):
        start = time.perf_counter()
        solution = WhiteHatSentinelParser()._parse_solution({"solution": "<" * 100000})
        self.assertLess(time.perf_counter() - start, 1)
        self.assertEqual("<" * 100000, solution)

    def test_solution_text(self):
        for solution, text in (
            ("a <p>b</p> c", "a  c"),
            ("<p>a</p>\nb <i>c\nd > e", "\nb c\nd > e"),
            ("a <> b", "a <> b"),
            ("a <> b > c", "a  c"),
            ("a > b < c", "a > b < c"),
        ):
            with self.subTest(solution=solution):
                self.assertEqual(text, WhiteHatSentinelParser()._parse_solution({"solution": solution}))
