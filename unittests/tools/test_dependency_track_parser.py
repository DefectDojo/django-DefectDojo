from datetime import date

from dojo.models import Test
from dojo.tools.dependency_track.parser import DependencyTrackParser
from unittests.dojo_test_case import DojoTestCase, get_unit_tests_scans_path


class TestDependencyTrackParser(DojoTestCase):

    def test_dependency_track_parser_with_empty_list_for_findings_key_has_no_findings(self):
        with (
            get_unit_tests_scans_path("dependency_track") / "no_findings_because_findings_key_is_empty_list.json").open(encoding="utf-8",
        ) as testfile:
            parser = DependencyTrackParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(0, len(findings))

    def test_dependency_track_parser_with_missing_findings_key_has_no_findings(self):
        with (
            get_unit_tests_scans_path("dependency_track") / "no_findings_because_findings_key_is_missing.json").open(encoding="utf-8",
        ) as testfile:
            parser = DependencyTrackParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(0, len(findings))

    def test_dependency_track_parser_with_null_findings_key_has_no_findings(self):
        with (
            get_unit_tests_scans_path("dependency_track") / "no_findings_because_findings_key_is_null.json").open(encoding="utf-8",
        ) as testfile:
            parser = DependencyTrackParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(0, len(findings))

    def test_dependency_track_parser_has_many_findings(self):
        with (
            get_unit_tests_scans_path("dependency_track") / "many_findings.json").open(encoding="utf-8",
        ) as testfile:
            parser = DependencyTrackParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(4, len(findings))

            self.assertIn("533", findings[0].unsaved_vulnerability_ids)
            self.assertIn("48", findings[1].unsaved_vulnerability_ids)
            self.assertEqual(1, len(findings[2].unsaved_vulnerability_ids))
            self.assertEqual("CVE-2016-2097", findings[2].unsaved_vulnerability_ids[0])
            self.assertEqual("8d7f5fcd-210b-491d-a29e-904c2e01b281:3e52f829-3317-48c3-bde1-342c610bd223:900991f6-335a-49cb-9bf6-87b545f960ce", findings[2].unique_id_from_tool)
            self.assertEqual("900991f6-335a-49cb-9bf6-87b545f960ce", findings[2].vuln_id_from_tool)
            self.assertTrue(findings[2].false_p)
            self.assertTrue(findings[2].is_mitigated)
            self.assertFalse(findings[2].active)
            self.assertEqual(1, len(findings[3].unsaved_vulnerability_ids))
            self.assertEqual("CVE-2016-2097", findings[3].unsaved_vulnerability_ids[0])

    def test_dependency_track_parser_has_one_finding(self):
        with (
            get_unit_tests_scans_path("dependency_track") / "one_finding.json").open(encoding="utf-8",
        ) as testfile:
            parser = DependencyTrackParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(1, len(findings))
            self.assertEqual(
                "ca4f2da9-0fad-4a13-92d7-f627f3168a56:b815b581-fec1-4374-a871-68862a8f8d52:115b80bb-46c4-41d1-9f10-8a175d4abb46",
                findings[0].unique_id_from_tool,
            )
            self.assertEqual(
                "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                findings[0].cvssv3,
            )
            self.assertEqual(
                "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:L/SC:N/SI:N/SA:N",
                findings[0].cvssv4,
            )
            self.assertIn("https://example.com", findings[0].references)
            self.assertIn("https://example.org", findings[0].references)
            self.assertEqual(date(2025, 7, 11), findings[0].publish_date)

    def test_dependency_track_parser_v3_8_0(self):
        with (
            get_unit_tests_scans_path("dependency_track") / "dependency_track_3.8.0_2021-01-18.json").open(encoding="utf-8",
        ) as testfile:
            parser = DependencyTrackParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(9, len(findings))
            self.assertTrue(all(item.file_path is not None for item in findings))
            self.assertTrue(all(item.vuln_id_from_tool is not None for item in findings))
            self.assertTrue(all(item.unique_id_from_tool is not None for item in findings))

    def test_dependency_track_parser_findings_with_alias(self):
        with (
            get_unit_tests_scans_path("dependency_track") / "many_findings_with_alias.json").open(encoding="utf-8",
        ) as testfile:
            parser = DependencyTrackParser()
            findings = parser.get_findings(testfile, Test())

            self.assertEqual(12, len(findings))
            self.assertTrue(all(item.file_path is not None for item in findings))
            self.assertTrue(all(item.unique_id_from_tool is not None for item in findings))
            self.assertTrue(all(item.vuln_id_from_tool is not None for item in findings))
            self.assertTrue(all(item.unique_id_from_tool is not None for item in findings))
            self.assertIn("CVE-2022-42004", findings[0].unsaved_vulnerability_ids)
            self.assertIn("DSA-5283-1", findings[0].unsaved_vulnerability_ids)
            self.assertIn("GHSA-rgv9-q543-rqg4", findings[0].unsaved_vulnerability_ids)

    def test_dependency_track_parser_findings_with_empty_alias(self):
        with (
            get_unit_tests_scans_path("dependency_track") / "many_findings_with_empty_alias.json").open(encoding="utf-8",
        ) as testfile:
            parser = DependencyTrackParser()
            findings = parser.get_findings(testfile, Test())

            self.assertEqual(12, len(findings))
            self.assertIn("CVE-2022-2053", findings[11].unsaved_vulnerability_ids)

    def test_dependency_track_parser_npm_4_14_1(self):
        with (
            get_unit_tests_scans_path("dependency_track") / "deptrack_npm_4.14.1.json").open(encoding="utf-8",
        ) as testfile:
            parser = DependencyTrackParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(22, len(findings))
            # findings with GITHUB source and empty aliases should still have their GHSA id captured
            self.assertIn("GHSA-q4gf-8mx6-v5v3", findings[4].unsaved_vulnerability_ids)
            self.assertIn("GHSA-w5hq-g745-h8pq", findings[16].unsaved_vulnerability_ids)
            # findings with aliases should include both the vulnId and alias ids
            self.assertIn("GHSA-3p68-rc4w-qgx5", findings[2].unsaved_vulnerability_ids)
            self.assertIn("CVE-2025-62718", findings[2].unsaved_vulnerability_ids)

    def test_dependency_track_parser_php_4_14_1(self):
        with (
            get_unit_tests_scans_path("dependency_track") / "deptrack_php_4.14.1.json").open(encoding="utf-8",
        ) as testfile:
            parser = DependencyTrackParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(13, len(findings))
            # finding with GITHUB source and empty aliases should still have its GHSA id captured
            self.assertIn("GHSA-qrr6-mg7r-m243", findings[12].unsaved_vulnerability_ids)
            # findings with aliases should include both the vulnId and alias ids
            self.assertIn("GHSA-4486-gxhx-5mg7", findings[0].unsaved_vulnerability_ids)
            self.assertIn("CVE-2026-25129", findings[0].unsaved_vulnerability_ids)

    def test_dependency_track_parser_ghsa_vulnid_with_empty_aliases(self):
        with (
            get_unit_tests_scans_path("dependency_track") / "one_finding_ghsa_empty_aliases.json").open(encoding="utf-8",
        ) as testfile:
            parser = DependencyTrackParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(1, len(findings))
            self.assertIn("GHSA-w5hq-g745-h8pq", findings[0].unsaved_vulnerability_ids)

    def test_dependency_track_parser_findings_with_cvssV3_score(self):
        with (get_unit_tests_scans_path("dependency_track") / "many_findings_with_cvssV3_score.json").open(encoding="utf-8") as testfile:
            parser = DependencyTrackParser()
            findings = parser.get_findings(testfile, Test())
        self.assertEqual(12, len(findings))
        self.assertTrue(all(item.file_path is not None for item in findings))
        self.assertTrue(all(item.unique_id_from_tool is not None for item in findings))
        self.assertTrue(all(item.vuln_id_from_tool is not None for item in findings))
        self.assertTrue(all(item.unique_id_from_tool is not None for item in findings))
        self.assertIn("CVE-2022-42004", findings[0].unsaved_vulnerability_ids)
        self.assertEqual(8.3, findings[0].cvssv3_score)

    def test_dependency_track_numeric_scores(self):
        with (get_unit_tests_scans_path("dependency_track") / "numeric_scores.json").open(encoding="utf-8") as testfile:
            score_only, zero, vector, missing, invalid = DependencyTrackParser().get_findings(testfile, Test())

        self.assertEqual(score_only.cvssv4_score, 8.2)
        self.assertIsNone(score_only.cvssv4)

        self.assertEqual(zero.cvssv3_score, 0.0)
        self.assertEqual(zero.cvssv4_score, 0.0)
        self.assertEqual(zero.epss_score, 0.0)
        self.assertEqual(zero.epss_percentile, 0.0)

        # A parsed vector takes precedence even when it yields zero.
        self.assertIsNotNone(vector.cvssv4)
        self.assertEqual(vector.cvssv4_score, 0.0)

        for finding in (missing, invalid):
            self.assertIsNone(finding.cvssv3_score)
            self.assertIsNone(finding.cvssv4_score)
            self.assertIsNone(finding.epss_score)
            self.assertIsNone(finding.epss_percentile)

    def test_dependency_track_parser_findings_with_epss_score(self):
        with (get_unit_tests_scans_path("dependency_track") / "dependency_track_4.10_2024_02_11.json").open(encoding="utf-8") as testfile:
            parser = DependencyTrackParser()
            findings = parser.get_findings(testfile, Test())
        self.assertEqual(1, len(findings))
        self.assertEqual(0.00043, findings[0].epss_score)
        self.assertEqual(0.07756, findings[0].epss_percentile)
        self.assertEqual(4.2, findings[0].cvssv3_score)
        self.assertIn("CVE-2023-45803", findings[0].unsaved_vulnerability_ids)

    def test_dependency_track_parser_finding_with_analysis_detail(self):
        with (get_unit_tests_scans_path("dependency_track") / "one_finding_with_analysis_detail.json").open(encoding="utf-8") as testfile:
            parser = DependencyTrackParser()
            findings = parser.get_findings(testfile, Test())
        self.assertEqual(1, len(findings))
        self.assertIn("Audit Detail: Reviewed and confirmed vulnerable. Upgrade scheduled for next sprint.", findings[0].description)

    def test_dependency_track_parser_finding_with_affected_versions(self):
        with (get_unit_tests_scans_path("dependency_track") / "one_finding_with_affected_versions.json").open(encoding="utf-8") as testfile:
            parser = DependencyTrackParser()
            findings = parser.get_findings(testfile, Test())
        self.assertEqual(1, len(findings))
        self.assertIn("Upgrade to 2.15.0 or later", findings[0].mitigation)

    def test_dependency_track_parser_finding_picks_range_containing_component_version(self):
        with (get_unit_tests_scans_path("dependency_track") / "finding_with_multiple_affected_ranges.json").open(encoding="utf-8") as testfile:
            parser = DependencyTrackParser()
            findings = parser.get_findings(testfile, Test())
        self.assertEqual(1, len(findings))
        # The installed version 2.14.1 falls in the [2.0.0, 2.15.0) range, so the fix is 2.15.0,
        # not the 3.2.0 from the unrelated [3.0.0, 3.2.0) range.
        self.assertIn("Upgrade to 2.15.0 or later", findings[0].mitigation)
        self.assertNotIn("3.2.0", findings[0].mitigation)

    def test_dependency_track_parser_finding_with_end_including_range(self):
        with (get_unit_tests_scans_path("dependency_track") / "finding_with_affected_range_end_including.json").open(encoding="utf-8") as testfile:
            parser = DependencyTrackParser()
            findings = parser.get_findings(testfile, Test())
        self.assertEqual(1, len(findings))
        # The range gives only versionEndIncluding (1.5.0 is the last affected version), so the exact
        # fix cannot be named; the mitigation points at a version after it.
        self.assertIn("Upgrade to a version after 1.5.0", findings[0].mitigation)

    def test_dependency_track_parser_finding_ignores_exact_version_entry(self):
        with (get_unit_tests_scans_path("dependency_track") / "finding_with_exact_and_range_versions.json").open(encoding="utf-8") as testfile:
            parser = DependencyTrackParser()
            findings = parser.get_findings(testfile, Test())
        self.assertEqual(1, len(findings))
        # The exact-version entry (1.0.0, no bounds) must not swallow the finding; the fix comes from
        # the range [2.0.0, 2.15.0) that the installed 2.14.1 actually falls in.
        self.assertIn("Upgrade to 2.15.0 or later", findings[0].mitigation)

    def test_dependency_track_parser_finding_with_unparseable_component_version(self):
        with (get_unit_tests_scans_path("dependency_track") / "finding_with_unparseable_component_version.json").open(encoding="utf-8") as testfile:
            parser = DependencyTrackParser()
            findings = parser.get_findings(testfile, Test())
        self.assertEqual(1, len(findings))
        # The component version does not parse, so no range can be compared; with a single affected
        # range the fix is still unambiguous and is used as a fallback.
        self.assertIn("Upgrade to 3.0.0 or later", findings[0].mitigation)

    def test_dependency_track_parser_findings_with_cwes_only(self):
        with (get_unit_tests_scans_path("dependency_track") / "findings_with_cwes_only.json").open(encoding="utf-8") as testfile:
            parser = DependencyTrackParser()
            findings = parser.get_findings(testfile, Test())
        self.assertEqual(2, len(findings))
        # FPF 1.5 (Dependency-Track v5) has no 'cweId', only the 'cwes' list; its first entry is used,
        # which is what 'cweId' used to contain.
        self.assertEqual(917, findings[0].cwe)
        # Without any CWE, the default CWE-1035 is still used.
        self.assertEqual(1035, findings[1].cwe)
