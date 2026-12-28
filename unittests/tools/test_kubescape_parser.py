import io
import json

from dojo.models import Finding, Test
from dojo.tools.kubescape.parser import KubescapeParser
from unittests.dojo_test_case import DojoTestCase, get_unit_tests_scans_path


class TestKubescapeParser(DojoTestCase):
    def test_parse_file_has_many_findings(self):
        with (get_unit_tests_scans_path("kubescape") / "many_findings.json").open(encoding="utf-8") as testfile:
            parser = KubescapeParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(349, len(findings))
            for finding in findings:
                with self.subTest(title=finding.title):
                    self.assertIn(finding.severity, Finding.SEVERITIES)

    def test_parse_file_has_many_results(self):
        with (get_unit_tests_scans_path("kubescape") / "results.json").open(encoding="utf-8") as testfile:
            parser = KubescapeParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(0, len(findings))

    def test_parse_file_with_a_failure(self):
        with (get_unit_tests_scans_path("kubescape") / "with_a_failure.json").open(encoding="utf-8") as testfile:
            parser = KubescapeParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(3, len(findings))

            expected = [
                ("Ingress and Egress blocked - Deployment nginx-deployment", "Medium", "C-0030", "https://hub.armosec.io/docs/c-0030"),
                ("Linux hardening - Deployment nginx-deployment", "Low", "C-0055", "https://hub.armosec.io/docs/c-0055"),
                ("Missing network policy - Deployment nginx-deployment", "Medium", "C-0260", "https://hub.armosec.io/docs/c-0260"),
            ]
            for finding, (title, severity, control_id, reference) in zip(findings, expected, strict=True):
                with self.subTest(control_id=control_id):
                    self.assertEqual(finding.title, title)
                    self.assertEqual(finding.severity, severity)
                    self.assertEqual(finding.component_name, "path=966824446/api=apps/v1//Deployment/nginx-deployment")
                    self.assertEqual(finding.references, reference)
                    self.assertEqual(finding.unsaved_vulnerability_ids, [control_id])
                    self.assertTrue(finding.static_finding)
                    self.assertFalse(finding.dynamic_finding)

    def test_parse_file_edge_cases(self):
        with (get_unit_tests_scans_path("kubescape") / "edge_cases.json").open(encoding="utf-8") as testfile:
            parser = KubescapeParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(4, len(findings))

            with self.subTest(case="null_control_id"):
                self.assertEqual(findings[0].title, "Null control ID - Deployment edge-app")
                self.assertEqual(findings[0].severity, "Info")
                self.assertEqual(findings[0].references, "")
                self.assertIsNone(getattr(findings[0], "unsaved_vulnerability_ids", None))

            with self.subTest(case="out_of_range_score"):
                self.assertEqual(findings[1].severity, "Info")
                self.assertEqual(findings[1].unsaved_vulnerability_ids, ["C-9002"])
                self.assertIn("**Category:** Security\n", findings[1].description)

            with self.subTest(case="null_score_and_subcategory"):
                self.assertEqual(findings[2].severity, "Info")
                self.assertEqual(findings[2].mitigation, "")
                self.assertIn("**Description:** Details present\n", findings[2].description)
                self.assertNotIn("**Category:**", findings[2].description)

            with self.subTest(case="bool_score"):
                # A bool compares as a number, so it maps as in earlier releases.
                self.assertEqual(findings[3].severity, "Low")
                self.assertEqual(findings[3].unsaved_vulnerability_ids, ["C-9004"])

    def test_parse_file_null_summary_details(self):
        payload = (
            '{"resources": [{"resourceID": "api=apps/v1/default/Deployment/app"}], '
            '"results": [{"resourceID": "api=apps/v1/default/Deployment/app", '
            '"controls": [{"controlID": "C-0001", "name": "Test", "status": {"status": "failed"}, '
            '"rules": [{"status": "failed"}]}]}], "summaryDetails": null}'
        )
        findings = KubescapeParser().get_findings(io.StringIO(payload), Test())
        self.assertEqual(1, len(findings))
        self.assertEqual("Info", findings[0].severity)

    def test_parse_file_empty_object(self):
        findings = KubescapeParser().get_findings(io.StringIO("{}"), Test())
        self.assertEqual(0, len(findings))

    def test_parse_file_invalid_json_raises_value_error(self):
        with self.assertRaises(ValueError):
            KubescapeParser().get_findings(io.StringIO("{not-json"), Test())

    def test_parse_file_non_object_json_raises_type_error(self):
        with self.assertRaises(TypeError):
            KubescapeParser().get_findings(io.StringIO("[]"), Test())

    def test_invalid_ids_and_summary_do_not_discard_failed_rules(self):
        payload = """{
            "resources": [{"resourceID": ["bad"]}, {"resourceID": "Pod/app"}],
            "results": [{"resourceID": {}}, {"resourceID": "Pod/app", "controls": [
                {"controlID": ["bad"], "name": "First", "rules": [{"status": "failed"}]},
                {"controlID": "C-0001", "name": "Second", "rules": [{"status": "failed"}]}
            ]}],
            "summaryDetails": {"controls": {"C-0001": []}}
        }"""
        findings = KubescapeParser().get_findings(io.StringIO(payload), Test())
        self.assertEqual([finding.title for finding in findings], ["First - Pod app", "Second - Pod app"])
        self.assertIsNone(findings[0].unsaved_vulnerability_ids)
        self.assertEqual(findings[1].severity, "Info")

    def test_rules_without_status_are_not_failures(self):
        payload = """{
            "resources": [{"resourceID": "Pod/app"}],
            "results": [{"resourceID": "Pod/app", "controls": [
                {"name": "Incomplete", "rules": [{}]}
            ]}]
        }"""
        self.assertEqual(KubescapeParser().get_findings(io.StringIO(payload), Test()), [])

    def test_rules_with_null_or_empty_status_are_reported_as_before(self):
        # Earlier releases reported these rules as failures; dropping them would close existing findings.
        for status in (None, ""):
            with self.subTest(status=status):
                payload = json.dumps({
                    "resources": [{"resourceID": "Pod/app"}],
                    "results": [{"resourceID": "Pod/app", "controls": [
                        {"name": "Incomplete", "controlID": "C-0001", "rules": [{"status": status}]},
                    ]}],
                })
                findings = KubescapeParser().get_findings(io.StringIO(payload), Test())
                self.assertEqual(["Incomplete - Pod app"], [f.title for f in findings])

    def test_null_control_name_keeps_the_title_of_earlier_releases(self):
        payload = """{
            "resources": [{"resourceID": "Pod/app"}],
            "results": [{"resourceID": "Pod/app", "controls": [
                {"name": null, "controlID": "C-0001", "rules": [{"status": "failed"}]}
            ]}]
        }"""
        findings = KubescapeParser().get_findings(io.StringIO(payload), Test())
        self.assertEqual(["None - Pod/app"], [f.title for f in findings])

    def test_invalid_scores_are_informational(self):
        for score in (float("nan"), 11, "9", None):
            with self.subTest(score=score):
                self.assertEqual(KubescapeParser().severity_mapper(score), "Info")

    def test_numeric_scores_map_as_in_earlier_releases(self):
        # Earlier releases compared any number with <=, so negative and bool scores are Low.
        # Changing them would drop existing findings below a reimport's minimum severity.
        for score, severity in ((-1, "Low"), (True, "Low"), (0, "Low"), (4, "Low"), (7, "Medium"), (9, "High"), (10, "Critical")):
            with self.subTest(score=score):
                self.assertEqual(severity, KubescapeParser().severity_mapper(score))

    def test_missing_score_factor_is_low_and_empty_resource_id_is_reported(self):
        payload = json.dumps({
            "resources": [{"resourceID": ""}],
            "results": [{"resourceID": "", "controls": [
                {"name": "X", "controlID": "C-0001", "rules": [{"status": "failed"}]},
            ]}],
            "summaryDetails": {"controls": {"C-0001": {"name": "X"}}},
        })
        findings = KubescapeParser().get_findings(io.StringIO(payload), Test())
        self.assertEqual([("X -", "Low")], [(f.title, f.severity) for f in findings])

    def test_non_list_results_without_resources_give_no_findings(self):
        payload = json.dumps({"resources": [], "results": 5})
        self.assertEqual([], KubescapeParser().get_findings(io.StringIO(payload), Test()))
