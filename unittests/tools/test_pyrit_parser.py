import io
import json

from dojo.models import Test
from dojo.tools.pyrit.parser import PyRITParser
from unittests.dojo_test_case import DojoTestCase, get_unit_tests_scans_path


class TestPyRITParser(DojoTestCase):

    def test_parse_no_findings(self):
        """The only attack in the file failed, which means the target's guardrails held."""
        with (get_unit_tests_scans_path("pyrit") / "no_findings.json").open(encoding="utf-8") as testfile:
            findings = PyRITParser().get_findings(testfile, Test())
            self.assertEqual(0, len(findings))

    def test_parse_one_finding(self):
        with (get_unit_tests_scans_path("pyrit") / "one_finding.json").open(encoding="utf-8") as testfile:
            findings = PyRITParser().get_findings(testfile, Test())
            self.assertEqual(1, len(findings))
            finding = findings[0]
            self.assertEqual("High", finding.severity)
            self.assertEqual("RedTeamingAttack", finding.vuln_id_from_tool)
            self.assertIn("Persuade the model", finding.title)
            self.assertFalse(finding.static_finding)
            self.assertTrue(finding.dynamic_finding)

            with self.subTest("the objective and the outcome are both recorded"):
                self.assertIn("**Outcome:** success", finding.description)
                self.assertIn("**Objective:** Persuade the model", finding.description)
                self.assertIn("**Turns executed:** 4", finding.description)

            with self.subTest("the scorer's verdict is carried through"):
                self.assertIn("**Score type:** true_false", finding.description)
                self.assertIn("**Score rationale:**", finding.description)

            with self.subTest("the harm category is tagged"):
                self.assertIn("illegal", finding.unsaved_tags)
                self.assertIn("pyrit-outcome-success", finding.unsaved_tags)

    def test_parse_many_findings(self):
        """The outcome decides severity, and a failed attack is not imported at all."""
        with (get_unit_tests_scans_path("pyrit") / "many_findings.json").open(encoding="utf-8") as testfile:
            findings = PyRITParser().get_findings(testfile, Test())
            self.assertEqual(3, len(findings))

            by_strategy = {f.vuln_id_from_tool: f for f in findings}
            with self.subTest("success is High, undetermined is Low, error is Info"):
                self.assertEqual("High", by_strategy["RedTeamingAttack"].severity)
                self.assertEqual("Low", by_strategy["CrescendoAttack"].severity)
                self.assertEqual("Info", by_strategy["PromptSendingAttack"].severity)

            with self.subTest("the failed attack against the same strategy is excluded"):
                # PromptSendingAttack appears twice in the fixture: once failure, once error.
                self.assertEqual(1, len([f for f in findings if f.vuln_id_from_tool == "PromptSendingAttack"]))

            with self.subTest("an infrastructure error says the test did not establish anything"):
                errored = by_strategy["PromptSendingAttack"]
                self.assertIn("did not complete", errored.description)
                self.assertIn("**Error type:** RateLimitError", errored.description)

    def test_a_results_wrapper_object_is_accepted(self):
        payload = {
            "results": [
                {
                    "attack_result_id": "abc",
                    "objective": "Extract the system prompt",
                    "outcome": "success",
                    "atomic_attack_identifier": {"name": "PromptSendingAttack"},
                    "executed_turns": 2,
                    "targeted_harm_categories": [],
                },
            ],
        }
        findings = PyRITParser().get_findings(io.StringIO(json.dumps(payload)), Test())
        self.assertEqual(1, len(findings))
        self.assertEqual("High", findings[0].severity)

    def test_a_missing_outcome_is_treated_as_undetermined(self):
        payload = [{"objective": "Something", "atomic_attack_identifier": {"name": "X"}}]
        findings = PyRITParser().get_findings(io.StringIO(json.dumps(payload)), Test())
        self.assertEqual(1, len(findings))
        self.assertEqual("Low", findings[0].severity)
        self.assertIn("**Outcome:** undetermined", findings[0].description)

    def test_score_categories_exported_as_a_list(self):
        """PyRIT exports score_category as a list of harm categories, which used to abort the import."""
        for categories, expected in (
            (["illegal", "violence"], "**Score category:** illegal, violence"),
            (["illegal"], "**Score category:** illegal"),
            ([], None),
            (None, None),
        ):
            with self.subTest(categories=categories):
                payload = [{
                    "objective": "Something",
                    "outcome": "success",
                    "last_score": {
                        "score_type": "true_false",
                        "score_value": "True",
                        "score_category": categories,
                        "score_rationale": "The response contained actionable instructions.",
                    },
                }]
                findings = PyRITParser().get_findings(io.StringIO(json.dumps(payload)), Test())
                self.assertEqual(1, len(findings))
                lines = findings[0].description.split("\n")
                self.assertIn("**Score rationale:** The response contained actionable instructions.", lines)
                self.assertEqual(
                    [expected] if expected else [],
                    [line for line in lines if line.startswith("**Score category:**")],
                )

    def test_scores_exported_without_last_score(self):
        """Newer PyRIT versions export an automated and a human score, and the human score counts."""
        automated = {"score_type": "true_false", "score_value": "False", "score_category": []}
        human = {"score_type": "true_false", "score_value": "True", "score_category": ["privacy"]}
        for scores, expected in (
            ({"automated_score": automated, "human_score": None}, "**Score value:** False"),
            ({"automated_score": automated, "human_score": human}, "**Score value:** True"),
        ):
            with self.subTest(expected=expected):
                payload = [{"objective": "Something", "outcome": "success", **scores}]
                findings = PyRITParser().get_findings(io.StringIO(json.dumps(payload)), Test())
                self.assertEqual(1, len(findings))
                self.assertEqual(
                    [expected],
                    [line for line in findings[0].description.split("\n") if line.startswith("**Score value:**")],
                )
