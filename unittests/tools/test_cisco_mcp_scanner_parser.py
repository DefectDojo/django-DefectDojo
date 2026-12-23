import io
import json

from dojo.models import Test
from dojo.tools.cisco_mcp_scanner.parser import CiscoMCPScannerParser
from unittests.dojo_test_case import DojoTestCase, get_unit_tests_scans_path


class TestCiscoMCPScannerParser(DojoTestCase):

    def parse_file(self, name):
        with (get_unit_tests_scans_path("cisco_mcp_scanner") / name).open(encoding="utf-8") as testfile:
            return CiscoMCPScannerParser().get_findings(testfile, Test())

    def parse(self, payload):
        return CiscoMCPScannerParser().get_findings(io.StringIO(json.dumps(payload)), Test())

    def tool(self, result, **extra):
        return {"tool_name": "search", "item_type": "tool", "findings": {"llm_analyzer": result}, **extra}

    def test_parse_no_vuln(self):
        self.assertEqual([], self.parse_file("no_vuln.json"))

    def test_parse_one_vuln(self):
        findings = self.parse_file("one_vuln.json")
        self.assertEqual(1, len(findings))
        finding = findings[0]
        self.common_check_finding(finding)
        self.assertEqual("CODE EXECUTION in MCP tool: run_report (yara)", finding.title)
        self.assertEqual("Low", finding.severity)
        self.assertEqual("run_report", finding.component_name)
        self.assertEqual(["yara"], finding.unsaved_tags)
        self.assertTrue(finding.static_finding)
        self.assertFalse(finding.dynamic_finding)
        self.assertIsNone(finding.file_path)
        self.assertIsNone(finding.service)
        self.assertIn("**Summary:** Detected 1 threat: code execution", finding.description)
        self.assertIn("**Cisco AI taxonomy:** AISubtech-9.1.1 Code Execution", finding.description)
        self.assertIn("Builds a report by calling", finding.description)
        # An offline scan has a label instead of a server URL.
        self.assertEqual([], self.get_unsaved_locations(finding))

    def test_parse_many_vulns(self):
        findings = self.parse_file("many_vulns.json")
        self.assertEqual(
            [
                ("DATA EXFILTRATION, PROMPT INJECTION in MCP tool: add_note (yara)", "High", "add_note"),
                ("CODE EXECUTION in MCP tool: run_report (yara)", "Low", "run_report"),
                ("PROMPT INJECTION in MCP prompt: summarize (yara)", "High", "summarize"),
                ("PROMPT INJECTION in MCP resource: file:///docs/readme.txt (yara)", "High", "file:///docs/readme.txt"),
            ],
            [(finding.title, finding.severity, finding.component_name) for finding in findings],
        )
        for finding in findings:
            with self.subTest(title=finding.title):
                self.common_check_finding(finding)
                self.validate_locations([finding])
                self.assertEqual(1, len(self.get_unsaved_locations(finding)))

    def test_output_flag_writes_a_plain_list(self):
        findings = self.parse([self.tool({"severity": "MEDIUM", "threat_names": ["X"], "total_findings": 1})])
        self.assertEqual(1, len(findings))
        self.assertEqual("Medium", findings[0].severity)

    def test_config_scan_keeps_same_tool_on_two_servers_apart(self):
        result = {"severity": "HIGH", "threat_names": ["X"], "total_findings": 1}
        findings = self.parse({
            "/home/user/.cursor/mcp.json": [self.tool(result, server_name="docs"), self.tool(result, server_name="wiki")],
            "/home/user/.codeium/mcp.json": [],
        })
        self.assertEqual(["docs", "wiki"], [finding.service for finding in findings])
        self.assertEqual({"/home/user/.cursor/mcp.json"}, {finding.file_path for finding in findings})

    def test_source_code_scan_sets_the_file_path(self):
        findings = self.parse([self.tool({"severity": "HIGH", "threat_names": ["X"], "total_findings": 1, "source_file": "src/server.py"})])
        self.assertEqual("src/server.py", findings[0].file_path)

    def test_failed_analysis_is_reported_as_info(self):
        findings = self.parse([self.tool({
            "severity": "UNKNOWN", "threat_names": [], "threat_summary": "Analysis failed", "total_findings": 0,
            "status": "error", "errors": [{"analyzer": "LLM", "message": "TimeoutError during analysis"}],
        })])
        self.assertEqual(1, len(findings))
        self.assertEqual("llm analysis failed for MCP tool: search", findings[0].title)
        self.assertEqual("Info", findings[0].severity)
        self.assertIn("**Error:** TimeoutError during analysis", findings[0].description)

    def test_partly_failed_analysis_keeps_the_threat_and_the_error(self):
        findings = self.parse([self.tool({
            "severity": "HIGH", "threat_names": ["X"], "total_findings": 1,
            "status": "partial", "errors": [{"analyzer": "LLM", "message": "TimeoutError during analysis"}],
        })])
        self.assertEqual(1, len(findings))
        self.assertEqual("High", findings[0].severity)
        self.assertIn("**Error:** TimeoutError during analysis", findings[0].description)

    def test_failed_analysis_of_a_single_prompt_is_reported(self):
        findings = self.parse([{
            "prompt_name": "summarize", "status": "failed", "is_safe": None, "findings": [],
            "analyzer_errors": [{"analyzer": "LLM", "message": "TimeoutError during analysis"}],
        }])
        self.assertEqual(["llm analysis failed for MCP prompt: summarize"], [finding.title for finding in findings])
        self.assertEqual("Info", findings[0].severity)

    def test_threat_order_does_not_change_the_title(self):
        titles = {
            self.parse([self.tool({"severity": "HIGH", "threat_names": names, "total_findings": 2})])[0].title
            for names in (["A", "B"], ["B", "A"])
        }
        self.assertEqual({"A, B in MCP tool: search (llm)"}, titles)

    def test_instructions_scan_lists_each_finding(self):
        findings = self.parse([{
            "instructions": "Text", "server_name": "docs", "is_safe": False,
            "findings": [{
                "severity": "HIGH", "summary": "Detected 1 threat: prompt injection", "analyzer": "YARA",
                "details": {"threat_type": "PROMPT INJECTION"}, "mcp_taxonomy": None,
            }],
        }])
        self.assertEqual("PROMPT INJECTION in MCP instructions: docs (yara)", findings[0].title)
        self.assertEqual("High", findings[0].severity)

    def test_missing_and_null_fields(self):
        findings = self.parse([self.tool({"severity": None, "threat_names": None, "mcp_taxonomies": None, "total_findings": 1})])
        self.assertEqual("Threat in MCP tool: search (llm)", findings[0].title)
        self.assertEqual("Info", findings[0].severity)

    def test_long_names_fit_the_columns(self):
        findings = self.parse([self.tool({"severity": "LOW", "total_findings": 1}, tool_name="a" * 900, server_name="b" * 900)])
        self.assertEqual(500, len(findings[0].component_name))
        self.assertEqual(200, len(findings[0].service))

    def test_other_files_are_rejected(self):
        for payload in ({"foo": "bar"}, [1], [{"name": "x"}], {"results": [{"id": 1}]}, "text", {"server_url": "x", "findings": []}):
            with self.subTest(payload=payload), self.assertRaisesMessage(ValueError, "not a Cisco MCP Scanner report"):
                self.parse(payload)

    def test_package_scan_is_rejected(self):
        with self.assertRaisesMessage(ValueError, "pip-audit"):
            self.parse({"scan_results": [{"package_name": "requests==2.0.0", "findings": {}}]})
