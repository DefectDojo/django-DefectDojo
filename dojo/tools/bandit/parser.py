import json

import dateutil.parser

from dojo.location.feature import locations_enabled
from dojo.models import Finding
from dojo.tools.locations import LocationData


class BanditParser:

    def get_fields(self) -> list[str]:
        """
        Return the list of fields used in the Bandit Parser.

        Fields:
        - title: Set to the issue_text outputted by th Bandit Scanner.
        - description: Custom description made from: test_name, test_id, filename, line_number, issue_confidence, and code segments.
        - severity: Set to issue_severity from Bandit Scanner.
        - file_path: Set to filename from Bandit Scanner.
        - line: Set to line from Bandit Scanner.
        - date: Set to date from Bandit Scanner.
        - static_finding: Set to true.
        - dynamic_finding: Set to false.
        - vuln_id_from_tool: Made from joining test_name and test_id.
        - nb_occurences: Initially set to 1 then updated.
        - scanner_confidence: Set to confidence value if one is returned from the Bandit Scanner.
        - cwe: Set to issue_cwe.id when provided by Bandit.
        """
        return [
            "title",
            "description",
            "severity",
            "file_path",
            "line",
            "date",
            "static_finding",
            "dynamic_finding",
            "vuln_id_from_tool",
            "nb_occurences",
            "scanner_confidence",
            "cwe",
        ]

    def get_dedupe_fields(self) -> list[str]:
        """
        Return the list of fields used for deduplication in the Bandit Parser.

        Fields:
        - file_path: Set to filename from Bandit Scanner.
        - line: Set to line from Bandit Scanner.
        - vuln_id_from_tool: Made from joining test_name and test_id.
        """
        return [
            "file_path",
            "line",
            "vuln_id_from_tool",
        ]

    def get_scan_types(self):
        return ["Bandit Scan"]

    def get_label_for_scan_types(self, scan_type):
        return "Bandit Scan"

    def get_description_for_scan_types(self, scan_type):
        return "JSON report format"

    def get_findings(self, filename, test):
        data = json.load(filename)
        if not isinstance(data, dict):
            msg = f"Invalid Bandit JSON report: expected a top-level JSON object, got {type(data).__name__}"
            raise TypeError(msg)

        issues = data.get("results")
        if not isinstance(issues, list):
            msg = "Invalid Bandit JSON report: expected 'results' to be an array"
            raise TypeError(msg)

        results = []
        find_date = None
        if data.get("generated_at"):
            find_date = dateutil.parser.parse(data["generated_at"])

        for item in issues:
            issue_confidence = item.get("issue_confidence")
            if not isinstance(issue_confidence, str):
                issue_confidence = ""
            issue_severity = item.get("issue_severity")
            severity = issue_severity.title() if isinstance(issue_severity, str) else "Info"
            if severity not in Finding.SEVERITIES:
                severity = "Info"

            findingdetail = "\n".join(
                [
                    "**Test Name:** `" + item["test_name"] + "`",
                    "**Test ID:** `" + item["test_id"] + "`",
                    "**Filename:** `" + item["filename"] + "`",
                    "**Line number:** `" + str(item["line_number"]) + "`",
                    "**Issue Confidence:** `" + issue_confidence + "`",
                    "**Code:**",
                    "```",
                    str(item.get("code")).replace("```", "\\`\\`\\`"),
                    "```",
                ],
            )

            finding = Finding(
                title=item["issue_text"],
                test=test,
                description=findingdetail,
                severity=severity,
                file_path=item["filename"],
                line=item["line_number"],
                date=find_date,
                static_finding=True,
                dynamic_finding=False,
                vuln_id_from_tool=":".join(
                    [item["test_name"], item["test_id"]],
                ),
                nb_occurences=1,
            )
            issue_cwe = item.get("issue_cwe")
            if isinstance(issue_cwe, dict):
                cwe_id = issue_cwe.get("id")
                if not isinstance(cwe_id, bool) and isinstance(cwe_id, int) and cwe_id > 0:
                    finding.cwe = cwe_id
            # manage confidence
            confidence = self.convert_confidence(issue_confidence)
            if confidence:
                finding.scanner_confidence = confidence
            if "more_info" in item:
                finding.references = item["more_info"]
            if locations_enabled() and item["filename"]:
                finding.unsaved_locations.append(
                    LocationData.code(
                        file_path=item["filename"],
                        line=item["line_number"],
                        snippet=item.get("code") or "",
                    ),
                )

            results.append(finding)

        return results

    def convert_confidence(self, value):
        if not isinstance(value, str):
            return None
        normalized = value.lower()
        if normalized == "high":
            return 2
        if normalized == "medium":
            return 3
        if normalized == "low":
            return 6
        return None
