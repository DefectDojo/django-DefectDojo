import hashlib
import json

from dateutil import parser

from dojo.location.feature import locations_enabled
from dojo.models import Finding
from dojo.tools.locations import LocationData


class GgshieldParser:

    """A class that can be used to parse the Gitleaks JSON report files"""

    def get_scan_types(self):
        return ["Ggshield Scan"]

    def get_label_for_scan_types(self, scan_type):
        return scan_type

    def get_description_for_scan_types(self, scan_type):
        return "Import Ggshield Scan findings in JSON format."

    def get_findings(self, filename, test):
        """Converts a Ggshield report to DefectDojo findings"""
        json_data = json.load(filename)
        dupes = {}

        for scan in self.get_scans(json_data):
            # Only commit scans have the author, email and date
            extra_info = scan.get("extra_info") or {}
            findings = {
                "commit": scan.get("id") if extra_info else None,
                "author": extra_info.get("author"),
                "email": extra_info.get("email"),
                "commit_date": None,
            }
            if extra_info.get("date"):
                findings["commit_date"] = str(parser.parse(extra_info["date"])).split(" ")[0]
            for entity in scan.get("entities_with_incidents") or []:
                findings["file_path"] = entity.get("filename")
                for incident in entity.get("incidents"):
                    findings["policy"] = incident.get("policy")
                    findings["secret_key_type"] = incident.get("type")
                    findings["total_occurrences"] = incident.get("total_occurrences")
                    for item in incident.get("occurrences"):
                        self.get_items(item, findings, dupes, test)
        return list(dupes.values())

    def get_scans(self, scan):
        """
        Yields the scan and all scans inside it. A commit scan has one inner scan per commit with secrets,
        while a path scan has the secrets directly in the report and no "scans" key.
        """
        yield scan
        for inner_scan in scan.get("scans") or []:
            yield from self.get_scans(inner_scan)

    def get_items(self, item, findings, dupes, test):
        findings["match"] = item.get("match")
        findings["type"] = item.get("type")
        line_start = item.get("line_start")
        line_end = item.get("line_end")
        if line_start:
            line_start = int(line_start)
        if line_end:
            line_end = int(line_end)
        findings["line_start"] = item.get("line_start")
        findings["line_end"] = item.get("line_end")
        title = f'Hard coded {findings["secret_key_type"]} found in {findings["file_path"]}'
        severity = "High"

        if "*" in findings["match"]:
            findings["match"] = findings["match"].replace("*", "-")
        description = ""
        if findings["match"]:
            description += f'**Secret:** {findings["match"]}\n'
        if findings["type"]:
            description += f'**Type:** {findings["type"]}\n'
        if findings["file_path"]:
            description += f'**File path:** {findings["file_path"]}\n'
        if findings["commit"]:
            description += f'**Commit hash:** {findings["commit"]}\n'
        if findings["line_start"]:
            description += f'**Start line:** {findings["line_start"]}\n'
        if findings["line_end"]:
            description += f'**End line:** {findings["line_end"]}\n'
        if findings["commit_date"]:
            description += f'**Commit date:** {findings["commit_date"]}\n'
        if findings["secret_key_type"]:
            description += f'**Key type:** {findings["secret_key_type"]}\n'
        if findings["author"]:
            description += f'**Author:** {findings["author"]}\n'
        if findings["email"]:
            description += f'**Email:** {findings["email"]}\n'

        finding = Finding(
            title=title,
            test=test,
            description=description,
            cwe=798,
            severity=severity,
            file_path=findings["file_path"],
            line=findings["line_start"],
            dynamic_finding=False,
            static_finding=True,
        )
        if findings["commit_date"]:
            finding.date = findings["commit_date"]

        if locations_enabled() and findings["file_path"]:
            finding.unsaved_locations.append(
                LocationData.code(
                    file_path=findings["file_path"],
                    line=line_start,
                    end_line=line_end,
                ),
            )

        key = hashlib.md5(
            (
                title
                + findings["match"]
                + str(findings["line_start"])
                + str(findings["line_end"])
            ).encode("utf-8"), usedforsecurity=False,
        ).hexdigest()

        if key not in dupes:
            dupes[key] = finding
