__author__ = "feeltheajf"

import json

from dateutil import parser

from dojo.location.feature import locations_enabled
from dojo.models import Finding
from dojo.tools.locations import LocationData


class BrakemanParser:
    def get_fields(self) -> list[str]:
        """
        Return the list of fields used in the Brakeman Parser.

        Fields:
        - title: Made by joining warning_type and message provided by Brakeman Scanner.
        - description: Made by joining filename, line number, issue confidence, code, user input, and render path provided by Brakeman Scanner.
        - severity: Set to Medium regardless of context.
        - file_path: Set to file from Brakeman Scanner.
        - line: Set to line from Brakeman Scanner.
        - date: Set to end_date from Brakeman Scanner.
        - static_finding: Set to true.
        """
        return [
            "title",
            "description",
            "severity",
            "file_path",
            "line",
            "date",
            "static_finding",
        ]

    def get_dedupe_fields(self) -> list[str]:
        """
        Return the list of fields used for deduplication in the Brakeman Parser.

        Fields:
        - title: Made by joining warning_type and message provided by Brakeman Scanner.
        - line: Set to line from Brakeman Scanner.
        - file_path: Set to file from Brakeman Scanner.
        - description: Made by joining filename, line number, issue confidence, code, user input, and render path provided by Brakeman Scanner.

        NOTE: uses legacy dedupe: ['title', 'cwe', 'line', 'file_path', 'description']
        NOTE: cwe is not provided by parser.
        """
        return [
            "title",
            "line",
            "file_path",
            "description",
        ]

    def get_scan_types(self):
        return ["Brakeman Scan"]

    def get_label_for_scan_types(self, scan_type):
        return "Brakeman Scan"

    def get_description_for_scan_types(self, scan_type):
        return "Import Brakeman Scanner findings in JSON format."

    def get_findings(self, filename, test):
        if filename is None:
            return ()

        tree = filename.read()
        try:
            data = json.loads(str(tree, "utf-8"))
        except BaseException:
            data = json.loads(tree)
        dupes = {}
        scan_info = data.get("scan_info") or {}
        end_time = scan_info.get("end_time")
        find_date = parser.parse(end_time) if end_time else None

        for item in data.get("warnings") or []:
            impact = ""
            findingdetail = ""

            warning_type = item.get("warning_type") or ""
            message = item.get("message") or ""
            title = f"{warning_type}. {message}" if warning_type and message else (warning_type or message)

            file_path = item.get("file")
            line = item.get("line")
            confidence = item.get("confidence")
            code = item.get("code")
            user_input = item.get("user_input")
            render_path = item.get("render_path")

            # Finding details information
            if file_path is not None:
                findingdetail += f"Filename: {file_path}\n"
            if line is not None:
                findingdetail += f"Line number: {line}\n"
            if confidence is not None:
                findingdetail += f"Issue Confidence: {confidence}\n\n"
            if code is not None:
                findingdetail += f"Code:\n{code}\n"
            if user_input is not None:
                findingdetail += f"User input:\n{user_input}\n"
            if render_path is not None:
                findingdetail += "Render path details:\n"
                findingdetail += json.dumps(render_path, indent=4)
            sev = "Medium"
            references = item.get("link")

            dupe_key = item.get("fingerprint") or (title, file_path, line)

            if dupe_key in dupes:
                find = dupes[dupe_key]
            else:
                dupes[dupe_key] = True

                find = Finding(
                    title=title,
                    test=test,
                    description=findingdetail,
                    severity=sev,
                    impact=impact,
                    references=references,
                    file_path=file_path,
                    line=line,
                    date=find_date,
                    static_finding=True,
                )
                if locations_enabled() and file_path:
                    find.unsaved_locations.append(
                        LocationData.code(
                            file_path=file_path,
                            line=line,
                            snippet=code or "",
                        ),
                    )

                dupes[dupe_key] = find

        return list(dupes.values())
