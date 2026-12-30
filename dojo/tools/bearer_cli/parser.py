import json

from dojo.location.feature import locations_enabled
from dojo.models import Finding
from dojo.tools.locations import LocationData


class BearerCLIParser:

    """Bearer CLI tool is a SAST scanner for multiple languages"""

    def get_scan_types(self):
        return ["Bearer CLI"]

    def get_label_for_scan_types(self, scan_type):
        return "Bearer CLI"

    def get_description_for_scan_types(self, scan_type):
        return "Bearer CLI report file can be imported in JSON format (option -f json)."

    def get_findings(self, file, test):
        data = json.load(file)

        items = []
        dupes = set()

        for content in data:
            # Bearer also has a "warning" level, which DefectDojo does not
            # have, so it (and anything unknown) becomes Info.
            severity = content.capitalize()
            if severity not in Finding.SEVERITIES:
                severity = "Info"
            for bearerfinding in data[content]:

                if bearerfinding["fingerprint"] in dupes:
                    continue
                dupes.add(bearerfinding["fingerprint"])

                cwe_ids = bearerfinding.get("cwe_ids") or []
                snippet = bearerfinding.get("snippet") or bearerfinding.get("code_extract") or ""
                finding = Finding(
                    title=bearerfinding["title"] + " in " + bearerfinding["filename"] + ":" + str(bearerfinding["line_number"]),
                    test=test,
                    description=bearerfinding["description"] + "\n Detected code snippet: \n" + snippet,
                    severity=severity,
                    cwe=cwe_ids[0] if cwe_ids else None,
                    static_finding=True,
                    dynamic_finding=False,
                    references=bearerfinding["documentation_url"],
                    file_path=bearerfinding["filename"],
                    line=bearerfinding["line_number"],
                    sast_sink_object=bearerfinding["sink"],
                    sast_source_object=bearerfinding["source"],
                    sast_source_line=bearerfinding["source"]["start"],
                    sast_source_file_path=bearerfinding["filename"],
                    vuln_id_from_tool=bearerfinding["id"],
                    # the fingerprint is not constant over time, but because it's not used for dedupe it's safe and useful to set it
                    unique_id_from_tool=bearerfinding["fingerprint"],
                )
                if locations_enabled() and bearerfinding["filename"]:
                    finding.unsaved_locations.append(
                        LocationData.code(
                            file_path=bearerfinding["filename"],
                            line=bearerfinding["line_number"],
                            snippet=snippet,
                            source_file_path=bearerfinding["filename"],
                            source_line=bearerfinding["source"]["start"],
                        ),
                    )
                if cwe_ids:
                    finding.unsaved_cwes = cwe_ids

                items.append(finding)

        return items
