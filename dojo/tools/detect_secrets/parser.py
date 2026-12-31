import hashlib
import json

import dateutil.parser

from dojo.location.feature import locations_enabled
from dojo.models import Finding
from dojo.tools.locations import LocationData


class DetectSecretsParser:

    """A class that can be used to parse the detect-secrets JSON report file"""

    def get_scan_types(self):
        return ["Detect-secrets Scan"]

    def get_label_for_scan_types(self, scan_type):
        return "Detect-secrets Scan"

    def get_description_for_scan_types(self, scan_type):
        return "Import JSON output for detect-secrets scan report."

    def get_findings(self, filename, test):
        data = json.load(filename)
        dupes = {}
        find_date = None
        if data.get("generated_at"):
            find_date = dateutil.parser.parse(data["generated_at"])
        results = data.get("results") or {}
        for detect_file, items in results.items():
            if not items:
                continue
            for item in items:
                item_type = item.get("type") or ""
                file = item.get("filename") or detect_file or ""
                hashed_secret = item.get("hashed_secret") or ""
                is_verified = bool(item.get("is_verified"))
                line = item.get("line_number")
                description = "Detected potential secret with the following related data:\n"
                description += f"**Filename:** {file}\n"
                description += f"**Line:** {line}\n"
                description += f"**Type:** {item_type}\n"

                dupe_key = hashlib.sha256(
                    (item_type + file + str(line) + hashed_secret).encode("utf-8"),
                ).hexdigest()

                if dupe_key in dupes:
                    finding = dupes[dupe_key]
                    finding.nb_occurences += 1
                else:
                    finding = Finding(
                        title=item_type,
                        test=test,
                        description=description,
                        cwe=798,
                        severity="High",
                        verified=is_verified,
                        active=("is_secret" in item and item["is_secret"] is True)
                        or "is_secret" not in item,
                        file_path=file,
                        line=line,
                        nb_occurences=1,
                        false_p="is_secret" in item and item["is_secret"] is False,
                    )
                    if find_date is not None:
                        finding.date = find_date
                    if locations_enabled() and file:
                        finding.unsaved_locations.append(
                            LocationData.code(file_path=file, line=line),
                        )
                    dupes[dupe_key] = finding
        return list(dupes.values())
