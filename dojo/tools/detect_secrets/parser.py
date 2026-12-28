import hashlib
import json

import dateutil.parser

from dojo.location.feature import locations_enabled
from dojo.models import Finding, get_current_date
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
        # Default to the current date so a report without "generated_at"
        # (or with a null value) does not leave find_date unbound.
        find_date = get_current_date()
        if data.get("generated_at"):
            find_date = dateutil.parser.parse(data.get("generated_at"))
        # "results" and the per-file lists may be missing or null; treat those
        # as "no findings" instead of iterating over None.
        results = data.get("results") or {}
        for detect_file in results:
            for item in results.get(detect_file) or []:
                # Optional fields may be missing or null; fall back to empty
                # strings so building the description and dedupe key never
                # concatenates None.
                item_type = item.get("type") or ""
                file = item.get("filename") or ""
                hashed_secret = item.get("hashed_secret") or ""
                is_verified = item.get("is_verified")
                line = item.get("line_number")
                description = "Detected potential secret with the following related data:\n"
                description += "**Filename:** " + file + "\n"
                description += "**Line:** " + str(line) + "\n"
                description += "**Type:** " + item_type + "\n"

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
                        date=find_date,
                        severity="High",
                        verified=bool(is_verified),
                        active=("is_secret" in item
                        and item["is_secret"] is True)
                        or "is_secret" not in item,
                        file_path=file,
                        line=line,
                        nb_occurences=1,
                        false_p="is_secret" in item
                        and item["is_secret"] is False,
                    )
                    if locations_enabled() and file:
                        finding.unsaved_locations.append(
                            LocationData.code(file_path=file, line=line),
                        )
                    dupes[dupe_key] = finding
        return list(dupes.values())
