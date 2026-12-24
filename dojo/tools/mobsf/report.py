import hashlib
import re

from dojo.location.feature import locations_enabled
from dojo.models import Finding
from dojo.tools.locations import LocationData


class MobSFjsonreport:

    """A class that can be used to parse the mobsfscan (https://github.com/MobSF/mobsfscan) JSON report file."""

    SEVERITY = {
        "ERROR": "High",
        "WARNING": "Medium",
        "INFO": "Low",
    }

    def get_findings(self, data, test):
        dupes = {}
        for key, item in data.get("results").items():
            metadata = item.get("metadata") or {}
            cwe_value = metadata.get("cwe")
            cwe_match = re.match(r"(cwe|CWE)-([0-9]+)", cwe_value) if isinstance(cwe_value, str) else None
            cwe = int(cwe_match.group(2)) if cwe_match else None
            masvs = metadata.get("masvs")
            owasp_mobile = metadata.get("owasp-mobile")
            description = "\n".join(
                [
                    f"**Description:** `{metadata.get('description')}`",
                    f"**OWASP MASVS:** `{masvs}`",
                    f"**OWASP Mobile:** `{owasp_mobile}`",
                ],
            )
            references = metadata.get("reference")
            severity = self.SEVERITY.get(metadata.get("severity"), "Info")

            files = []

            if item.get("files"):
                for file in item.get("files"):
                    file_path = file.get("file_path", "")
                    line = file.get("match_lines", [0])[0]
                    snippet = file.get("match_string", "")

                    files.append((file_path, line, snippet))
            else:
                files.append(("", 0, ""))

            for file_path, line, snippet in files:

                finding = Finding(
                    title=f"{key}",
                    test=test,
                    severity=severity,
                    nb_occurences=1,
                    cwe=cwe,
                    description=description,
                    references=references,
                )

                if file_path:
                    finding.file_path = file_path
                    finding.line = line
                    finding.description = f"{description}\n**Snippet:** `{snippet}`"
                    if locations_enabled():
                        finding.unsaved_locations.append(
                            LocationData.code(file_path=file_path, line=line, snippet=snippet),
                        )

                cwe_key = "" if cwe is None else str(cwe)
                dupe_key = hashlib.sha256(
                    (key + cwe_key + (masvs or "") + (owasp_mobile or "") + file_path).encode("utf-8"),
                ).hexdigest()

                if dupe_key in dupes:
                    finding = dupes[dupe_key]
                    finding.nb_occurences += 1
                else:
                    dupes[dupe_key] = finding

        return list(dupes.values())
