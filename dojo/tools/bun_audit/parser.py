import json

from dojo.models import Finding

# The npm registry advisory endpoint labels severities this way; bun passes them through unchanged.
SEVERITY_MAP = {
    "critical": "Critical",
    "high": "High",
    "moderate": "Medium",
    "low": "Low",
    "info": "Info",
}
DEFAULT_SEVERITY = "Medium"


class BunAuditParser:

    """Parses the JSON report of `bun audit --json`."""

    def get_scan_types(self):
        return ["Bun Audit Scan"]

    def get_label_for_scan_types(self, scan_type):
        return "Bun Audit Scan"

    def get_description_for_scan_types(self, scan_type):
        return (
            "Import the JSON report of `bun audit --json`. Bun prints the npm registry advisory "
            "response, an object keyed by package name, not the npm v6 'advisories' or the "
            "npm 7+ 'vulnerabilities' envelope."
        )

    def get_fields(self) -> list[str]:
        """
        Return the list of fields used in the Bun Audit Parser.

        Fields:
        - title: Advisory title, prefixed with the affected package.
        - severity: Mapped from the registry severity (critical/high/moderate/low/info).
        - description: Advisory title, the vulnerable range, the advisory URL and the CVSS vector.
        - mitigation: The vulnerable range to move the package out of.
        - component_name: The package the advisory applies to.
        - cwe: Parsed from the first entry of the advisory's "CWE-nnn" list.
        - vuln_id_from_tool: The GHSA id taken from the advisory URL.
        - references: Advisory URL.
        - cvssv3: The CVSS vector when the registry reports one.
        - cvssv3_score: The score the registry reports alongside that vector, and only then.
        - static_finding: True - bun audit reads the lock file.

        NOTE: `bun audit --json` prints the registry response, which carries the vulnerable
        range but not the version bun matched, so component_version is not available from the
        report and stays empty. GHSA identifiers are reported through
        unsaved_vulnerability_ids; the registry response carries no CVE field.
        """
        return [
            "title",
            "severity",
            "description",
            "mitigation",
            "component_name",
            "cwe",
            "vuln_id_from_tool",
            "references",
            "cvssv3",
            "cvssv3_score",
            "static_finding",
        ]

    def get_dedupe_fields(self) -> list[str]:
        """
        Return the list of fields used for deduplication in the Bun Audit Parser.

        Fields:
        - component_name: The package the advisory applies to.
        - vuln_id_from_tool: The GHSA id, which is stable per advisory.

        component_version is deliberately absent: the report does not carry the matched version,
        so including it would dedupe nothing and would split findings once a version is known.
        """
        return ["component_name", "vuln_id_from_tool"]

    def get_findings(self, filename, test):
        data = json.load(filename)
        if not isinstance(data, dict):
            msg = (
                "A bun audit report is a JSON object keyed by package name; "
                f"got {type(data).__name__}."
            )
            raise TypeError(msg)

        findings = {}
        for package, advisories in data.items():
            if not isinstance(advisories, list):
                continue
            for advisory in advisories:
                if not isinstance(advisory, dict):
                    continue
                identifier = self.advisory_identifier(advisory)
                # The same advisory can be listed twice for one package; it is still one finding.
                key = (package, identifier)
                if key not in findings:
                    findings[key] = self.build_finding(package, advisory, identifier, test)
        return list(findings.values())

    def advisory_identifier(self, advisory):
        """The GHSA id from the advisory URL, falling back to the numeric advisory id."""
        url = advisory.get("url") or ""
        ghsa = url.rsplit("/", 1)[-1] if url else ""
        if ghsa.startswith("GHSA-"):
            return ghsa
        return str(advisory.get("id") or "")

    def build_finding(self, package, advisory, identifier, test):
        title = advisory.get("title") or "Unnamed advisory"
        severity = SEVERITY_MAP.get((advisory.get("severity") or "").lower(), DEFAULT_SEVERITY)
        vulnerable = advisory.get("vulnerable_versions") or ""

        finding = Finding(
            test=test,
            title=f"{package}: {title}" if package else title,
            severity=severity,
            description=self.build_description(package, advisory),
            mitigation=(
                f"Upgrade {package} to a version outside {vulnerable}."
                if vulnerable
                else f"Upgrade {package} to a version that is not affected."
            ),
            component_name=package or None,
            cwe=self.parse_cwe(advisory.get("cwe")),
            vuln_id_from_tool=identifier or None,
            references=advisory.get("url") or None,
            # bun audit reads the lock file; it does not exercise the application.
            static_finding=True,
            dynamic_finding=False,
        )
        cvss = advisory.get("cvss") or {}
        # The registry writes {"score": 0, "vectorString": null} when it has no CVSS for an
        # advisory. That zero is the absence of a measurement, not a measured zero, so neither
        # field is filled unless there is a vector to carry the score.
        if isinstance(cvss, dict) and (vector := cvss.get("vectorString")):
            finding.cvssv3 = vector
            if (score := cvss.get("score")) is not None:
                finding.cvssv3_score = score
        if identifier.startswith("GHSA-"):
            # The registry response has no CVE field, so the GHSA id is the only public identifier.
            finding.unsaved_vulnerability_ids = [identifier]
        return finding

    def parse_cwe(self, raw):
        """The advisory reports CWEs as a list of strings such as "CWE-1321"; DefectDojo wants a number."""
        if not isinstance(raw, list):
            return None
        for entry in raw:
            if isinstance(entry, str) and entry.upper().startswith("CWE-"):
                number = entry[4:].strip()
                if number.isdigit():
                    return int(number)
        return None

    def build_description(self, package, advisory):
        parts = [advisory.get("title") or "Unnamed advisory"]
        if package:
            parts.append(f"**Package:** {package}")
        if vulnerable := advisory.get("vulnerable_versions"):
            parts.append(f"**Vulnerable versions:** {vulnerable}")
        if identifier := self.advisory_identifier(advisory):
            parts.append(f"**Advisory:** {identifier}")
        cvss = advisory.get("cvss") or {}
        if isinstance(cvss, dict) and (vector := cvss.get("vectorString")):
            score = cvss.get("score")
            parts.append(f"**CVSS:** {score} ({vector})" if score is not None else f"**CVSS:** {vector}")
        return "\n".join(parts)
