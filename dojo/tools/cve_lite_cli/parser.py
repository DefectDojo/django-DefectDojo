import json
import logging
from typing import NoReturn

from dojo.models import Finding
from dojo.utils import parse_cvss_data

logger = logging.getLogger(__name__)

SEVERITY_MAP = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "moderate": "Medium",
    "low": "Low",
    "info": "Info",
}
DEFAULT_SEVERITY = "Info"


def _invalid_report(message: str) -> NoReturn:
    # The importer converts ValueError into a validation error; TypeError would become a 500.
    raise ValueError(message)


class CveLiteCliParser:

    """Parses the JSON report of `cve-lite . --json` (OWASP CVE Lite CLI)."""

    def get_scan_types(self):
        return ["CVE Lite CLI Scan"]

    def get_label_for_scan_types(self, scan_type):
        return "CVE Lite CLI Scan"

    def get_description_for_scan_types(self, scan_type):
        return "Import the JSON report of OWASP CVE Lite CLI (`cve-lite . --json`)."

    def get_fields(self) -> list[str]:
        """
        Return the list of fields used in the CVE Lite CLI Parser.

        Fields:
        - title: Affected package, followed by the advisory summary.
        - severity: Mapped from the advisory severity; taken from the CVSS vector when the advisory reports "unknown".
        - description: Advisory summary, package, installed version, relationship, dependency paths and priority signal.
        - mitigation: The recommended action and the fix command from the report.
        - component_name: package from the report's finding.
        - component_version: version from the report's finding.
        - vuln_id_from_tool: The advisory id (for example a GHSA id).
        - cvssv3 / cvssv3_score / cvssv4 / cvssv4_score: Parsed from the advisory's CVSS vector.
        - epss_score / epss_percentile: From the report's EPSS entry for the advisory's CVE.
        - fix_available / fix_version: From the validated first fixed version.
        - file_path: The lockfile the report was built from.
        - references: The advisory's page on osv.dev.
        - static_finding: True - CVE Lite CLI reads the lockfile.
        """
        return [
            "title",
            "severity",
            "description",
            "mitigation",
            "component_name",
            "component_version",
            "vuln_id_from_tool",
            "cvssv3",
            "cvssv3_score",
            "cvssv4",
            "cvssv4_score",
            "epss_score",
            "epss_percentile",
            "fix_available",
            "fix_version",
            "file_path",
            "references",
            "static_finding",
        ]

    def get_dedupe_fields(self) -> list[str]:
        """
        Return the list of fields used for deduplication in the CVE Lite CLI Parser.

        Fields:
        - component_name: package from the report's finding.
        - component_version: the installed version the advisory matched.
        - vuln_id_from_tool: the advisory id, which is stable per advisory.
        """
        return ["component_name", "component_version", "vuln_id_from_tool"]

    def get_findings(self, file, test):
        try:
            data = json.load(file)
        except json.JSONDecodeError as exc:
            msg = f"Invalid JSON in CVE Lite CLI report: {exc}"
            raise ValueError(msg) from exc
        if not isinstance(data, dict) or not isinstance(data.get("findings"), list):
            msg = (
                "A CVE Lite CLI report is a JSON object with a 'findings' array, "
                "as written by `cve-lite . --json`."
            )
            _invalid_report(msg)

        lockfile = self.lockfile_name(data)
        findings = {}
        for entry in data["findings"]:
            if not isinstance(entry, dict):
                continue
            package = entry.get("package") or None
            version = entry.get("version") or None
            epss_by_cve = self.epss_by_cve(entry)
            for advisory in entry.get("vulnerabilities") or []:
                if not isinstance(advisory, dict):
                    continue
                # One report entry is a package version with every advisory that matched it. Each
                # advisory has its own identifiers, severity and CVSS vector, so each is a finding.
                key = (package, version, advisory.get("id"))
                if key not in findings:
                    findings[key] = self.build_finding(entry, advisory, package, version, epss_by_cve, lockfile, test)
        if not findings:
            logger.info("CVE Lite CLI report contains no vulnerability findings")
        return list(findings.values())

    def lockfile_name(self, data):
        fix_commands = data.get("suggestedFixCommands")
        if isinstance(fix_commands, dict):
            return fix_commands.get("sourceLabel") or None
        return None

    def epss_by_cve(self, entry):
        scores = {}
        for score in entry.get("epssScores") or []:
            if isinstance(score, dict) and score.get("cve"):
                scores[score["cve"]] = score
        return scores

    def build_finding(self, entry, advisory, package, version, epss_by_cve, lockfile, test):
        identifier = advisory.get("id") or None
        summary = advisory.get("summary") or identifier or "Unnamed advisory"
        aliases = [alias for alias in advisory.get("aliases") or [] if isinstance(alias, str) and alias]
        cvss = parse_cvss_data(advisory.get("cvssScore")) if isinstance(advisory.get("cvssScore"), str) else {}
        fix_version = entry.get("validatedFirstFixedVersion") or entry.get("firstFixedVersion") or None

        finding = Finding(
            test=test,
            title=f"{package}: {summary}" if package else summary,
            severity=self.severity(advisory, cvss),
            description=self.build_description(entry, summary, package, version),
            mitigation=self.build_mitigation(entry),
            component_name=package,
            component_version=version,
            vuln_id_from_tool=identifier,
            file_path=lockfile,
            references=f"https://osv.dev/vulnerability/{identifier}" if identifier else None,
            fix_available=bool(fix_version),
            fix_version=fix_version,
            # CVE Lite CLI reads the lockfile; it does not exercise the application.
            static_finding=True,
            dynamic_finding=False,
        )
        if cvss.get("cvssv3"):
            finding.cvssv3 = cvss["cvssv3"]
            finding.cvssv3_score = cvss.get("cvssv3_score")
        if cvss.get("cvssv4"):
            finding.cvssv4 = cvss["cvssv4"]
            finding.cvssv4_score = cvss.get("cvssv4_score")
        # EPSS is reported per CVE, and the advisory names its CVE among the aliases.
        for alias in aliases:
            if (score := epss_by_cve.get(alias)) is not None:
                finding.epss_score = score.get("epss")
                finding.epss_percentile = score.get("percentile")
                break
        vulnerability_ids = list(dict.fromkeys([*([identifier] if identifier else []), *aliases]))
        if vulnerability_ids:
            finding.unsaved_vulnerability_ids = vulnerability_ids
        return finding

    def severity(self, advisory, cvss):
        raw = (advisory.get("severity") or "").lower()
        if raw in SEVERITY_MAP:
            return SEVERITY_MAP[raw]
        # Some advisories carry a CVSS vector but no severity label ("unknown" in the report).
        from_cvss = (cvss.get("severity") or "").capitalize()
        if from_cvss in Finding.SEVERITIES:
            return from_cvss
        return DEFAULT_SEVERITY

    def build_description(self, entry, summary, package, version):
        parts = [summary]
        if package:
            parts.append(f"**Package:** {package}")
        if version:
            parts.append(f"**Installed version:** {version}")
        if ecosystem := entry.get("ecosystem"):
            parts.append(f"**Ecosystem:** {ecosystem}")
        if relationship := entry.get("relationship"):
            parts.append(f"**Relationship:** {relationship}")
        if entry.get("dev") is True:
            parts.append("**Development dependency:** yes")
        if paths := self.dependency_paths(entry):
            # The path tells a reader whether they can upgrade the package directly or have to
            # go through a parent dependency.
            parts.append(f"**Dependency paths:** {', '.join(paths)}")
        if priority := entry.get("prioritySignal"):
            parts.append(f"**Priority signal:** {priority}")
        return "\n".join(parts)

    def dependency_paths(self, entry):
        paths = []
        for path in entry.get("dependencyPaths") or []:
            if isinstance(path, list) and (joined := " > ".join(str(step) for step in path)) and joined not in paths:
                paths.append(joined)
        return paths

    def build_mitigation(self, entry):
        parts = []
        if action := entry.get("recommendedAction"):
            parts.append(action)
        if command := entry.get("runnableFixCommand"):
            parts.append(f"Fix command: `{command}`")
        return "\n".join(parts) or None
