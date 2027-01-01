import json

from dojo.models import Finding
from dojo.utils import parse_cvss_data


class StackroxParser:

    """
    Parser for the image scan reports of StackRox / Red Hat Advanced Cluster Security (roxctl).

    roxctl image scan writes two JSON formats. --output json is a flat list of vulnerabilities,
    --output legacy-json (still the default) is the whole image with the vulnerabilities of each component.
    """

    # Red Hat severity ratings. The legacy format adds the suffix _VULNERABILITY_SEVERITY.
    SEVERITY_MAPPING = {
        "LOW": "Low",
        "MODERATE": "Medium",
        "IMPORTANT": "High",
        "CRITICAL": "Critical",
    }

    def get_scan_types(self):
        return ["StackRox Image Scan"]

    def get_label_for_scan_types(self, scan_type):
        return scan_type

    def get_description_for_scan_types(self, scan_type):
        return "Import the JSON report of 'roxctl image scan' (StackRox, Red Hat Advanced Cluster Security)."

    def get_findings(self, file, test):
        data = json.load(file)
        if not isinstance(data, dict):
            data = {}

        # An empty scan has no list of vulnerabilities, but it always has a summary
        result = data.get("result")
        if isinstance(result, dict) and ("summary" in result or "vulnerabilities" in result):
            vulnerabilities = [self.read_vulnerability(item) for item in result.get("vulnerabilities") or []]
            return self.build_findings(vulnerabilities, "", test)

        scan = data.get("scan")
        if isinstance(scan, dict):
            image = (data.get("name") or {}).get("fullName") or ""
            vulnerabilities = [
                self.read_legacy_vulnerability(component, item)
                for component in scan.get("components") or []
                for item in component.get("vulns") or []
            ]
            return self.build_findings(vulnerabilities, image, test)

        msg = (
            "This is not a JSON report of 'roxctl image scan', or the image in it was not scanned. "
            "Use the output of 'roxctl image scan --output json' or '--output legacy-json'."
        )
        raise ValueError(msg)

    def read_vulnerability(self, item):
        # The report does not say which CVSS version the score is for, so it only goes into the description
        return {
            "id": item.get("cveId"),
            "severity": item.get("cveSeverity"),
            "score": item.get("cveCVSS"),
            "link": item.get("cveInfo"),
            "advisory": item.get("advisoryId"),
            "advisory_link": item.get("advisoryInfo"),
            "component": item.get("componentName") or None,
            "version": item.get("componentVersion") or None,
            "fixed_by": item.get("componentFixedVersion"),
        }

    def read_legacy_vulnerability(self, component, item):
        advisory = item.get("advisory") or {}
        epss = item.get("epss") or {}
        fields = {
            "epss_score": epss.get("epssProbability"),
            "epss_percentile": epss.get("epssPercentile"),
            "known_exploited": item.get("cisaKev") or False,
        }
        # Fields with a default value are left out of this format. No scoreVersion means CVSS v2.
        if item.get("scoreVersion") == "V3":
            cvss_data = parse_cvss_data((item.get("cvssV3") or {}).get("vector") or "")
            fields["cvssv3"] = cvss_data.get("cvssv3")
            fields["cvssv3_score"] = cvss_data.get("cvssv3_score") or item.get("cvss")
        if item.get("state") == "FALSE_POSITIVE":
            fields["false_p"] = True
            fields["active"] = False
        return {
            "id": item.get("cve"),
            "severity": (item.get("severity") or "").removesuffix("_VULNERABILITY_SEVERITY"),
            "score": item.get("cvss"),
            "summary": item.get("summary"),
            "link": item.get("link"),
            "advisory": advisory.get("name"),
            "advisory_link": advisory.get("link"),
            "component": component.get("name") or None,
            "version": component.get("version") or None,
            "location": component.get("location"),
            "fixed_by": item.get("fixedBy"),
            "fields": fields,
        }

    def build_findings(self, vulnerabilities, image, test):
        findings = {}
        for vulnerability in vulnerabilities:
            # The same package can be in an image more than once, for example a jar in two directories
            key = (vulnerability["id"], vulnerability["component"], vulnerability["version"])
            location = vulnerability.get("location")
            finding = findings.get(key)
            if finding is None:
                findings[key] = self.build_finding(vulnerability, image, test)
            else:
                finding.nb_occurences += 1
                location_line = f"**Location:** {location}"
                if location and location_line not in finding.description.split("\n"):
                    finding.description += f"\n{location_line}"
        return list(findings.values())

    def build_finding(self, vulnerability, image, test):
        vulnerability_id = vulnerability["id"]
        component = vulnerability["component"]
        version = vulnerability["version"]
        fixed_by = vulnerability["fixed_by"]
        location = vulnerability.get("location")
        package = " ".join(part for part in (component, version) if part)

        details = [
            ("Vulnerability", vulnerability_id),
            ("Image", image),
            ("Component", package),
            ("Fixed in", fixed_by),
            ("CVSS score", vulnerability["score"]),
            ("Advisory", vulnerability["advisory"]),
            ("Location", location),
        ]
        description = "\n".join(f"**{name}:** {value}" for name, value in details if value)
        if vulnerability.get("summary"):
            description = f"{vulnerability['summary']}\n\n{description}"

        references = [link for link in (vulnerability["link"], vulnerability["advisory_link"]) if link]

        finding = Finding(
            title=f"{vulnerability_id}: {package}" if package else vulnerability_id,
            test=test,
            severity=self.SEVERITY_MAPPING.get(vulnerability["severity"], "Info"),
            description=description,
            mitigation=f"Upgrade {component} to version {fixed_by}." if fixed_by else None,
            references="\n".join(references),
            component_name=component,
            component_version=version,
            file_path=location or None,
            vuln_id_from_tool=vulnerability_id,
            fix_available=bool(fixed_by),
            fix_version=fixed_by or None,
            nb_occurences=1,
            static_finding=True,
            dynamic_finding=False,
            **vulnerability.get("fields", {}),
        )
        if vulnerability_id:
            finding.unsaved_vulnerability_ids = [vulnerability_id]
        return finding
