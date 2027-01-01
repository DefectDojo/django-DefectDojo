"""Parser for Aquasecurity trivy (https://github.com/aquasecurity/trivy) Docker images scaner"""

import json
import logging

from packageurl import PackageURL

from dojo.finding.cwe import cwe_number
from dojo.location.feature import locations_enabled
from dojo.models import Finding
from dojo.tools.locations import LocationData, split_image_reference
from dojo.utils import parse_cvss_data

logger = logging.getLogger(__name__)


def _parses_as_purl(value) -> bool:
    """Whether ``value`` is a Package URL a dependency location can be built from."""
    if not value or not isinstance(value, str):
        return False
    try:
        PackageURL.from_string(value)
    except ValueError:
        return False
    return True


TRIVY_SEVERITIES = {
    "CRITICAL": "Critical",
    "HIGH": "High",
    "MEDIUM": "Medium",
    "LOW": "Low",
    "UNKNOWN": "Info",
}

CVSS_SEVERITY_SOURCES = [
    "nvd",
    "ghsa",
    "redhat",
    "bitnami",
]


DESCRIPTION_TEMPLATE = """{title}
**Target:** {target}
**Type:** {type}
**Fixed version:** {fixed_version}

{description_text}
"""

MISC_DESCRIPTION_TEMPLATE = """**Target:** {target}
**Type:** {type}

{description}
{message}
"""

SECRET_DESCRIPTION_TEMPLATE = """{title}
**Category:** {category}
**Match:** {match}
"""  # noqa: S105

LICENSE_DESCRIPTION_TEMPLATE = """{title}
**Category:** {category}
**Package:** {package}
"""


class TrivyParser:
    def get_scan_types(self):
        return ["Trivy Scan"]

    def get_label_for_scan_types(self, scan_type):
        return "Trivy Scan"

    def get_description_for_scan_types(self, scan_type):
        return "Import trivy JSON scan report."

    def convert_cvss_score(self, raw_value):
        if raw_value is None:
            return "Info"
        val = float(raw_value)
        if val == 0:
            return "Info"
        if val < 4.0:
            return "Low"
        if val < 7.0:
            return "Medium"
        if val < 9.0:
            return "High"
        return "Critical"

    def convert_trivy_status(self, trivy_status: str) -> dict:
        """
        Determine status fields based on Trivy status

        From: https://trivy.dev/v0.54/docs/configuration/filtering/

        Trivy has a Status field based on VEX vulnerability statuses. Please not these are statuses based on the vulnerability advisories by OS vendors such as Debian, RHEL, etc.

        - `unknown`
        - `not_affected`: this package is not affected by this vulnerability on this platform
        - `affected`: this package is affected by this vulnerability on this platform, but there is no patch released yet
        - `fixed`: this vulnerability is fixed on this platform
        - `under_investigation`: it is currently unknown whether or not this vulnerability affects this package on this platform, and it is under investigation
        - `will_not_fix`: this package is affected by this vulnerability on this platform, but there is currently no intention to fix it (this would primarily be for flaws that are of Low or Moderate impact that pose no significant risk to customers)
        - `fix_deferred`: this package is affected by this vulnerability on this platform, and may be fixed in the future
        - `end_of_life`: this package has been identified to contain the impacted component, but analysis to determine whether it is affected or not by this vulnerability was not performed


        Note that vulnerabilities with the `unknown`, `not_affected` or `under_investigation` status are not detected.
        These are only defined for comprehensiveness, and you will not have the opportunity to specify these statuses.

        Some statuses are supported in limited distributions.

        |     OS     | Fixed | Affected | Under Investigation | Will Not Fix | Fix Deferred | End of Life |
        |:----------:|:-----:|:--------:|:-------------------:|:------------:|:------------:|:-----------:|
        |   Debian   |   ✓   |    ✓     |                     |              |      ✓       |      ✓      |
        |    RHEL    |   ✓   |    ✓     |          ✓          |      ✓       |      ✓       |      ✓      |
        | Other OSes |   ✓   |    ✓     |                     |              |              |             |
        """
        status_mapping = {
            "unknown": {
                # use default value for active which is usually True
                "verified": False,
            },
            "not_affected": {
                # false positive is the most appropriate status for not affected as out of scope might be interpreted as something else
                "active": False,
                "verified": True,
                "is_mitigated": True,
            },
            "affected": {
                # standard case
                "active": True,
                "verified": True,
            },
            "fixed": {
                # fixed in this context means that there is a fix available by patching/updating/upgrading the package
                # but it's still active and verified
                "active": True,
                "verified": True,
            },
            "under_investigation": {
                # no status flag in Defect Dojo to capture this, but verified is False
                "active": True,
                "verified": False,
            },
            "will_not_fix": {
                # no different from affected as Defect Dojo doesn't have a flag to capture will_not_fix by OS/Package Vendor
                # we can't set active to False as the user needs to risk accept this finding
                "active": True,
                "verified": True,
            },
            "fix_deferred": {
                # no different from affected as Defect Dojo doesn't have a flag to capture will_not_fix by OS/Package Vendor
                # we can't set active to False as the user needs to (temporarily) risk accept this finding
                "active": True,
                "verified": True,
            },
            "end_of_life": {
                # no different from affected as Defect Dojo doesn't have a flag to capture will_not_fix by OS/Package Vendor
                # we can't set active to False as the user needs to (temporarily) risk accept this finding
                "active": True,
                "verified": True,
            },
        }

        # default is to fallback to default Defect Dojo behaviour which takes scan parameters into account
        return status_mapping.get(trivy_status, {})

    def get_findings(self, scan_file, test):
        scan_data = scan_file.read()

        try:
            data = json.loads(str(scan_data, "utf-8"))
        except Exception:
            data = json.loads(scan_data)

        # Legacy format is empty
        if data is None:
            return []
        # Legacy format with results
        if isinstance(data, list):
            return self.get_result_items(test, data)
        schema_version = data.get("SchemaVersion", None)
        artifact_name = data.get("ArtifactName", "")
        cluster_name = data.get("ClusterName")
        if schema_version == 2:
            results = data.get("Results", [])
            return self.get_result_items(
                test, results, artifact_name=artifact_name, image_locations=self.image_locations(data),
            )
        if cluster_name is not None:
            findings = []
            vulnerabilities = data.get("Vulnerabilities", [])
            for service in vulnerabilities:
                namespace = service.get("Namespace")
                kind = service.get("Kind")
                name = service.get("Name")
                service_name = ""
                if namespace:
                    service_name = f"{namespace} / "
                if kind:
                    service_name += f"{kind} / "
                if name:
                    service_name += f"{name} / "
                if len(service_name) >= 3:
                    service_name = service_name[:-3]
                findings += self.get_result_items(
                    test, service.get("Results", []), service_name,
                )
            misconfigurations = data.get("Misconfigurations", [])
            for service in misconfigurations:
                namespace = service.get("Namespace")
                kind = service.get("Kind")
                name = service.get("Name")
                service_name = ""
                if namespace:
                    service_name = f"{namespace} / "
                if kind:
                    service_name += f"{kind} / "
                if name:
                    service_name += f"{name} / "
                if len(service_name) >= 3:
                    service_name = service_name[:-3]
                findings += self.get_result_items(
                    test, service.get("Results", []), service_name,
                )
            resources = data.get("Resources", [])
            for resource in resources:
                namespace = resource.get("Namespace")
                kind = resource.get("Kind")
                name = resource.get("Name")
                resource_name = ""
                if namespace:
                    resource_name = f"{namespace} / "
                if kind:
                    resource_name += f"{kind} / "
                if name:
                    resource_name += f"{name} / "
                if len(resource_name) >= 3:
                    resource_name = resource_name[:-3]
                findings += self.get_result_items(
                    test, resource.get("Results", []), resource_name,
                )
            return findings
        msg = "Schema of Trivy json report is not supported"
        raise ValueError(msg)

    def image_locations(self, data):
        """
        One Image location per digest the scanned image is known by, else one tag-only
        location, for a container_image scan. Empty for every other artifact type.
        """
        if not locations_enabled() or data.get("ArtifactType") != "container_image":
            return []
        metadata = data.get("Metadata") or {}
        tags = [tag for tag in (metadata.get("RepoTags") or []) if tag]
        digests = [digest for digest in (metadata.get("RepoDigests") or []) if digest]
        tag_by_repository = {}
        for tag_reference in tags:
            parts = split_image_reference(tag_reference)
            if parts.get("repository"):
                tag_by_repository.setdefault((parts["registry"], parts["repository"]), parts["tag"])
        locations = []
        seen = set()
        for reference in digests:
            parts = split_image_reference(reference)
            if not parts.get("repository") or parts["digest"] in seen:
                continue
            seen.add(parts["digest"])
            locations.append(
                LocationData.image(
                    registry=parts["registry"],
                    repository=parts["repository"],
                    digest=parts["digest"],
                    tag=parts["tag"] or tag_by_repository.get((parts["registry"], parts["repository"]), ""),
                ),
            )
        if locations:
            return locations
        parts = split_image_reference(data.get("ArtifactName") or (tags[0] if tags else ""))
        if not parts.get("repository"):
            return []
        return [LocationData.image(registry=parts["registry"], repository=parts["repository"], tag=parts["tag"])]

    def get_result_items(self, test, results, service_name=None, artifact_name="", image_locations=None):
        items = []
        for target_data in results:
            if (
                not isinstance(target_data, dict)
                or "Target" not in target_data
            ):
                continue
            target = target_data["Target"]

            target_target = target_data.get("Target")
            target_class = target_data.get("Class")
            target_type = target_data.get("Type")

            vulnerabilities = target_data.get("Vulnerabilities", []) or []
            for vuln in vulnerabilities:
                if not isinstance(vuln, dict):
                    continue
                try:
                    vuln_id = vuln.get("VulnerabilityID", "0")
                    package_name = vuln["PkgName"]
                    detected_severity_source = vuln.get("SeveritySource", None)
                    cvss = vuln.get("CVSS", {})
                    cvssclass = None
                    cvssv3 = None
                    cvssv3_score = None
                    cvssv4 = None
                    cvssv4_score = None
                    severity = TRIVY_SEVERITIES[vuln["Severity"]] if vuln.get("Severity") else None
                    # Iterate over the possible severity sources tom find the first match
                    for severity_source in [detected_severity_source, *CVSS_SEVERITY_SOURCES]:
                        cvssclass = cvss.get(severity_source, None)
                        if cvssclass is not None:
                            break
                    # Parse the CVSS class if it is not None
                    if cvssclass is not None:
                        # Record the CVSSv4 and the CVSSv3 data that the source gives, a vector before a bare
                        # score. The severity comes from CVSSv4 first, then CVSSv3, then the CVSSv2 score.
                        if cvss_data := parse_cvss_data(cvssclass.get("V40Vector", "")):
                            cvssv4 = cvss_data.get("cvssv4")
                            cvssv4_score = cvss_data.get("cvssv4_score")
                            if severity is None:
                                severity = cvss_data.get("severity")
                        elif (cvss_v4_score := cvssclass.get("V40Score", cvssclass.get("V4Score"))) is not None:
                            cvssv4_score = cvss_v4_score
                            if severity is None:
                                severity = self.convert_cvss_score(cvss_v4_score)
                        if cvss_data := parse_cvss_data(cvssclass.get("V3Vector", "")):
                            cvssv3 = cvss_data.get("cvssv3")
                            cvssv3_score = cvss_data.get("cvssv3_score")
                            if severity is None:
                                severity = cvss_data.get("severity")
                        elif (cvss_v3_score := cvssclass.get("V3Score")) is not None:
                            cvssv3_score = cvss_v3_score
                            if severity is None:
                                severity = self.convert_cvss_score(cvss_v3_score)
                        if severity is None and (cvss_v2_score := cvssclass.get("V2Score")) is not None:
                            severity = self.convert_cvss_score(cvss_v2_score)
                    if severity is None:
                        severity = self.convert_cvss_score(None)
                    if target_class in {"os-pkgs", "lang-pkgs"}:
                        file_path = vuln.get("PkgPath")
                        if file_path is None:
                            file_path = target_target
                    elif target_class == "config":
                        file_path = target_target
                    else:
                        file_path = None
                except KeyError as exc:
                    logger.warning("skip vulnerability due %r", exc)
                    continue
                package_version = vuln.get("InstalledVersion", "")
                references = "\n".join(vuln.get("References", []))
                mitigation = vuln.get("FixedVersion", "")
                fix_available = True
                if not mitigation:
                    fix_available = False
                impact = vuln.get("Status", "")
                status_fields = self.convert_trivy_status(vuln.get("Status", ""))
                # NVD also uses placeholders without a number, such as NVD-CWE-noinfo
                cwes = [number for cwe_id in vuln.get("CweIDs") or [] if (number := cwe_number(cwe_id)) is not None]
                cwe = cwes[0] if cwes else 0
                vul_type = target_data.get("Type", "")
                title = f"{vuln_id} {package_name} {package_version}"
                description = DESCRIPTION_TEMPLATE.format(
                    title=vuln.get("Title", ""),
                    target=target,
                    type=vul_type,
                    fixed_version=mitigation,
                    description_text=vuln.get("Description", ""),
                )
                finding = Finding(
                    test=test,
                    title=title,
                    cwe=cwe,
                    severity=severity,
                    file_path=file_path,
                    references=references,
                    description=description,
                    impact=impact,
                    mitigation=mitigation,
                    component_name=package_name,
                    component_version=package_version,
                    cvssv3=cvssv3,
                    cvssv3_score=cvssv3_score,
                    cvssv4=cvssv4,
                    cvssv4_score=cvssv4_score,
                    static_finding=True,
                    dynamic_finding=False,
                    fix_available=fix_available,
                    service=service_name,
                    **status_fields,
                )
                finding.unsaved_tags = [tag for tag in (vul_type, target_class) if tag]

                # Persist the full list of CWEs via the Finding_CWE relation
                if cwes:
                    finding.unsaved_cwes = cwes

                if vuln_id:
                    finding.unsaved_vulnerability_ids = [vuln_id]

                # Trivy names the exact package with a Package URL in PkgIdentifier; older
                # reports have none, and a PURL that does not parse is no better, so both fall
                # back to the bare name and version.
                purl = (vuln.get("PkgIdentifier") or {}).get("PURL")
                if locations_enabled() and _parses_as_purl(purl):
                    finding.unsaved_locations.append(LocationData.dependency(purl=purl, file_path=file_path))
                elif locations_enabled() and package_name and package_version:
                    finding.unsaved_locations.append(
                        LocationData.dependency(name=package_name, version=package_version, file_path=file_path),
                    )

                items.append(finding)

            misconfigurations = target_data.get("Misconfigurations", [])
            for misconfiguration in misconfigurations:
                misc_id = misconfiguration.get("ID", None)
                misc_avdid = misconfiguration.get("AVDID", misc_id)
                misc_title = misconfiguration.get("Title", "Unknown Misconfiguration")
                misc_type = misconfiguration.get("Type")
                misc_description = misconfiguration.get("Description", "")
                misc_message = misconfiguration.get("Message", "")
                misc_resolution = misconfiguration.get("Resolution")
                misc_severity = misconfiguration.get("Severity", "Low")
                misc_primary_url = misconfiguration.get("PrimaryURL")
                misc_references = misconfiguration.get("References", [])
                causemeta = misconfiguration.get("CauseMetadata", {})
                cause_code = causemeta.get("Code", {})
                cause_lines = cause_code.get("Lines", [])
                string_lines_table = self.get_lines_as_string_table(cause_lines)
                if string_lines_table:
                    misc_message += "\n" + string_lines_table
                description = MISC_DESCRIPTION_TEMPLATE.format(
                    target=target_target,
                    type=misc_type,
                    description=misc_description,
                    message=misc_message,
                )
                refs = []
                if misc_primary_url:
                    refs.append(misc_primary_url)
                refs.extend(r for r in misc_references if r != misc_primary_url)
                references = "\n".join(refs) if refs else None
                severity = TRIVY_SEVERITIES.get(misc_severity, "Info")
                file_path = target_target
                finding = Finding(
                    test=test,
                    title=f"{misc_id} - {misc_title}",
                    severity=severity,
                    description=description,
                    mitigation=misc_resolution,
                    references=references,
                    url=misc_primary_url,
                    file_path=file_path,
                    impact=misc_description,
                    fix_available=True,
                    static_finding=True,
                    dynamic_finding=False,
                    service=service_name,
                )
                if misc_avdid:
                    finding.unsaved_vulnerability_ids = []
                    finding.unsaved_vulnerability_ids.append(misc_avdid)
                finding.unsaved_tags = [tag for tag in (target_type, target_class) if tag]
                if locations_enabled() and file_path:
                    finding.unsaved_locations.append(
                        LocationData.code(file_path=file_path),
                    )
                items.append(finding)

            secrets = target_data.get("Secrets", [])
            for secret in secrets:
                secret_category = secret.get("Category")
                secret_title = secret.get("Title")
                secret_severity = secret.get("Severity")
                secret_match = secret.get("Match")
                secret_start_line = secret.get("StartLine")

                title = f"Secret detected in {target_target} - {secret_title}"
                description = SECRET_DESCRIPTION_TEMPLATE.format(
                    title=secret_title,
                    category=secret_category,
                    match=secret_match,
                )
                severity = TRIVY_SEVERITIES[secret_severity]

                finding = Finding(
                    test=test,
                    title=title,
                    severity=severity,
                    description=description,
                    file_path=target_target,
                    line=secret_start_line,
                    static_finding=True,
                    dynamic_finding=False,
                    fix_available=True,
                    service=service_name,
                )
                finding.unsaved_tags = [tag for tag in (target_class,) if tag]
                if locations_enabled() and target_target:
                    finding.unsaved_locations.append(
                        LocationData.code(file_path=target_target, line=secret_start_line),
                    )
                items.append(finding)

            licenses = target_data.get("Licenses", [])
            for lic in licenses:
                license_severity = lic.get("Severity")
                license_category = lic.get("Category")
                license_pkgname = lic.get("PkgName")
                license_filepath = lic.get("FilePath")
                license_name = lic.get("Name")
                license_confidence = lic.get("Confidence")
                license_link = lic.get("Link")

                title = f"License detected in {target_target} - {license_name}"
                description = LICENSE_DESCRIPTION_TEMPLATE.format(
                    title=license_name,
                    category=license_category,
                    package=license_pkgname,
                )
                severity = TRIVY_SEVERITIES[license_severity]

                finding = Finding(
                    test=test,
                    title=title,
                    severity=severity,
                    description=description,
                    file_path=license_filepath,
                    scanner_confidence=license_confidence,
                    url=license_link,
                    static_finding=True,
                    dynamic_finding=False,
                    fix_available=True,
                    service=service_name,
                )
                finding.unsaved_tags = [tag for tag in (target_class,) if tag]
                items.append(finding)

        # Only touch unsaved_locations when there is an image to attach: with locations off a
        # finding has no such attribute until a parser sets it.
        for finding in items if image_locations else []:
            finding.unsaved_locations.extend(image_locations)
        return items

    def get_lines_as_string_table(self, lines):
        if lines is None:
            return ""
        # Define column headers
        headers = ["Number", "Content"]

        # Create the header row
        header_row = "\t".join(headers)

        # Create the table string
        table_string = f"{header_row}\n"
        for item in lines:
            row = "\t".join(str(item.get(header, "")) for header in headers)
            table_string += f"{row}\n"

        return table_string
