import contextlib
import json
from datetime import UTC, datetime

from dateutil import parser as date_parser

from dojo.finding.cwe import cwe_number
from dojo.location.feature import locations_enabled
from dojo.models import Endpoint, Finding
from dojo.tools.locations import LocationData
from dojo.utils import parse_cvss_data


class AWSInspector2Parser:

    """Import AWS Inspector2 json."""

    def get_scan_types(self):
        return ["AWS Inspector2 Scan"]

    def get_label_for_scan_types(self, scan_type):
        return "AWS Inspector2 Scan"

    def get_description_for_scan_types(self, scan_type):
        return "AWS Inspector2 report file can be imported in JSON format (aws inspector2 list-findings)."

    def get_findings(self, file, test):
        tree = json.load(file)
        raw_findings = tree.get("findings", None)
        if not isinstance(raw_findings, list):
            msg = "Incorrect Inspector2 report format"
            raise TypeError(msg)
        self.test = test
        findings = []
        for raw_finding in raw_findings:
            finding = self.get_base_finding(raw_finding)
            # type specific details
            finding_type = raw_finding.get("type", None)
            if finding_type == "PACKAGE_VULNERABILITY":
                finding = self.get_package_vulnerability(finding, raw_finding)
            elif finding_type == "CODE_VULNERABILITY":
                finding = self.get_code_vulnerability(finding, raw_finding)
            elif finding_type == "NETWORK_REACHABILITY":
                finding = self.get_network_reachability(finding, raw_finding)
            else:
                msg = "Incorrect Inspector2 report format"
                raise TypeError(msg)
            # Attempt to get CVSS details
            finding = self.get_cvss_details(finding, raw_finding)
            # process the endpoints
            finding = self.process_endpoints(finding, raw_finding)
            findings.append(finding)

        return findings

    def get_severity(self, severity_string):
        if severity_string == "UNTRIAGED":
            severity_string = "Info"
        return severity_string.title()

    def get_base_finding(self, raw_finding: dict) -> Finding:
        # basic fields
        finding_id = raw_finding.get("findingArn")
        title = raw_finding.get("title", "The title could not be identified...")
        description = ""
        if (aws_account := raw_finding.get("awsAccountId")) is not None:
            description += f"**AWS Account**: {aws_account}\n"
        if finding_id is not None:
            description += f"**Finding ARN**: {finding_id}\n"
        if (inspector_score := raw_finding.get("inspectorScore")) is not None:
            description += f"Inspector score: {inspector_score}\n"
        if (discovered_at := raw_finding.get("firstObservedAt")) is not None:
            description += f"Discovered at: {discovered_at}\n"
        if (last_seen_at := raw_finding.get("lastObservedAt")) is not None:
            description += f"Last seen: {last_seen_at}\n"
        if (orig_description := raw_finding.get("description")) is not None:
            description += f"Original description: \n{orig_description}\n"
        finding = Finding(
            title=title,
            test=self.test,
            description=description,
            severity=self.get_severity(raw_finding.get("severity", "Info")),
            unique_id_from_tool=finding_id,
            static_finding=True,
            dynamic_finding=False,
        )
        # set mitigation status
        if raw_finding.get("status", "ACTIVE") == "ACTIVE":
            mitigated = None
            is_mitigated = False
            active = True
        else:
            is_mitigated = True
            active = False
            if (last_observed := raw_finding.get("lastObservedAt")) is not None:
                mitigated = date_parser.parse(last_observed)
            else:
                mitigated = datetime.now(UTC)
        finding.active = active
        finding.is_mitigated = is_mitigated
        finding.mitigated = mitigated
        # EPSS
        finding.epss_score = raw_finding.get("epss", {}).get("score", None)

        return finding

    def get_cvss_details(self, finding: Finding, raw_finding: dict) -> Finding:
        cvss_details = raw_finding.get("inspectorScoreDetails", {}).get("adjustedCvss", {})
        if cvss_vector := cvss_details.get("scoringVector"):
            if cvss_data := parse_cvss_data(cvss_vector):
                finding.cvssv2 = cvss_data.get("cvssv2")
                finding.cvssv3 = cvss_data.get("cvssv3")
                finding.cvssv4 = cvss_data.get("cvssv4")

        return finding

    def get_package_vulnerability(self, finding: Finding, raw_finding: dict) -> Finding:
        vulnerability_details = raw_finding.get("packageVulnerabilityDetails", {})
        vulnerable_packages = vulnerability_details.get("vulnerablePackages", [])
        vulnerability_packages_descriptions = "\n".join(
            [
                (
                    f"*Vulnerable package*: {vulnerability_package.get('name', 'N/A')}\n"
                    f"\tpackage manager: {vulnerability_package.get('packageManager', 'N/A')}\n"
                    f"\tversion: {vulnerability_package.get('version', 'N/A')}\n"
                    f"\tfixed version: {vulnerability_package.get('fixedInVersion', 'N/A')}\n"
                    f"\tremediation: {vulnerability_package.get('remediation', 'N/A')}\n"
                )
                for vulnerability_package in vulnerable_packages
            ],
        )
        if (vulnerability_id := vulnerability_details.get("vulnerabilityId", None)) is not None:
            finding.unsaved_vulnerability_ids = [vulnerability_id]
        vulnerability_source = vulnerability_details.get("source")
        vulnerability_source_url = vulnerability_details.get("sourceUrl")
        # component name/version/file_path from the first vulnerable package
        if vulnerable_packages:
            finding.component_name = vulnerable_packages[0].get("name")
            finding.component_version = vulnerable_packages[0].get("version")
            finding.file_path = vulnerable_packages[0].get("filePath")
            if locations_enabled() and finding.component_name:
                finding.unsaved_locations.append(
                    LocationData.dependency(
                        name=finding.component_name,
                        version=finding.component_version or "",
                        file_path=finding.file_path or "",
                    ),
                )
        # reference URLs from the advisory
        reference_urls = vulnerability_details.get("referenceUrls", [])
        if reference_urls:
            finding.references = "\n".join(reference_urls)
        # publish date from when the vendor first created the advisory
        if vendor_created_at := vulnerability_details.get("vendorCreatedAt"):
            with contextlib.suppress(ValueError):
                finding.publish_date = date_parser.parse(vendor_created_at).date()
        # CVSS v3 base score from the vendor-supplied CVSS entries
        for cvss_entry in vulnerability_details.get("cvss", []):
            if str(cvss_entry.get("version", "")).startswith("3") and cvss_entry.get("baseScore") is not None:
                finding.cvssv3_score = float(cvss_entry["baseScore"])
                break
        # populate description fields
        if vulnerability_source is not None and vulnerability_source_url is not None:
            finding.url = vulnerability_source_url
            finding.description += (
                "\n**Additional info**\n"
                f"Vulnerability info from: {vulnerability_source} {vulnerability_source_url}\n"
                "Affected packages:\n"
                f"{vulnerability_packages_descriptions}\n"
            )

        return finding

    def get_code_vulnerability(self, finding: Finding, raw_finding: dict) -> Finding:
        code_details = raw_finding.get("codeVulnerabilityDetails") or {}
        cwes = code_details.get("cwes") or []
        detector_id = code_details.get("detectorId", "N/A")
        detector_name = code_details.get("detectorName", "N/A")
        file_path_info = code_details.get("filePath") or {}
        # filePath already ends with the file name
        file_path = file_path_info.get("filePath", None)
        start_line = file_path_info.get("startLine", None)
        end_line = file_path_info.get("endLine", None)
        detector_tags = ", ".join(code_details.get("detectorTags") or [])
        reference_urls = ", ".join(code_details.get("referenceUrls") or [])
        rule_id = code_details.get("ruleId", "N/A")
        layer_arn = code_details.get("sourceLambdaLayerArn", "N/A")
        string_cwes = ", ".join(cwes)
        # populate fields
        finding.cwe = cwe_number(cwes[0]) if cwes else None
        if cwes:
            finding.unsaved_cwes = cwes
        finding.file_path = file_path
        finding.sast_source_file_path = file_path
        finding.line = start_line
        finding.sast_source_line = start_line
        if locations_enabled() and finding.file_path:
            finding.unsaved_locations.append(
                LocationData.code(file_path=finding.file_path, line=start_line, end_line=end_line),
            )
        if start_line is None:
            start_line = "N/A"
        if end_line is None:
            end_line = "N/A"
        finding.description += (
            "\n**Additional info**\n"
            f"CWEs: {string_cwes}\n"
            f"Vulnerability info from: {detector_id} {detector_name}\n"
            f"Rule: {rule_id}\n"
            f"Lines: {start_line} - {end_line}\n"
            f"Tags: {detector_tags or 'N/A'}\n"
            f"URLs: {reference_urls or 'N/A'}\n"
            f"Lambda layer ARN: {layer_arn}\n"
        )

        return finding

    def get_network_reachability(self, finding: Finding, raw_finding: dict) -> Finding:
        network_details = raw_finding.get("networkReachabilityDetails") or {}
        network_path_info = network_details.get("networkPath") or {}
        network_path_steps = network_path_info.get("steps") or []
        steps_descriptions = "\n".join(
            [
                f"{step_number}: {step.get('componentId', 'N/A')} {step.get('componentType', 'N/A')}"
                for step_number, step in enumerate(network_path_steps)
            ],
        )
        open_port_range_info = network_details.get("openPortRange") or {}
        port_range_start = open_port_range_info.get("begin", "N/A")
        port_range_end = open_port_range_info.get("end", "N/A")
        protocol = network_details.get("protocol", "N/A")
        finding.description += (
            "\n**Additional info**\n"
            f"protocol {protocol}, port range {port_range_start} - {port_range_end}\n"
            f"steps:\n{steps_descriptions}\n"
        )

        return finding

    def process_endpoints(self, finding: Finding, raw_finding: dict) -> Finding:
        impact = []
        endpoints = []
        for resource_info in raw_finding.get("resources", {}):
            resource_type = resource_info.get("type", None)
            resource_id = resource_info.get("id", "N/A")
            resource_details = resource_info.get("details", {})
            endpoint_host = f"{resource_type}_{resource_id}".replace(":", "_").replace("/", "_")
            if resource_type == "AWS_EC2_INSTANCE":
                aws_account = raw_finding.get("awsAccountId")
                resource_region = resource_info.get("region", "N/A")
                endpoint_host = resource_id
                ec2_instance_details = resource_details.get("awsEc2Instance", None)
                if ec2_instance_details:
                    impact.extend(
                        (
                            f"ARN: {resource_id}",
                            f"Image ID: {ec2_instance_details.get('imageId', 'N/A')}",
                            f"IPv4 address: {ec2_instance_details.get('ipV4Addresses', 'N/A')}",
                            f"Subnet: {ec2_instance_details.get('subnetId', 'N/A')}",
                            f"VPC: {ec2_instance_details.get('vpcId', 'N/A')}",
                            f"Region: {resource_region}",
                            f"AWS Account: {aws_account}",
                            f"Launched at: {ec2_instance_details.get('launchedAt', 'N/A')}",
                            "---",
                        ),
                    )
            elif resource_type == "AWS_ECR_CONTAINER_IMAGE":
                image_id = resource_id.split("repository/")[1].replace("sha256:", "").replace("/", "-")
                endpoint_host = image_id
                ecr_image_details = resource_details.get("awsEcrContainerImage", None)
                if ecr_image_details:
                    impact.extend(
                        (
                            f"ARN: {resource_id}",
                            f"Registry: {ecr_image_details.get('registry', 'N/A')}",
                            f"Repository: {ecr_image_details.get('repositoryName', 'N/A')}",
                            f"Hash: {ecr_image_details.get('imageHash', 'N/A')}",
                            f"Author: {ecr_image_details.get('author', 'N/A')}",
                            f"Pushed at: {ecr_image_details.get('pushedAt', 'N/A')}",
                            f"Image tags: {','.join(ecr_image_details.get('imageTags', []))}",
                            "---",
                        ),
                    )
            elif resource_type == "AWS_ECR_REPOSITORY":
                # no corresponding
                # key present in
                # https://docs.aws.amazon.com/inspector/v2/APIReference/API_ResourceDetails.html
                pass
            elif resource_type == "AWS_LAMBDA_FUNCTION":
                lambda_id = resource_id.split("function:")[1].replace(":", "-").replace("/", "-")
                endpoint_host = lambda_id
                lambda_details = resource_details.get("awsLambdaFunction", None)
                if lambda_details:
                    impact.extend(
                        (
                            f"ARN: {resource_id}",
                            f"Name: {lambda_details.get('functionName', 'N/A')}",
                            f"Version: {lambda_details.get('version', 'N/A')}",
                            f"Runtime: {lambda_details.get('runtime', 'N/A')}",
                            f"Hash: {lambda_details.get('codeSha256', 'N/A')}",
                            f"Pushed at: {lambda_details.get('lastModifiedAt', 'N/A')}",
                        ),
                    )
            else:
                msg = "Incorrect Inspector2 report format"
                raise TypeError(msg)
            if locations_enabled():
                endpoints.append(LocationData.url(host=endpoint_host))
            else:
                # TODO: Delete this after the move to Locations
                endpoints.append(Endpoint(host=endpoint_host))
        finding.impact = "\n".join(impact)
        if locations_enabled():
            finding.unsaved_locations.extend(endpoints)
        else:
            # TODO: Delete this after the move to Locations
            finding.unsaved_endpoints.extend(endpoints)

        return finding
