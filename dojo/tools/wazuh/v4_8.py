from dojo.location.feature import locations_enabled
from dojo.models import Endpoint, Finding
from dojo.tools.locations import LocationData


class WazuhV4_8:
    def parse_findings(self, test, data):
        dupes = {}
        vulnerabilities = data.get("hits", {}).get("hits", [])
        for item_source in vulnerabilities:
            item = item_source.get("_source")
            vuln = item.get("vulnerability")
            cve = vuln.get("id")

            # OS detections may carry no package section at all, and a package
            # entry only carries the keys the agent reported
            package = item.get("package") or {}
            package_name = package.get("name")
            package_version = package.get("version")

            # Wazuh reports a CVE once for each affected package on an agent, so
            # the package is part of what identifies a finding
            dupe_key = f"{cve}-{item.get('agent', {}).get('id')}"
            if package_name:
                # names and versions can both hold hyphens, so "|" keeps them apart
                dupe_key += f"-{package_name}|{package_version}"

            if dupe_key in dupes:
                continue  # Skip if this finding has already been processed

            description = vuln.get("description")
            severity = vuln.get("severity")
            cvssv3_score = vuln.get("score").get("base") if vuln.get("score") else None
            # published_at and detected_at are only present in the document when
            # the feed supplied them, so split the date out only when they exist
            publish_date = vuln.get("published_at")
            if publish_date:
                publish_date = publish_date.split("T")[0]
            detection_time = vuln.get("detected_at")
            if detection_time:
                detection_time = detection_time.split("T")[0]
            references = vuln.get("reference")

            # Map Wazuh severity to its equivalent in DefectDojo
            SEVERITY_MAP = {
                "Critical": "Critical",
                "High": "High",
                "Medium": "Medium",
                "Low": "Low",
                "Info": "Info",
                "Informational": "Info",
                "Untriaged": "Info",
            }
            # Get DefectDojo severity and default to "Info" if severity is not in the mapping
            severity = SEVERITY_MAP.get(severity, "Info")

            title = f"{cve} affects (version: {package_version})" if package_version else cve

            find = Finding(
                title=title,
                test=test,
                description=description,
                severity=severity,
                references=references,
                static_finding=True,
                component_name=package_name,
                component_version=package_version,
                cvssv3_score=cvssv3_score,
                publish_date=publish_date,
                unique_id_from_tool=dupe_key,
            )
            if detection_time:
                find.date = detection_time

            # Create endpoint from agent name
            agent_name = item.get("agent", {}).get("name")
            if agent_name is not None:
                if locations_enabled():
                    find.unsaved_locations = [LocationData.url(host=agent_name)]
                else:
                    find.unsaved_endpoints = [Endpoint(host=agent_name)]

            find.unsaved_vulnerability_ids = [cve]
            dupes[dupe_key] = find

        return list(dupes.values())
