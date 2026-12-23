import json

from dojo.location.feature import locations_enabled
from dojo.models import Endpoint, Finding
from dojo.tools.locations import LocationData

# The field that names the scanned item, by the kind of item. A resource is named by its URI
# because several resources on one server can share a name.
NAME_FIELDS = (
    ("tool", "tool_name"),
    ("prompt", "prompt_name"),
    ("resource", "resource_uri"),
    ("instructions", "server_name"),
)

DESCRIPTION_FIELDS = ("tool_description", "prompt_description", "instructions")

WRONG_FORMAT = "This is not a Cisco MCP Scanner report. Export it with `--format raw`, `--raw` or `--output`."


class CiscoMCPScannerParser:

    """
    Parser for the JSON output of Cisco's MCP Scanner (mcp-scanner).

    MCP Scanner checks the tools, prompts, resources and instructions of an MCP server. For each
    item, its JSON gives one severity and one summary per analyzer, so one analyzer result
    becomes one Finding.
    """

    SEVERITY_MAPPING = {
        "HIGH": "High",
        "MEDIUM": "Medium",
        "LOW": "Low",
        "INFO": "Info",
        "UNKNOWN": "Info",
    }

    def get_scan_types(self):
        return ["Cisco MCP Scanner Scan"]

    def get_label_for_scan_types(self, scan_type):
        return scan_type

    def get_description_for_scan_types(self, scan_type):
        return "Import the JSON output of Cisco MCP Scanner, from `--format raw`, `--raw` or `--output`."

    def get_findings(self, file, test):
        data = json.load(file)
        server_url = data.get("server_url") if isinstance(data, dict) else None

        findings = []
        for config_path, item in self._iter_items(data):
            kind, name = self._identify(item)
            for analyzer, result in self._iter_analyzer_results(item):
                failed = not result.get("total_findings") and result.get("status") == "error"
                if not result.get("total_findings") and not failed:
                    continue
                finding = self._to_finding(item, kind, name, analyzer, result, test, failed=failed)
                finding.file_path = result.get("source_file") or config_path
                self._add_location(finding, server_url)
                findings.append(finding)
        return findings

    def _iter_items(self, data):
        """Yield (config file, scanned item) for each of the three layouts the scanner writes."""
        if isinstance(data, dict) and isinstance(data.get("scan_results"), list):
            groups = {None: data["scan_results"]}
        elif isinstance(data, list):
            groups = {None: data}
        elif isinstance(data, dict) and all(isinstance(items, list) for items in data.values()):
            # Scanning the MCP config files on a machine groups the items by config file.
            groups = data
        else:
            raise ValueError(WRONG_FORMAT)

        for config_path, items in groups.items():
            for item in items:
                if not self._is_scanned_item(item):
                    raise ValueError(WRONG_FORMAT)
                if "package_name" in item:
                    msg = "Cisco MCP Scanner package scans are not supported. Import a pip-audit report instead."
                    raise ValueError(msg)
                yield config_path, item

    def _is_scanned_item(self, item):
        return isinstance(item, dict) and isinstance(item.get("findings"), dict | list)

    def _identify(self, item):
        for kind, field in NAME_FIELDS:
            if item.get(field):
                return kind, str(item[field])
        return "item", "unnamed"

    def _iter_analyzer_results(self, item):
        if isinstance(item["findings"], dict):
            for analyzer, result in item["findings"].items():
                yield analyzer.removesuffix("_analyzer"), result
            return
        # Scanning server instructions, or one prompt or resource by name, lists every finding
        # on its own instead of one summary per analyzer.
        for finding in item["findings"]:
            yield (finding.get("analyzer") or "unknown").lower(), {
                "severity": finding.get("severity"),
                "threat_names": [(finding.get("details") or {}).get("threat_type")],
                "threat_summary": finding.get("summary"),
                "mcp_taxonomies": [finding.get("mcp_taxonomy")],
                "total_findings": 1,
            }
        for error in item.get("analyzer_errors") or []:
            yield (error.get("analyzer") or "unknown").lower(), {"status": "error", "errors": [error]}

    def _to_finding(self, item, kind, name, analyzer, result, test, *, failed):
        # Sorted, so the title does not change when the scanner reports the same threats in another order.
        threats = sorted({threat for threat in result.get("threat_names") or [] if threat})
        taxonomies = [taxonomy for taxonomy in result.get("mcp_taxonomies") or [] if taxonomy]

        if failed:
            title = f"{analyzer} analysis failed for MCP {kind}: {name}"
        else:
            title = f"{', '.join(threats) or 'Threat'} in MCP {kind}: {name} ({analyzer})"

        description = [f"**MCP {kind}:** {name}", f"**Analyzer:** {analyzer}"]
        if item.get("server_name"):
            description.append(f"**Server:** {item['server_name']}")
        if threats:
            description.append(f"**Threats:** {', '.join(threats)}")
        if result.get("threat_summary"):
            description.append(f"**Summary:** {result['threat_summary']}")
        for taxonomy in taxonomies:
            label = taxonomy.get("aisubtech_name") or taxonomy.get("aitech_name")
            code = taxonomy.get("aisubtech") or taxonomy.get("aitech")
            if label and code:
                description.append(f"**Cisco AI taxonomy:** {code} {label}")
        if failed:
            description.append("The analyzer did not finish, so this item was not checked by it.")
        description.extend(
            f"**Error:** {error['message']}"
            for error in result.get("errors") or []
            if isinstance(error, dict) and error.get("message")
        )
        description.extend(
            f"**Text on the server:**\n```\n{item[field]}\n```"
            for field in DESCRIPTION_FIELDS
            if item.get(field)
        )

        finding = Finding(
            title=title,
            test=test,
            description="\n".join(description),
            severity=self.SEVERITY_MAPPING.get(str(result.get("severity")).upper(), "Info"),
            # Names come from the scanned server, so they can be longer than the column.
            component_name=name[:500],
            service=item["server_name"][:200] if item.get("server_name") else None,
            static_finding=True,
            dynamic_finding=False,
        )
        finding.unsaved_tags = [analyzer]
        return finding

    def _add_location(self, finding, server_url):
        # Offline scans put a label such as "static:tools.json" here.
        if not str(server_url).startswith(("http://", "https://")):
            return
        if locations_enabled():
            finding.unsaved_locations = [LocationData.url(url=server_url)]
        else:
            # TODO: Delete this after the move to Locations
            finding.unsaved_endpoints = [Endpoint.from_uri(server_url)]
