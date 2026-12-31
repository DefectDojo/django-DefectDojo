import hashlib
import json
from datetime import datetime

from dojo.finding.cwe import cwe_number
from dojo.location.feature import locations_enabled
from dojo.models import Endpoint, Finding
from dojo.tools.locations import LocationData


class GitlabDastParser:

    """Import GitLab DAST Report in JSON format"""

    def get_scan_types(self):
        return ["GitLab DAST Report"]

    def get_label_for_scan_types(self, scan_type):
        return "GitLab DAST Report"

    def get_description_for_scan_types(self, scan_type):
        return "GitLab DAST Report in JSON format (option --json)."

    def get_findings(self, file, test):
        if file is None:
            return None

        # tree = self.parse_json(file)
        # if tree:
        return self.get_items(json.load(file), test)

    def get_items(self, tree, test):
        items = {}
        scanner = tree.get("scan", {}).get("scanner", {})
        # iterating through each vulnerability
        for node in tree["vulnerabilities"]:
            item = self.get_item(node, test, scanner)

            item_key = hashlib.sha256(
                f"{item.severity}|{item.title}|{item.description}".encode(),
            ).hexdigest()

            if item_key in items:
                if locations_enabled():
                    items[item_key].unsaved_locations.extend(
                        item.unsaved_locations,
                    )
                else:
                    # TODO: Delete this after the move to Locations
                    items[item_key].unsaved_endpoints.extend(
                        item.unsaved_endpoints,
                    )
                items[item_key].nb_occurences += 1
            else:
                items[item_key] = item

        return list(items.values())

    def get_confidence_numeric(self, confidence):
        switcher = {
            "Confirmed": 1,  # Certain
            "High": 3,  # Firm
            "Medium": 4,  # Firm
            "Low": 6,  # Tentative
            "Experimental": 7,  # Tentative
            "Unknown": 8,  # Tentative
            "Ignore": 10,  # Tentative
        }
        return switcher.get(confidence)

    # iterating through properties of each vulnerability
    def get_item(self, vuln, test, scanner):
        # scanner_confidence
        scanner_confidence = self.get_confidence_numeric(
            vuln.get("confidence", "Could not be determined"),
        )

        # description
        description = (
            f"Scanner: {scanner.get('name', 'Could not be determined')}\n"
        )
        if "message" in vuln:
            description += f"{vuln['message']}\n"
        elif "description" in vuln:
            description += f"{vuln['description']}\n"

        finding = Finding(
            test=test,  # Test
            nb_occurences=1,  # int
            scanner_confidence=scanner_confidence,  # int
            description=description,  # str
            static_finding=False,
            dynamic_finding=True,
        )
        # request response
        request, response = self.prepare_request_response(vuln.get("evidence"))
        if request is not None:
            finding.unsaved_req_resp = []
            finding.unsaved_req_resp.append({"req": str(request), "resp": str(response)})
        # date
        if "discovered_at" in vuln:
            finding.date = datetime.strptime(
                vuln["discovered_at"], "%Y-%m-%dT%H:%M:%S.%f",
            )

        # id
        if "id" in vuln:
            finding.unique_id_from_tool = vuln["id"]

        # title
        finding.title = (
            vuln.get("name", finding.unique_id_from_tool)
        )
        # cwe
        unsaved_cwes = [
            number
            for identifier in vuln["identifiers"]
            if identifier["type"].lower() == "cwe" and (number := cwe_number(identifier["value"]))
        ]
        if unsaved_cwes:
            finding.cwe = unsaved_cwes[0]
            finding.unsaved_cwes = unsaved_cwes

        # references
        if links := vuln.get("links"):
            ref = "".join(f"{link['url']}\n" for link in links)
            ref = ref[:-1]
            finding.references = ref

        # severity
        finding.severity = self.normalise_severity(vuln.get("severity"))

        # location
        location = vuln.get("location", {})
        if "hostname" in location and "path" in location:
            url_str = f"{location['hostname']}{location['path']}"
            if locations_enabled():
                finding.unsaved_locations = [LocationData.url(url=url_str)]
            else:
                # TODO: Delete this after the move to Locations
                finding.unsaved_endpoints = [Endpoint.from_uri(url_str)]

        # mitigation
        if "solution" in vuln:
            finding.mitigation = vuln["solution"]

        return finding

    def normalise_severity(self, severity):
        """
        Normalise GitLab's severity to DefectDojo's
        (Critical, High, Medium, Low, Unknown, Info) -> (Critical, High, Medium, Low, Info)
        The severity is optional in the report, so a missing one is also set to Info
        """
        if severity is None or severity in {"Undefined", "Unknown"}:
            return "Info"
        return severity

    def prepare_request_response(self, evidence):
        # The evidence is optional, and so are the request and the response in it
        if not evidence:
            return None, None
        request = evidence.get("request")
        response = evidence.get("response")
        if not request and not response:
            return None, None
        return self.format_request(request), self.format_response(response)

    def format_request(self, request):
        if not request:
            return ""
        request_headers = request.get("headers", [])
        reqHeaders = ""
        for header in request_headers:
            reqHeaders += "                name: " + header["name"] + " | value: " + header["value"] + "\n"
        return "Request Headers:\n" + str(reqHeaders) + "\nRequest Method: " + str(request.get("method")) + "\nRequest URL: " + str(request.get("url"))

    def format_response(self, response):
        if not response:
            return ""
        response_headers = response.get("headers", [])
        respHeaders = ""
        for header in response_headers:
            respHeaders += "                name: " + header["name"] + " | value: " + header["value"] + "\n"
        return "Response Headers:\n" + str(respHeaders) + "\nResponse Phrase: " + str(response.get("reason_phrase")) + "\nResponse Status Code: " + str(response.get("status_code"))
