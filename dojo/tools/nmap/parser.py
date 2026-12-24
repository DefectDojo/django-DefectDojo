import contextlib
import datetime

from cpe import CPE
from defusedxml.ElementTree import parse

from dojo.location.feature import locations_enabled
from dojo.models import Endpoint, Finding
from dojo.tools.locations import LocationAssociationData, LocationData


class NmapParser:
    # Merging repeated entries keeps every location, so the importer can split a merged finding
    # back into one finding per location.
    SPLITTABLE_PER_LOCATION = True

    def get_scan_types(self):
        return ["Nmap Scan"]

    def get_label_for_scan_types(self, scan_type):
        return scan_type  # no custom label for now

    def get_description_for_scan_types(self, scan_type):
        return "XML output (use -oX)"

    def get_findings(self, file, test):
        tree = parse(file)
        root = tree.getroot()
        dupes = {}
        if "nmaprun" not in root.tag:
            msg = "This doesn't seem to be a valid Nmap xml file."
            raise ValueError(msg)

        report_date = None
        with contextlib.suppress(ValueError):
            report_date = datetime.datetime.fromtimestamp(
                int(root.attrib["start"]),
            )

        for host in root.findall("host"):
            host_info = "### Host\n\n"

            ip_elem = host.find("address[@addrtype='ipv4']")
            if ip_elem is None:
                ip_elem = host.find("address[@addrtype='ipv6']")
            ip = ip_elem.attrib.get("addr") if ip_elem is not None else None
            if ip is not None:
                host_info += f"**IP Address:** {ip}\n"

            fqdn = (
                host.find("hostnames/hostname[@type='PTR']").attrib["name"]
                if host.find("hostnames/hostname[@type='PTR']") is not None
                else None
            )
            # The location's host is the PTR name when there is one; keep the host's addresses on the finding's
            # reference instead of dropping them.
            reported_host = LocationAssociationData.reported_host(
                hostname=fqdn,
                ips=[
                    address.attrib.get("addr")
                    for address in host.findall("address")
                    if address.attrib.get("addrtype") in {"ipv4", "ipv6"}
                ],
            )
            hostnames = host.find("hostnames")
            if hostnames is not None:
                for hosts in hostnames:
                    host_info += "**" + hosts.attrib["type"] + ":** " + hosts.attrib["name"] + "\n"

            host_info += "\n\n"
            # Nmap lists OS matches by descending accuracy; the first one is the best guess
            best_os_match = host.find("os/osmatch")
            host_os = LocationAssociationData.host_os(
                best_os_match.attrib.get("name") if best_os_match is not None else None,
            )
            for os in host.iter("os"):
                for os_match in os.iter("osmatch"):
                    if "name" in os_match.attrib:
                        host_info += (
                            "**Host OS:** {}\n".format(os_match.attrib["name"])
                        )
                    if "accuracy" in os_match.attrib:
                        host_info += "**Accuracy:** {}%\n".format(
                            os_match.attrib["accuracy"],
                        )

                host_info += "\n\n"

            for port_element in host.findall("ports/port"):
                protocol = port_element.attrib["protocol"]
                port = int(port_element.attrib["portid"]) if (
                    "portid" in port_element.attrib
                    and port_element.attrib["portid"].isdigit()
                ) else None
                if locations_enabled():
                    location = LocationData.url(
                        host=fqdn or ip, protocol=protocol, port=port,
                        association=LocationAssociationData.combine(host_os, reported_host),
                    )
                else:
                    # TODO: Delete this after the move to Locations
                    location = Endpoint(
                        host=fqdn or ip, protocol=protocol, port=port,
                    )

                # filter on open ports
                if port_element.find("state").attrib.get("state") != "open":
                    continue
                title = f"Open port: {port}/{protocol}"
                description = host_info
                description += f"**Port/Protocol:** {port}/{protocol}\n"

                service_info = "\n\n"
                if port_element.find("service") is not None:
                    if "product" in port_element.find("service").attrib:
                        service_info += (
                            "**Product:** {}\n".format(port_element.find("service").attrib["product"])
                        )

                    if "version" in port_element.find("service").attrib:
                        service_info += (
                            "**Version:** {}\n".format(port_element.find("service").attrib["version"])
                        )

                    if "extrainfo" in port_element.find("service").attrib:
                        service_info += (
                            "**Extra Info:** {}\n".format(port_element.find("service").attrib["extrainfo"])
                        )
                    description += service_info
                script_id = None
                script = port_element.find("script")
                if script is not None:
                    if script_id := script.attrib.get("id"):
                        description += f"**Script ID:** {script_id}\n"
                    if script_output := script.attrib.get("output"):
                        description += f"**Script Output:** {script_output}\n"
                description += "\n\n"

                # manage some script like
                # https://github.com/vulnersCom/nmap-vulners
                for script_element in port_element.findall(
                    'script[@id="vulners"]',
                ):
                    self.manage_vulner_script(
                        test, dupes, script_element, location, report_date,
                    )

                severity = "Info"
                dupe_key = "nmap:" + str(port)
                if dupe_key in dupes:
                    find = dupes[dupe_key]
                    if description is not None:
                        find.description += description
                else:
                    find = Finding(
                        title=title,
                        test=test,
                        description=description,
                        severity=severity,
                        mitigation="N/A",
                        impact="No impact provided",
                        vuln_id_from_tool=script_id,
                    )
                    dupes[dupe_key] = find
                    if report_date:
                        find.date = report_date

                if locations_enabled():
                    find.unsaved_locations.append(location)
                else:
                    # TODO: Delete this after the move to Locations
                    find.unsaved_endpoints.append(location)
        return list(dupes.values())

    def convert_cvss_score(self, raw_value):
        """
        According to CVSS official numbers https://nvd.nist.gov/vuln-metrics/cvss
                        None 	0.0
        Low 	0.0-3.9 	Low 	0.1-3.9
        Medium 	4.0-6.9 	Medium 	4.0-6.9
        High 	7.0-10.0 	High 	7.0-8.9
        Critical 	9.0-10.0
        """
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

    def manage_vulner_script(
        self, test, dupes, script_element, location, report_date=None,
    ):
        for component_element in script_element.findall("table"):
            component_cpe = CPE(component_element.attrib["key"])
            for vuln in component_element.findall("table"):
                # convert elements in dict
                vuln_attributes = {}
                for elem in vuln.findall("elem"):
                    vuln_attributes[elem.attrib["key"].lower()] = elem.text

                vuln_id = vuln_attributes["id"]
                description = "### Vulnerability\n\n"
                description += "**ID**: `" + str(vuln_id) + "`\n"
                description += "**CPE**: " + str(component_cpe) + "\n"
                for attribute, value in vuln_attributes.items():
                    description += (
                        "**"
                        + attribute
                        + "**: `"
                        + value
                        + "`\n"
                    )
                severity = self.convert_cvss_score(vuln_attributes["cvss"])

                finding = Finding(
                    title=vuln_id,
                    test=test,
                    description=description,
                    severity=severity,
                    component_name=component_cpe.get_product()[0]
                    if len(component_cpe.get_product()) > 0
                    else "",
                    component_version=component_cpe.get_version()[0]
                    if len(component_cpe.get_version()) > 0
                    else "",
                    vuln_id_from_tool=vuln_id,
                    nb_occurences=1,
                )
                if locations_enabled():
                    finding.unsaved_locations = [location]
                else:
                    # TODO: Delete this after the move to Locations
                    finding.unsaved_endpoints = [location]

                # manage if CVE is in metadata
                if (
                    "type" in vuln_attributes
                    and vuln_attributes["type"] == "cve"
                ):
                    finding.unsaved_vulnerability_ids = [vuln_attributes["id"]]

                if report_date:
                    finding.date = report_date

                dupe_key = finding.vuln_id_from_tool
                if dupe_key in dupes:
                    find = dupes[dupe_key]
                    if description is not None:
                        find.description += (
                            "\n-----\n\n" + finding.description
                        )  # fives '-' produces an horizontal line
                    if locations_enabled():
                        find.unsaved_locations.extend(finding.unsaved_locations)
                    else:
                        # TODO: Delete this after the move to Locations
                        find.unsaved_endpoints.extend(finding.unsaved_endpoints)
                    find.nb_occurences += finding.nb_occurences
                else:
                    dupes[dupe_key] = finding
