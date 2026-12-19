import datetime
import logging

import html2text
from cvss import CVSS3
from defusedxml import ElementTree

from dojo.location.feature import locations_enabled
from dojo.models import Endpoint, Finding
from dojo.system_settings.behaviour import get_setting as get_behaviour_setting
from dojo.tools.locations import LocationAssociationData, LocationData
from dojo.tools.qualys import csv_parser
from dojo.utils import parse_cvss_data

logger = logging.getLogger(__name__)


class QualysParser:

    def get_fields(self) -> list[str]:
        """
        Return the list of fields used in the Qualys Parser.

        Fields:
        - title: Set to gid and vulnerability name from Qualys Scanner
        - mitigation: Set to solution from Qualys Scanner
        - description: Custom description made from: description, category, QID, port, result evidence, first found, last found, and times found.
        - severity: Set to severity from Qualys Scanner translated into DefectDojo formant.
        - impact: Set to impact from Qualys Scanner.
        - date: Set to datetime from Qualys Scanner.
        - vuln_id_from_tool: Set to gid from Qualys Scanner.
        - mitigated: Set to the mitigation_date from Qualys Scanner
        - is_mitigated: Set to true or false based on pressence of "mitigated" in Qualys Scanner output.
        - active: Set to true if status equals active, re-opened, or new; else set to false.
        - cvssv3: Set to CVSS_vector if not null.
        - verified: Set to true.

        Return the list of fields used in the Qualys CSV Parser.

        Fields:
        - title: Set to gid and vulnerability name from Qualys Scanner
        - mitigation: Set to solution from Qualys Scanner
        - description: Custom description made from: description, category, QID, port, result evidence, first found, last found, and times found.
        - severity: Set to severity from Qualys Scanner translated into DefectDojo formant.
        - impact: Set to impact from Qualys Scanner.
        - date: Set to datetime from Qualys Scanner.
        - vuln_id_from_tool: Set to gid from Qualys Scanner.
        - mitigated: Set to the mitigation_date from Qualys Scanner
        - is_mitigated: Set to true or false based on pressence of "mitigated" in Qualys Scanner output.
        - active: Set to true if status equals active, re-opened, or new; else set to false.
        - cvssv3: Set to CVSS_vector if not null.
        - verified: Set to true.
        """
        return [
            "title",
            "mitigation",
            "description",
            "severity",
            "impact",
            "date",
            "vuln_id_from_tool",
            "mitigated",
            "is_mitigated",
            "active",
            "cvssv3",
            "verified",
        ]

    def get_dedupe_fields(self) -> list[str]:
        """
        Return the list of fields used for deduplication in the Qualys and Qualys CSV Parser.

        Fields:
        - title: Set to gid and vulnerability name from Qualys Scanner
        - severity: Set to severity from Qualys Scanner translated into DefectDojo formant.

        #NOTE: endpoints is not provided by parser
        """
        return [
            "title",
            "severity",
        ]

    def get_scan_types(self):
        return ["Qualys Scan"]

    def get_label_for_scan_types(self, scan_type):
        return "Qualys Scan"

    def get_description_for_scan_types(self, scan_type):
        return "Qualys WebGUI output files can be imported in XML format."

    def get_findings(self, file, test):
        if file.name.lower().endswith(".csv"):
            return csv_parser.parse_csv(file)
        return qualys_parser(file)


CUSTOM_HEADERS = {
    "CVSS_score": "CVSS Score",
    "ip_address": "IP Address",
    "fqdn": "FQDN",
    "os": "OS",
    "port_status": "Port",
    "vuln_name": "Vulnerability",
    "vuln_description": "Description",
    "solution": "Solution",
    "links": "Links",
    "cve": "CVE",
    "vuln_severity": "Severity",
    "QID": "QID",
    "first_found": "First Found",
    "last_found": "Last Found",
    "found_times": "Found Times",
    "category": "Category",
}

REPORT_HEADERS = [
    "CVSS_score",
    "ip_address",
    "fqdn",
    "os",
    "port_status",
    "vuln_name",
    "vuln_description",
    "solution",
    "links",
    "cve",
    "Severity",
    "QID",
    "first_found",
    "last_found",
    "found_times",
    "category",
]

TYPE_MAP = {
    "Ig": "INFORMATION GATHERED",
    "Practice": "POTENTIAL",
    "Vuln": "CONFIRMED",
}

# Severity mapping taken from
# https://qualysguard.qg2.apps.qualys.com/portal-help/en/malware/knowledgebase/severity_levels.htm
LEGACY_SEVERITY_LOOKUP = {
    1: "Info",
    2: "Low",
    3: "Medium",
    4: "High",
    5: "Critical",
}
NON_LEGACY_SEVERITY_LOOKUP = {
    "Info": "Low",
    "Low": "Low",
    "Medium": "Medium",
    "High": "High",
    "Critical": "High",
}


def get_severity(severity_value_str: str | None) -> str:
    severity_value: int = int(severity_value_str or -1)

    sev: str = LEGACY_SEVERITY_LOOKUP.get(severity_value, "Unknown")

    # Non legacy severity is a subset of legacy severity, retrieve it from lookup
    if not get_behaviour_setting("USE_QUALYS_LEGACY_SEVERITY_PARSING"):
        sev: str = NON_LEGACY_SEVERITY_LOOKUP.get(sev, "Unknown")

    # If we still don't have a severity, default to Informational
    if sev == "Unknown":
        logger.warning(
            "Could not determine severity from severity_value_str: %s",
            severity_value_str,
        )
        sev = "Info"

    return sev


def htmltext(blob):
    h = html2text.HTML2Text()
    h.ignore_links = False
    return h.handle(blob)


def split_cvss(value, _temp):
    # Check if CVSS field contains the CVSS vector
    if value is None or len(value) == 0 or value == "-":
        return
    if len(value) > 4:
        split = value.split(" (")
        if _temp.get("CVSS_value") is None:
            _temp["CVSS_value"] = float(split[0])
            # remove ")" at the end
        if _temp.get("CVSS_vector") is None:
            _temp["CVSS_vector"] = CVSS3(
                "CVSS:3.0/" + split[1][:-1],
            ).clean_vector()
    elif _temp.get("CVSS_value") is None:
        _temp["CVSS_value"] = float(value)


def parse_finding(host, glossary):
    ret_rows = []
    issue_row = {}

    # IP ADDRESS
    issue_row["ip_address"] = host.findtext("IP")

    # FQDN
    issue_row["fqdn"] = host.findtext("DNS")

    # OS NAME
    issue_row["os"] = host.findtext("OPERATING_SYSTEM")

    # Scan details
    for vuln_details in host.iterfind("VULN_INFO_LIST/VULN_INFO"):
        temp = issue_row.copy()
        # Port
        gid = vuln_details.find("QID").attrib["id"]
        port = vuln_details.findtext("PORT")
        temp["port_status"] = port

        category = str(vuln_details.findtext("CATEGORY"))
        result = str(vuln_details.findtext("RESULT"))
        first_found = str(vuln_details.findtext("FIRST_FOUND"))
        last_found = str(vuln_details.findtext("LAST_FOUND"))
        times_found = str(vuln_details.findtext("TIMES_FOUND"))

        # Get the date based on the first_seen setting
        try:
            if get_behaviour_setting("USE_FIRST_SEEN"):
                if date := vuln_details.findtext("FIRST_FOUND"):
                    temp["date"] = datetime.datetime.strptime(date, "%Y-%m-%dT%H:%M:%SZ").date()
            elif date := vuln_details.findtext("LAST_FOUND"):
                temp["date"] = datetime.datetime.strptime(date, "%Y-%m-%dT%H:%M:%SZ").date()
        except Exception:
            temp["date"] = None

        # Vuln_status
        status = vuln_details.findtext("VULN_STATUS")
        if status in {"Active", "Re-Opened", "New"}:
            temp["active"] = True
            temp["mitigated"] = False
            temp["mitigation_date"] = None
        else:
            temp["active"] = False
            temp["mitigated"] = True
            last_fixed = vuln_details.findtext("LAST_FIXED")
            if last_fixed is not None:
                temp["mitigation_date"] = datetime.datetime.strptime(
                    last_fixed, "%Y-%m-%dT%H:%M:%SZ",
                )
            else:
                temp["mitigation_date"] = None
        # read cvss value if present
        cvss3 = vuln_details.findtext("CVSS3_FINAL")
        if cvss3 is not None and cvss3 != "-":
            split_cvss(cvss3, temp)
        else:
            cvss2 = vuln_details.findtext("CVSS_FINAL")
            if cvss2 is not None and cvss2 != "-":
                split_cvss(cvss2, temp)
                # DefectDojo does not support cvssv2
                temp["CVSS_vector"] = None

        vuln_item = glossary.get(gid)
        if vuln_item is None:
            # A finding whose QID has no GLOSSARY entry has neither severity nor title to
            # import, so skip it with a warning instead of aborting the whole import.
            logger.warning("Qualys report has no GLOSSARY entry for QID %s, skipping its finding", gid)
            continue
        if vuln_item is not None:
            finding = Finding()
            # Vuln name
            temp["vuln_name"] = vuln_item.findtext("TITLE")

            # Vuln Description
            description = str(vuln_item.findtext("THREAT"))
            # Solution Strips Heading Workaround(s)
            # _temp['solution'] = re.sub('Workaround(s)?:.+\n', '', htmltext(vuln_item.findtext('SOLUTION')))
            temp["solution"] = htmltext(vuln_item.findtext("SOLUTION"))

            # type
            vul_type = TYPE_MAP.get(vuln_details.findtext("TYPE"), "Unknown")

            # Vuln_description
            temp["vuln_description"] = "\n".join(
                [
                    htmltext(description),
                    htmltext("Type: " + vul_type),
                    htmltext("Category: " + category),
                    htmltext("QID: " + str(gid)),
                    htmltext("Port: " + str(port)),
                    htmltext("Result Evidence: " + result),
                    htmltext("First Found: " + first_found),
                    htmltext("Last Found: " + last_found),
                    htmltext("Times Found: " + times_found),
                ],
            )
            # Impact description
            temp["IMPACT"] = htmltext(vuln_item.findtext("IMPACT"))

            # read cvss value if present and not already read from vuln
            if temp.get("CVSS_value") is None:
                cvss3 = vuln_item.findtext("CVSS3_SCORE/CVSS3_BASE")
                cvss2 = vuln_item.findtext("CVSS_SCORE/CVSS_BASE")
                if cvss3 is not None and cvss3 != "-":
                    split_cvss(cvss3, temp)
                else:
                    cvss2 = vuln_item.findtext("CVSS_FINAL")
                    if cvss2 is not None and cvss2 != "-":
                        split_cvss(cvss2, temp)
                        # DefectDojo does not support cvssv2
                        temp["CVSS_vector"] = None
            # CVE and LINKS
            temp_cve_details = [(cve.findtext("ID"), cve.findtext("URL")) for cve in vuln_item.iterfind("CVE_ID_LIST/CVE_ID")]
            temp["cve_list"] = [cve_id for cve_id, _ in temp_cve_details if cve_id]
            temp["links"] = [url for _, url in temp_cve_details if url]

        # Generate severity from number in XML's 'SEVERITY' field, if not present default to 'Informational'
        sev = get_severity(vuln_item.findtext("SEVERITY"))
        finding = None
        if temp_cve_details:
            refs = temp.get("links", "")
            finding = Finding(
                title="QID-" + gid[4:] + " | " + temp["vuln_name"],
                mitigation=temp["solution"],
                description=temp["vuln_description"],
                severity=sev,
                references=refs,
                impact=temp["IMPACT"],
                date=temp["date"],
                vuln_id_from_tool=gid,
            )

        else:
            finding = Finding(
                title="QID-" + gid[4:] + " | " + temp["vuln_name"],
                mitigation=temp["solution"],
                description=temp["vuln_description"],
                severity=sev,
                references=gid,
                impact=temp["IMPACT"],
                date=temp["date"],
                vuln_id_from_tool=gid,
            )
        finding.mitigated = temp["mitigation_date"]
        finding.is_mitigated = temp["mitigated"]
        finding.active = temp["active"]
        if temp.get("CVSS_vector") is not None:
            cvss_data = parse_cvss_data(temp.get("CVSS_vector"))
            if cvss_data:
                finding.cvssv3 = cvss_data.get("cvssv3")
                finding.cvssv3_score = cvss_data.get("cvssv3_score")

        if temp.get("CVSS_value") is not None:
            finding.cvssv3_score = temp.get("CVSS_value")
        finding.verified = True
        # manage endpoint/location
        if locations_enabled():
            # The host is the DNS name when there is one; the IP rides the finding's reference rather than being lost.
            association = LocationAssociationData.combine(
                LocationAssociationData.host_os(issue_row["os"]),
                LocationAssociationData.reported_host(hostname=issue_row["fqdn"], ips=[issue_row["ip_address"]]),
            )
            location = LocationData.url(host=issue_row["fqdn"] or issue_row["ip_address"], association=association)
            finding.unsaved_locations = [location]
        else:
            # TODO: Delete this after the move to Locations
            location = Endpoint(host=issue_row["fqdn"]) if issue_row["fqdn"] else Endpoint(host=issue_row["ip_address"])
            finding.unsaved_endpoints = [location]
        finding.unsaved_vulnerability_ids = temp.get("cve_list", [])
        ret_rows.append(finding)
    return ret_rows


def qualys_parser(qualys_xml_file):
    parser = ElementTree.XMLParser()
    tree = ElementTree.parse(qualys_xml_file, parser)
    host_list = tree.find("HOST_LIST")
    finding_list = []
    if host_list is not None:
        glossary = vuln_details_by_id(tree)
        for host in host_list:
            finding_list += parse_finding(host, glossary)
    return finding_list


def vuln_details_by_id(tree):
    """
    The report's glossary entries by QID, read once per report.

    Looking a QID up with a search from the document root walks every host before it reaches the
    glossary, so doing that for each finding made a parse cost findings x report size. The first
    entry for an id wins, as that search returned it.
    """
    glossary = {}
    for vuln_item in tree.iterfind(".//GLOSSARY/VULN_DETAILS_LIST/VULN_DETAILS"):
        glossary.setdefault(vuln_item.get("id"), vuln_item)
    return glossary
