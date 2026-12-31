import re

import dateutil.parser
from django.utils import timezone

from dojo.location.feature import locations_enabled
from dojo.models import Finding
from dojo.tools.locations import LocationData


class SonarQubeRESTAPIJSON:
    def get_json_items(self, json_content, test, mode):
        items = []
        if json_content.get("issues"):
            for issue in json_content.get("issues"):
                if issue.get("type") == "BUG":
                    key = issue.get("key")
                    rule = issue.get("rule")
                    component = issue.get("component")
                    project = issue.get("project")
                    line = issue.get("line")
                    textRange = issue.get("textRange", {})
                    flows = issue.get("flows", [])
                    status = issue.get("status")
                    message = issue.get("message") or ""
                    tags = issue.get("tags", [])
                    bugtype = issue.get("type")
                    scope = issue.get("scope")
                    quickFixAvailable = str(issue.get("quickFixAvailable"))
                    codeVariants = str(issue.get("codeVariants"))
                    try:
                        date = str(dateutil.parser.parse(issue.get("creationDate")).date())
                    except (ValueError, TypeError, dateutil.parser.ParserError):
                        date = timezone.now()
                    description = ""
                    description += "**key:** " + key + "\n"
                    description += "**rule:** " + rule + "\n"
                    description += "**component:** " + component + "\n"
                    description += "**project:** " + project + "\n"
                    description += "**line:** " + str(line) + "\n"
                    if bool(textRange):
                        res = [item + ": " + str(textRange[item]) for item in textRange]
                        description += "**textRange:** " + ", ".join(res) + "\n"
                    if flows != []:
                        description += "**flows:** " + str(flows) + "\n"
                    description += "**status:** " + status + "\n"
                    description += "**message:** " + message + "\n"
                    if tags != []:
                        description += "**tags:** " + ", ".join(tags) + "\n"
                    description += "**type:** " + bugtype + "\n"
                    description += "**scope:** " + scope + "\n"
                    description += self.returncomponent(json_content, component)
                    item = Finding(
                        title=self.get_title(message, rule, key, mode),
                        unique_id_from_tool=key,
                        description=description,
                        test=test,
                        severity=self.severitytranslator(issue.get("severity")),
                        static_finding=True,
                        dynamic_finding=False,
                        line=line,
                        date=date,
                    )
                    item.unsaved_tags = ["bug"]
                elif issue.get("type") == "VULNERABILITY":
                    key = issue.get("key")
                    rule = issue.get("rule")
                    component = issue.get("component")
                    project = issue.get("project")
                    flows = issue.get("flows", [])
                    status = issue.get("status")
                    message = issue.get("message") or ""
                    line = issue.get("line")
                    cwe = None
                    cwes = []
                    try:
                        date = str(dateutil.parser.parse(issue.get("creationDate")).date())
                    except (ValueError, TypeError, dateutil.parser.ParserError):
                        date = timezone.now()
                    if "Category: CWE-" in message:
                        cwe_pattern = r"Category: CWE-\d{1,5}"
                        cwe_matches = re.findall(cwe_pattern, message)
                        cwes = [match.split("Category: CWE-")[1] for match in cwe_matches]
                        if cwes:
                            cwe = cwes[0]
                    cvss = None
                    if "CVSS Score: " in message:
                        cvss_pattern = r"CVSS Score: (?:10(?:\.0+)?|[0-9](?:\.[0-9]+)?)(?![\w-]|\.\d)"
                        cvsss = re.findall(cvss_pattern, message)
                        if cvsss:
                            cvss = cvsss[0].split("CVSS Score: ")[1]
                    component_name = None
                    component_version = None
                    if "Filename: " in message and " | " in message:
                        component_pattern = r"Filename: [^|]* \| "
                        comp = re.findall(component_pattern, message)
                        if comp:
                            component_result = comp[0].split("Filename: ")[1].split(" | ")[0]
                            component_name = component_result.split(":")[0]
                            try:
                                component_version = component_result.split(":")[1]
                            except IndexError:
                                component_version = None
                    scope = issue.get("scope")
                    quickFixAvailable = str(issue.get("quickFixAvailable"))
                    codeVariants = issue.get("codeVariants", [])
                    tags = issue.get("tags", [])
                    description = ""
                    description += "**key:** " + key + "\n"
                    description += "**rule:** " + rule + "\n"
                    description += "**component:** " + component + "\n"
                    description += "**project:** " + project + "\n"
                    description += "**line:** " + str(line) + "\n"
                    if flows != []:
                        description += "**flows:** " + str(flows) + "\n"
                    description += "**status:** " + status + "\n"
                    description += "**message:** " + message + "\n"
                    description += "**scope:** " + scope + "\n"
                    description += "**quickFixAvailable:** " + quickFixAvailable + "\n"
                    if codeVariants != []:
                        description += "**codeVariants:** " + ", ".join(codeVariants) + "\n"
                    if tags != []:
                        description += "**tags:** " + ", ".join(tags) + "\n"
                    description += self.returncomponent(json_content, component)
                    item = Finding(
                        title=self.get_title(message, rule, key, mode),
                        unique_id_from_tool=key,
                        description=description,
                        test=test,
                        severity=self.severitytranslator(issue.get("severity")),
                        static_finding=True,
                        dynamic_finding=False,
                        component_name=component_name,
                        component_version=component_version,
                        cwe=cwe,
                        cvssv3_score=cvss,
                        file_path=component,
                        line=line,
                        date=date,
                    )
                    if locations_enabled() and component:
                        item.unsaved_locations.append(
                            LocationData.code(file_path=component, line=line),
                        )
                    item.unsaved_tags = ["vulnerability"]
                    if cwes:
                        item.unsaved_cwes = cwes
                    vulnids = []
                    if "Reference: CVE" in message:
                        cve_pattern = r"Reference: CVE-\d{4}-\d{4,7}"
                        cves = re.findall(cve_pattern, message)
                        vulnids.extend(cve.split("Reference: ")[1] for cve in cves)
                    if "References: CVE" in message:
                        cve_pattern = r"References: CVE-\d{4}-\d{4,7}"
                        cves = re.findall(cve_pattern, message)
                        vulnids.extend(cve.split("References: ")[1] for cve in cves)
                    if "Reference: GHSA" in message:
                        cve_pattern = r"Reference: GHSA-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}"
                        cves = re.findall(cve_pattern, message)
                        vulnids.extend(cve.split("Reference: ")[1] for cve in cves)
                    if "References: GHSA" in message:
                        cve_pattern = r"References: GHSA-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}"
                        cves = re.findall(cve_pattern, message)
                        vulnids.extend(cve.split("References: ")[1] for cve in cves)
                    item.unsaved_vulnerability_ids = []
                    for vulnid in vulnids:
                        item.unsaved_vulnerability_ids.append(vulnid)
                elif issue.get("type") == "CODE_SMELL":
                    key = issue.get("key")
                    rule = issue.get("rule")
                    component = issue.get("component")
                    project = issue.get("project")
                    line = issue.get("line")
                    textRange = issue.get("textRange", {})
                    flows = issue.get("flows", [])
                    status = issue.get("status")
                    message = issue.get("message") or ""
                    tags = issue.get("tags", [])
                    scope = issue.get("scope")
                    quickFixAvailable = str(issue.get("quickFixAvailable"))
                    codeVariants = issue.get("codeVariants", [])
                    try:
                        date = str(dateutil.parser.parse(issue.get("creationDate")).date())
                    except (ValueError, TypeError, dateutil.parser.ParserError):
                        date = timezone.now()
                    description = ""
                    description += "**rule:** " + rule + "\n"
                    description += "**component:** " + component + "\n"
                    description += "**project:** " + project + "\n"
                    description += "**line:** " + str(line) + "\n"
                    if bool(textRange):
                        res = []
                        for item in textRange:
                            res.append(item + ": " + str(textRange[item]))
                        description += "**textRange:** " + ", ".join(res) + "\n"
                    if flows != []:
                        description += "**flows:** " + str(flows) + "\n"
                    description += "**status:** " + status + "\n"
                    description += "**message:** " + message + "\n"
                    if tags != []:
                        description += "**tags:** " + ", ".join(tags) + "\n"
                    description += "**scope:** " + scope + "\n"
                    description += "**quickFixAvailable:** " + quickFixAvailable + "\n"
                    if codeVariants != []:
                        description += "**codeVariants:** " + ", ".join(codeVariants) + "\n"
                    description += self.returncomponent(json_content, component)
                    item = Finding(
                        title=self.get_title(message, rule, key, mode),
                        unique_id_from_tool=key,
                        description=description,
                        test=test,
                        severity=self.severitytranslator(issue.get("severity")),
                        static_finding=True,
                        dynamic_finding=False,
                        file_path=component,
                        line=line,
                        date=date,
                    )
                    if locations_enabled() and component:
                        item.unsaved_locations.append(
                            LocationData.code(file_path=component, line=line),
                        )
                    item.unsaved_tags = ["code_smell"]
                else:
                    continue
                items.append(item)
        if json_content.get("hotspots"):
            for hotspot in json_content.get("hotspots"):
                key = hotspot.get("key")
                component = hotspot.get("component")
                project = hotspot.get("project")
                securityCategory = hotspot.get("securityCategory")
                status = hotspot.get("status")
                line = hotspot.get("line")
                message = hotspot.get("message") or ""
                textRange = hotspot.get("textRange", {})
                flows = hotspot.get("flows", [])
                ruleKey = hotspot.get("ruleKey")
                messageFormattings = hotspot.get("messageFormattings", [])
                try:
                    date = str(dateutil.parser.parse(hotspot.get("creationDate")).date())
                except (ValueError, TypeError, dateutil.parser.ParserError):
                    date = timezone.now()
                description = ""
                description += "**key:** " + key + "\n"
                description += "**component:** " + component + "\n"
                description += "**project:** " + project + "\n"
                description += "**securityCategory:** " + securityCategory + "\n"
                description += "**status:** " + status + "\n"
                description += "**line:** " + str(line) + "\n"
                description += "**message:** " + message + "\n"
                if bool(textRange):
                    res = []
                    for item in textRange:
                        res.append(item + ": " + str(textRange[item]))
                    description += "**textRange:** " + ", ".join(res) + "\n"
                if flows != []:
                    description += "**flows:** " + str(flows) + "\n"
                description += "**ruleKey:** " + ruleKey + "\n"
                if messageFormattings != []:
                    description += "**messageFormattings:** " + ", ".join(messageFormattings) + "\n"
                description += self.returncomponent(json_content, component)
                item = Finding(
                    title=self.get_title(message, ruleKey, key, mode),
                    unique_id_from_tool=key,
                    description=description,
                    test=test,
                    severity=self.severitytranslator(hotspot.get("vulnerabilityProbability")),
                    static_finding=True,
                    dynamic_finding=False,
                    file_path=component,
                    line=line,
                    date=date,
                )
                if locations_enabled() and component:
                    item.unsaved_locations.append(
                        LocationData.code(file_path=component, line=line),
                    )
                item.unsaved_tags = ["hotspot"]
                items.append(item)
        return items

    def get_title(self, message, rule, key, mode):
        # "SonarQube Scan" falls back to the title-based legacy hash for findings without a CWE,
        # so its titles stay rule_key to keep existing findings matching on reimport.
        # "SonarQube Scan detailed" deduplicates on unique_id_from_tool, so it can use the
        # human-readable message, like the SonarQube API import does.
        if mode != "detailed" or not message.strip():
            return rule + "_" + key
        return message[0:507] + "..." if len(message) > 511 else message

    def severitytranslator(self, severity):
        if not severity:
            return "Info"
        if severity == "BLOCKER":
            return "High"
        if severity == "MAJOR":
            return "Medium"
        if severity == "MINOR":
            return "Low"
        return severity.lower().capitalize()

    def returncomponent(self, json_content, key):
        components = json_content.get("components") or []
        description = ""
        for comp in components:
            if comp.get("key") == key:
                componentkeys = comp.keys()
                for ck in componentkeys:
                    description += "**Componentkey " + ck + "**: " + str(comp.get(ck)) + "\n"
        return description
