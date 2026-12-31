import json
import math
import textwrap

from dojo.models import Finding


class KubescapeParser:
    def get_scan_types(self):
        return ["Kubescape JSON Importer"]

    def get_label_for_scan_types(self, scan_type):
        return scan_type  # no custom label for now

    def get_description_for_scan_types(self, scan_type):
        return "Import result of Kubescape JSON output."

    def find_control_summary_by_id(self, data, control_id):
        # Browse summaryDetails to look for matching control id. If the Control id is matching, return the first occurence.
        if not isinstance(data, dict) or not control_id:
            return None
        summary_details = data.get("summaryDetails")
        if not isinstance(summary_details, dict):
            return None
        controls = summary_details.get("controls")
        if not isinstance(controls, dict):
            return None
        summary = controls.get(control_id)
        return summary if isinstance(summary, dict) else None

    @staticmethod
    def __hyperlink(link: str) -> str:
        return "[" + link + "](" + link + ")"

    def severity_mapper(self, severity_input):
        # Numbers map as in earlier releases (a negative or bool score is Low), so a reimport keeps the
        # severity of existing findings. Values that failed before (not a number, NaN, above 10) are Info.
        if not isinstance(severity_input, (int, float)) or math.isnan(severity_input) or severity_input > 10:
            return "Info"
        if severity_input <= 4:
            return "Low"
        if severity_input <= 7:
            return "Medium"
        if severity_input <= 9:
            return "High"
        return "Critical"

    def parse_resource_id(self, resource_id):
        if not isinstance(resource_id, str):
            return None, None
        parts = resource_id.split("/")
        if len(parts) < 2:
            return None, None
        return parts[-2], parts[-1]

    def get_findings(self, filename, test):
        findings = []
        data = json.load(filename)
        if not isinstance(data, dict):
            msg = f"Invalid Kubescape JSON report: expected a top-level JSON object, got {type(data).__name__}"
            raise TypeError(msg)

        results_by_resource = {}
        results = data.get("results")
        for result in results if isinstance(results, list) else []:
            if isinstance(result, dict) and isinstance(result.get("resourceID"), str):
                results_by_resource.setdefault(result["resourceID"], result)

        for resource in data.get("resources") or []:
            if not isinstance(resource, dict):
                continue
            resourceid = resource.get("resourceID")
            # An empty resourceID was reported in earlier releases, so keep it.
            if not isinstance(resourceid, str):
                continue
            result = results_by_resource.get(resourceid)
            if not result:
                continue
            resource_type, resource_name = self.parse_resource_id(resourceid)
            controls = result.get("controls") or []

            for control in controls:
                if not isinstance(control, dict):
                    continue
                rules = control.get("rules") or []
                control_status = control.get("status")
                for rule in rules:
                    # A rule with an empty status was reported in earlier releases, so keep it.
                    if not isinstance(rule, dict) or "status" not in rule or rule["status"] == "passed":
                        continue
                    # This condition is true if the result doesn't contain the status for each control (old format)
                    retrocompatibility_condition = not isinstance(control_status, dict) or "status" not in control_status
                    if retrocompatibility_condition or control_status.get("status") == "failed":
                        # A null name stays None so the title (part of the hash code) matches earlier releases.
                        control_name = control.get("name")
                        if resource_type and resource_name and control_name:
                            title = f"{control_name} - {resource_type} {resource_name}"
                        else:
                            title = f"{control_name} - {resourceid}"
                        controlID = control.get("controlID")
                        if not isinstance(controlID, str) or not controlID:
                            controlID = None

                        # Find control details
                        controlSummary = self.find_control_summary_by_id(data, controlID)
                        if controlSummary is None:
                            severity = "Info"
                            mitigation = ""
                        else:
                            severity = self.severity_mapper(controlSummary.get("scoreFactor", 0))
                            # Define mitigation if available
                            mitigation = controlSummary.get("mitigation") or ""

                        description = "**Summary:** " + f"The ressource '{resourceid}' has failed the control '{control_name}'." + "\n"
                        if controlSummary is not None and controlSummary.get("description"):
                            description += "**Description:** " + controlSummary["description"] + "\n"

                        # Define category if available
                        if controlSummary is not None and isinstance(controlSummary.get("category"), dict):
                            category_data = controlSummary["category"]
                            category_name = category_data.get("name")
                            sub_category = category_data.get("subCategory")
                            category_subname = sub_category.get("name") if isinstance(sub_category, dict) else None
                            if category_name and category_subname:
                                description += f"**Category:** {category_name} > {category_subname}\n"
                            elif category_name:
                                description += f"**Category:** {category_name}\n"

                        steps_to_reproduce = "The following rules have failed :" + "\n"
                        steps_to_reproduce += "\t**Rules:** " + str(json.dumps(rules, indent=4)) + "\n"

                        references = f"https://hub.armosec.io/docs/{controlID.lower()}" if controlID else ""

                        find = Finding(
                            title=textwrap.shorten(title, 150),
                            test=test,
                            description=description,
                            mitigation=mitigation,
                            steps_to_reproduce=steps_to_reproduce,
                            references=references,
                            severity=severity,
                            component_name=resourceid,
                            static_finding=True,
                            dynamic_finding=False,
                        )
                        if controlID is not None:
                            find.unsaved_vulnerability_ids = [controlID]
                        findings.append(find)
        return findings
