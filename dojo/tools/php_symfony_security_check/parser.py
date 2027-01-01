import json

from dojo.location.feature import locations_enabled
from dojo.models import Finding
from dojo.tools.locations import LocationData


class PhpSymfonySecurityCheckParser:
    def get_scan_types(self):
        return ["PHP Symfony Security Check"]

    def get_label_for_scan_types(self, scan_type):
        return scan_type  # no custom label for now

    def get_description_for_scan_types(self, scan_type):
        return "Import results from the PHP Symfony Security Checker by Sensioslabs."

    def get_findings(self, json_file, test):
        tree = self.parse_json(json_file)
        return self.get_items(tree, test)

    def parse_json(self, json_file):
        if json_file is None:
            return None
        try:
            data = json_file.read()
            try:
                tree = json.loads(str(data, "utf-8"))
            except Exception:
                tree = json.loads(data)
        except Exception:
            msg = "Invalid format"
            raise Exception(msg)

        return tree

    def get_items(self, tree, test):
        items = {}

        for dependency_name, dependency_data in list(tree.items()):
            advisories = dependency_data.get("advisories")
            dependency_version = dependency_data["version"]
            if dependency_version and dependency_version.startswith("v"):
                dependency_version = dependency_version[1:]

            without_cve = {
                (advisory["title"], advisory["link"])
                for advisory in advisories
                if not advisory.get("cve")
            }

            for advisory in advisories:
                cve = advisory.get("cve") or ""
                # Several advisories without a CVE need their own title, or they
                # would get the same hash code and be treated as duplicates.
                label = advisory["title"] if not cve and len(without_cve) > 1 else cve
                item = get_item(
                    dependency_name, dependency_version, advisory, label, test,
                )
                unique_key = str(dependency_name) + str(
                    dependency_data["version"] + str(cve or (advisory["title"], advisory["link"])),
                )
                items[unique_key] = item

        return list(items.values())


def get_item(dependency_name, dependency_version, advisory, label, test):
    finding = Finding(
        title=dependency_name
        + " - "
        + "("
        + dependency_version
        + ", "
        + label
        + ")",
        test=test,
        # TODO: decide how to handle the fact we don't have a severity. None
        # will lead to problems handling minimum severity on import
        severity="Info",
        description=advisory["title"],
        # TODO: Decide if the default '1035: vulnerable 3rd party component' is
        # OK to use?
        cwe=1035,
        mitigation="upgrade",
        references=advisory["link"],
        false_p=False,
        duplicate=False,
        out_of_scope=False,
        mitigated=None,
        impact="No impact provided",
        static_finding=True,
        dynamic_finding=False,
        component_name=dependency_name,
        component_version=dependency_version,
    )

    if advisory.get("cve"):
        finding.unsaved_vulnerability_ids = [advisory["cve"]]

    if locations_enabled() and dependency_name:
        purl_string = f"pkg:composer/{dependency_name}/{dependency_version}"
        finding.unsaved_locations.append(LocationData.dependency(purl=purl_string))

    return finding
