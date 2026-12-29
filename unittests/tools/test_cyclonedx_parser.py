import datetime

from dojo.models import Finding, Test
from dojo.tools.cyclonedx.parser import CycloneDXParser
from unittests.dojo_test_case import (
    DojoTestCase,
    get_unit_tests_scans_path,
    skip_unless_v2,
    skip_unless_v3,
    with_system_setting,
)


class TestCyclonedxParser(DojoTestCase):
    @skip_unless_v3
    def test_dependency_locations_carry_the_component_type(self):
        with (get_unit_tests_scans_path("cyclonedx") / "log4j.json").open(encoding="utf-8") as file:
            findings = CycloneDXParser().get_findings(file, Test())
        location = findings[0].unsaved_locations[0]
        self.assertEqual("dependency", location.type)
        self.assertEqual("library", location.data["component_type"])

    @staticmethod
    def _component_types(filename):
        """Parse a fixture and return {purl or name: component_type} for finding-level and product-level locations."""
        test = Test()
        with (get_unit_tests_scans_path("cyclonedx") / filename).open(encoding="utf-8") as file:
            findings = CycloneDXParser().get_findings(file, test)
        finding_level = {
            location.data["purl"] or location.data["name"]: location.data["component_type"]
            for finding in findings
            for location in finding.unsaved_locations
        }
        product_level = {location.data["purl"]: location.data["component_type"] for location in test.unsaved_metadata}
        return finding_level, product_level

    @skip_unless_v3
    def test_xml_dependency_locations_carry_the_component_type(self):
        # A non-library type, so the assertion cannot pass on a library default, and one component
        # with no type attribute, which carries an empty string (unknown).
        for filename in ("component_types_1.4.xml", "component_types_1.6.xml"):
            finding_level, product_level = self._component_types(filename)
            with self.subTest(filename=filename, level="finding"):
                self.assertEqual(
                    {
                        "pkg:huggingface/example-org/example-model@1.0": "machine-learning-model",
                        "pkg:pypi/urllib3@2.0.0": "",
                    },
                    finding_level,
                )
            with self.subTest(filename=filename, level="product"):
                self.assertEqual(
                    {
                        "pkg:huggingface/example-org/example-model@1.0": "machine-learning-model",
                        "pkg:pypi/requests@2.31.0": "library",
                        "pkg:pypi/urllib3@2.0.0": "",
                    },
                    product_level,
                )

    @skip_unless_v3
    def test_xml_legacy_extension_dependency_locations_carry_the_component_type(self):
        # Covers both legacy paths: a vulnerability embedded in its component, and a
        # root-level vulnerability resolved through the bom-ref.
        finding_level, product_level = self._component_types("component_types_legacy.xml")
        expected = {
            "pkg:huggingface/example-org/example-model@1.0": "machine-learning-model",
            "pkg:generic/example-dataset@2.0": "data",
            "pkg:pypi/urllib3@2.0.0": "",
        }
        with self.subTest(level="finding"):
            self.assertEqual(expected, finding_level)
        with self.subTest(level="product"):
            self.assertEqual(expected, product_level)

    @skip_unless_v3
    def test_json_dependency_locations_carry_the_component_type(self):
        # A missing type and an explicit null both carry an empty string, so the value is always a str.
        finding_level, product_level = self._component_types("component_types.json")
        with self.subTest(level="finding"):
            self.assertEqual(
                {
                    "pkg:huggingface/example-org/example-model@1.0": "machine-learning-model",
                    "pkg:pypi/urllib3@2.0.0": "",
                    "pkg:pypi/idna@3.4": "",
                    "example-dataset": "data",
                },
                finding_level,
            )
        with self.subTest(level="product"):
            self.assertEqual(
                {
                    "pkg:huggingface/example-org/example-model@1.0": "machine-learning-model",
                    "pkg:pypi/requests@2.31.0": "library",
                    "pkg:pypi/urllib3@2.0.0": "",
                    "pkg:pypi/idna@3.4": "",
                },
                product_level,
            )

    @staticmethod
    def _cpe_locations(filename):
        """Parse a fixture and return {vuln_id_from_tool: [cpe values]} and the product-level location types."""
        test = Test()
        with (get_unit_tests_scans_path("cyclonedx") / filename).open(encoding="utf-8") as file:
            findings = CycloneDXParser().get_findings(file, test)
        per_finding = {
            finding.vuln_id_from_tool: [
                location.data["cpe"]
                for location in getattr(finding, "unsaved_locations", [])
                if location.type == "cpe"
            ]
            for finding in findings
        }
        return per_finding, {location.type for location in test.unsaved_metadata}

    @skip_unless_v3
    def test_json_findings_carry_their_component_cpe_as_reported(self):
        # A 2.3 string and a 2.2 URI each pass through as the report spells them, a component with no
        # CPE gives none, and a component with a CPE but no vulnerability adds no product-level CPE.
        per_finding, product_types = self._cpe_locations("cpe_components.json")
        self.assertEqual(
            {
                "CVE-2099-1001": ["cpe:2.3:a:example_vendor:example_lib:1.2.3:*:*:*:*:*:*:*"],
                "CVE-2099-1002": ["cpe:/a:example_vendor:example_app:4.5"],
                "CVE-2099-1003": [],
            },
            per_finding,
        )
        self.assertEqual({"dependency"}, product_types)

    @skip_unless_v3
    def test_xml_findings_carry_their_component_cpe(self):
        per_finding, product_types = self._cpe_locations("cpe_components_1.4.xml")
        self.assertEqual(
            {
                "CVE-2099-1001": ["cpe:2.3:a:example_vendor:example_lib:1.2.3:*:*:*:*:*:*:*"],
                "CVE-2099-1003": [],
            },
            per_finding,
        )
        self.assertEqual({"dependency"}, product_types)

    @skip_unless_v3
    def test_xml_legacy_extension_findings_carry_their_component_cpe(self):
        # Both legacy paths: a vulnerability embedded in its component, and a root-level one
        # resolved through the bom-ref.
        per_finding, _product_types = self._cpe_locations("cpe_components_legacy.xml")
        self.assertEqual(
            {
                "CVE-2099-1002": ["cpe:/a:example_vendor:example_app:4.5"],
                "CVE-2099-1001": ["cpe:2.3:a:example_vendor:example_lib:1.2.3:*:*:*:*:*:*:*"],
                "CVE-2099-1003": [],
            },
            per_finding,
        )

    @skip_unless_v2
    def test_cpe_components_add_no_locations_with_locations_off(self):
        for filename in ("cpe_components.json", "cpe_components_1.4.xml", "cpe_components_legacy.xml"):
            with self.subTest(filename=filename):
                per_finding, product_types = self._cpe_locations(filename)
                self.assertTrue(per_finding)
                self.assertEqual(set(), product_types)
                self.assertTrue(all(cpes == [] for cpes in per_finding.values()))

    def test_grype_report(self):
        with (get_unit_tests_scans_path("cyclonedx") / "grype_dd_1_14_1.xml").open(encoding="utf-8") as file:
            parser = CycloneDXParser()
            findings = list(parser.get_findings(file, Test()))
            for finding in findings:
                self.assertIn(finding.severity, Finding.SEVERITIES)
            self.assertEqual(312, len(findings))
            with self.subTest(i=0):
                finding = findings[0]
                self.assertEqual("Low", finding.severity)
                self.assertEqual("Django", finding.component_name)
                self.assertEqual("2.2.18", finding.component_version)
                self.assertEqual(datetime.date(2021, 4, 13), datetime.datetime.date(finding.date))
            with self.subTest(i=200):
                finding = findings[200]
                self.assertEqual("Low", finding.severity)
                self.assertEqual("libopenjp2-7", finding.component_name)
                self.assertEqual("2.3.0-2+deb10u2", finding.component_version)
                vulnerability_ids = finding.unsaved_vulnerability_ids
                self.assertEqual(1, len(vulnerability_ids))
                self.assertEqual("CVE-2019-6988", vulnerability_ids[0])
                self.assertEqual(datetime.date(2021, 4, 13), datetime.datetime.date(finding.date))

    def test_spec1_report(self):
        """Test a report from the spec itself"""
        with (get_unit_tests_scans_path("cyclonedx") / "spec1.xml").open(encoding="utf-8") as file:
            parser = CycloneDXParser()
            findings = list(parser.get_findings(file, Test()))
            for finding in findings:
                self.assertIn(finding.severity, Finding.SEVERITIES)
            self.assertEqual(1, len(findings))
            with self.subTest(i=0):
                finding = findings[0]
                vulnerability_ids = finding.unsaved_vulnerability_ids
                self.assertEqual(1, len(vulnerability_ids))
                self.assertEqual("CVE-2018-7489", vulnerability_ids[0])
                self.assertEqual("Critical", finding.severity)
                self.assertIn(finding.cwe, [184, 502])  # there is 2 CWE in the report
                self.assertEqual("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", finding.cvssv3)
                self.assertEqual("jackson-databind", finding.component_name)
                self.assertEqual("2.9.9", finding.component_version)
                self.assertEqual("CVE-2018-7489", finding.vuln_id_from_tool)
                self.assertEqual("Upgrade\n", finding.mitigation)
                self.assertEqual(finding.component_name + ":" + finding.component_version + " | " + vulnerability_ids[0],
                                 finding.title)

    def test_spec1_report_low_first(self):
        """Test a report from the spec itself"""
        with (get_unit_tests_scans_path("cyclonedx") / "spec1_lowfirst.xml").open(encoding="utf-8") as file:
            parser = CycloneDXParser()
            findings = list(parser.get_findings(file, Test()))
            for finding in findings:
                self.assertIn(finding.severity, Finding.SEVERITIES)
            self.assertEqual(1, len(findings))
            with self.subTest(i=0):
                finding = findings[0]
                vulnerability_ids = finding.unsaved_vulnerability_ids
                self.assertEqual(1, len(vulnerability_ids))
                self.assertEqual("CVE-2018-7489", vulnerability_ids[0])
                self.assertEqual("Critical", finding.severity)
                self.assertIn(finding.cwe, [184, 502])  # there is 2 CWE in the report
                self.assertEqual("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", finding.cvssv3)
                self.assertEqual("jackson-databind", finding.component_name)
                self.assertEqual("2.9.9", finding.component_version)
                self.assertEqual("CVE-2018-7489", finding.vuln_id_from_tool)
                self.assertEqual("Upgrade\n", finding.mitigation)

    def test_cyclonedx_bom_report(self):
        with (get_unit_tests_scans_path("cyclonedx") / "cyclonedx_bom.xml").open(encoding="utf-8") as file:
            parser = CycloneDXParser()
            findings = parser.get_findings(file, Test())
            for finding in findings:
                self.assertIn(finding.severity, Finding.SEVERITIES)
            self.assertEqual(0, len(findings))

    def test_cyclonedx_jake_report(self):
        """Test a report generated by Jake"""
        with (get_unit_tests_scans_path("cyclonedx") / "jake.xml").open(encoding="utf-8") as file:
            parser = CycloneDXParser()
            findings = parser.get_findings(file, Test())
            for finding in findings:
                self.assertIn(finding.severity, Finding.SEVERITIES)
            self.assertEqual(0, len(findings))

    def test_cyclonedx_retirejs_report(self):
        """Test a report generated by RetireJS"""
        with (get_unit_tests_scans_path("cyclonedx") / "retirejs.latest.xml").open(encoding="utf-8") as file:
            parser = CycloneDXParser()
            findings = parser.get_findings(file, Test())
            for finding in findings:
                self.assertIn(finding.severity, Finding.SEVERITIES)
            self.assertEqual(0, len(findings))

    def test_cyclonedx_grype_11_report(self):
        """Test a report generated by Grype 0.11"""
        with (get_unit_tests_scans_path("cyclonedx") / "dd_1_15_0.xml").open(encoding="utf-8") as file:
            parser = CycloneDXParser()
            findings = parser.get_findings(file, Test())
            for finding in findings:
                self.assertIn(finding.severity, Finding.SEVERITIES)
            self.assertEqual(381, len(findings))
            with self.subTest(i=0):
                finding = findings[0]
                self.assertEqual("Low", finding.severity)
                self.assertEqual("apt", finding.component_name)
                self.assertEqual("1.8.2.1", finding.component_version)
                self.assertFalse(finding.is_mitigated)
                self.assertTrue(finding.active)
            with self.subTest(i=5):
                finding = findings[5]
                self.assertEqual("Info", finding.severity)
                self.assertEqual("bind9-host", finding.component_name)
                self.assertEqual("1:9.11.5.P4+dfsg-5.1+deb10u3", finding.component_version)
            with self.subTest(i=379):
                finding = findings[379]
                self.assertEqual("Low", finding.severity)
                self.assertEqual("tar", finding.component_name)
                self.assertEqual("1.30+dfsg-6", finding.component_version)
                vulnerability_ids = finding.unsaved_vulnerability_ids
                self.assertEqual(1, len(vulnerability_ids))
                self.assertEqual("CVE-2019-9923", vulnerability_ids[0])
                self.assertIn("urn:uuid:be0e9032-5b6b-4ce4-9be4-e5956a0309c1", finding.description)
                self.assertEqual("CVE-2019-9923", finding.vuln_id_from_tool)
            with self.subTest(i=380):
                finding = findings[380]
                self.assertEqual("Low", finding.severity)
                self.assertEqual("tar", finding.component_name)
                self.assertEqual("1.30+dfsg-6", finding.component_version)
                vulnerability_ids = finding.unsaved_vulnerability_ids
                self.assertEqual(1, len(vulnerability_ids))
                self.assertEqual("CVE-2021-20193", vulnerability_ids[0])
                self.assertIn("urn:uuid:17a8ccee-f13b-4d9d-abfc-f3964597df9a", finding.description)
                self.assertEqual("CVE-2021-20193", finding.vuln_id_from_tool)

    def test_cyclonedx_1_4_xml(self):
        """CycloneDX version 1.4 XML format"""
        with (get_unit_tests_scans_path("cyclonedx") / "valid-vulnerability-1.4.xml").open(encoding="utf-8") as file:
            parser = CycloneDXParser()
            findings = parser.get_findings(file, Test())
            for finding in findings:
                self.assertIn(finding.severity, Finding.SEVERITIES)
                finding.clean()
            self.assertEqual(1, len(findings))
            with self.subTest(i=0):
                finding = findings[0]
                self.assertEqual("jackson-databind:2.9.4 | SNYK-JAVA-COMFASTERXMLJACKSONCORE-32111", finding.title)
                self.assertEqual("Critical", finding.severity)
                self.assertEqual("jackson-databind", finding.component_name)
                self.assertEqual("2.9.4", finding.component_version)
                self.assertEqual(184, finding.cwe)  # primary is the first CWE in the report
                self.assertEqual([184, 502], finding.unsaved_cwes)  # there are 2 CWE in the report
                self.assertEqual("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", finding.cvssv3)
                self.assertIn(
                    "FasterXML jackson-databind before 2.7.9.3, 2.8.x before 2.8.11.1 and 2.9.x before 2.9.5 allows unauthenticated remote code execution",
                    finding.description,
                )
                self.assertIn(
                    "Upgrade com.fasterxml.jackson.core:jackson-databind to version 2.6.7.5, 2.8.11.1, 2.9.5 or higher.",
                    finding.mitigation,
                )
                self.assertIn(
                    "An optional explanation of why the application is not affected by the vulnerable component.",
                    finding.mitigation,
                )
                self.assertIn(
                    "GitHub Commit",
                    finding.references,
                )
                self.assertIn(
                    "https://github.com/FasterXML/jackson-databind/commit/6799f8f10cc78e9af6d443ed6982d00a13f2e7d2",
                    finding.references,
                )
                self.assertEqual("SNYK-JAVA-COMFASTERXMLJACKSONCORE-32111", finding.vuln_id_from_tool)
                vulnerability_ids = finding.unsaved_vulnerability_ids
                self.assertEqual(3, len(vulnerability_ids))
                self.assertEqual("SNYK-JAVA-COMFASTERXMLJACKSONCORE-32111", vulnerability_ids[0])
                self.assertEqual("CVE-2018-7489", vulnerability_ids[1])
                self.assertEqual("CVE-2018-7489", vulnerability_ids[2])
                self.assertTrue(finding.is_mitigated)
                self.assertFalse(finding.active)

    def test_cyclonedx_multiple_cwes_xml(self):
        """CycloneDX native 1.4 XML vulnerability block with more than one CWE"""
        with (get_unit_tests_scans_path("cyclonedx") / "multiple_cwes_fabricated.xml").open(encoding="utf-8") as file:
            parser = CycloneDXParser()
            findings = list(parser.get_findings(file, Test()))
            self.assertEqual(1, len(findings))
            finding = findings[0]
            self.assertEqual(79, finding.cwe)  # primary is the first CWE in the report
            self.assertEqual([79, 89], finding.unsaved_cwes)  # there are 2 CWE in the report

    def test_cyclonedx_1_4_json(self):
        """CycloneDX version 1.4 JSON format"""
        with (get_unit_tests_scans_path("cyclonedx") / "valid-vulnerability-1.4.json").open(encoding="utf-8") as file:
            parser = CycloneDXParser()
            findings = parser.get_findings(file, Test())
            for finding in findings:
                self.assertIn(finding.severity, Finding.SEVERITIES)
                finding.clean()
            self.assertEqual(1, len(findings))
            with self.subTest(i=0):
                finding = findings[0]
                self.assertEqual("jackson-databind:2.9.4 | SNYK-JAVA-COMFASTERXMLJACKSONCORE-32111", finding.title)
                self.assertEqual("Critical", finding.severity)
                self.assertEqual("jackson-databind", finding.component_name)
                self.assertEqual("2.9.4", finding.component_version)
                self.assertEqual(184, finding.cwe)  # primary is the first CWE in the report
                self.assertEqual([184, 502], finding.unsaved_cwes)  # there are 2 CWE in the report
                self.assertEqual("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", finding.cvssv3)
                self.assertIn(
                    "FasterXML jackson-databind before 2.7.9.3, 2.8.x before 2.8.11.1 and 2.9.x before 2.9.5 allows unauthenticated remote code execution",
                    finding.description,
                )
                self.assertIn(
                    "Upgrade com.fasterxml.jackson.core:jackson-databind to version 2.6.7.5, 2.8.11.1, 2.9.5 or higher.",
                    finding.mitigation,
                )
                self.assertIn(
                    "An optional explanation of why the application is not affected by the vulnerable component.",
                    finding.mitigation,
                )
                self.assertIn(
                    "GitHub Commit",
                    finding.references,
                )
                self.assertIn(
                    "https://github.com/FasterXML/jackson-databind/commit/6799f8f10cc78e9af6d443ed6982d00a13f2e7d2",
                    finding.references,
                )
                self.assertEqual("SNYK-JAVA-COMFASTERXMLJACKSONCORE-32111", finding.vuln_id_from_tool)
                vulnerability_ids = finding.unsaved_vulnerability_ids
                self.assertEqual(2, len(vulnerability_ids))
                self.assertEqual("SNYK-JAVA-COMFASTERXMLJACKSONCORE-32111", vulnerability_ids[0])
                self.assertEqual("CVE-2018-7489", vulnerability_ids[1])
                self.assertTrue(finding.is_mitigated)
                self.assertFalse(finding.active)

    def test_cyclonedx_1_4_jake_json(self):
        """CycloneDX version 1.4 JSON format produced by jake 1.4.1"""
        with (get_unit_tests_scans_path("cyclonedx") / "jake2.json").open(encoding="utf-8") as file:
            parser = CycloneDXParser()
            findings = parser.get_findings(file, Test())
            self.assertEqual(7, len(findings))
            for finding in findings:
                finding.clean()
                if finding.vuln_id_from_tool == "c7129ff8-08bc-4afe-82ec-7d97b9491741":
                    with self.subTest(i="CVE-2021-33203"):
                        self.assertIn(finding.severity, Finding.SEVERITIES)
                        self.assertEqual("Django:2.0 | c7129ff8-08bc-4afe-82ec-7d97b9491741", finding.title)
                        self.assertEqual("High", finding.severity)
                        self.assertEqual("Django", finding.component_name)
                        self.assertEqual("2.0", finding.component_version)
                        vulnerability_ids = finding.unsaved_vulnerability_ids
                        self.assertEqual(2, len(vulnerability_ids))
                        self.assertEqual("CVE-2021-33203", vulnerability_ids[1])
                        self.assertEqual("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", finding.cvssv3)
                        self.assertIn(
                            "Django before 2.2.24, 3.x before 3.1.12, and 3.2.x before 3.2.4 has a potential directory traversal",
                            finding.description,
                        )
                        self.assertEqual(datetime.date(2022, 1, 28), datetime.datetime.date(finding.date))
                elif finding.vuln_id_from_tool == "c9b6a6a5-01a4-4d4c-b480-b9d6825dc4d0":
                    with self.subTest(i="CVE-2018-7536"):
                        self.assertEqual("Django:2.0 | c9b6a6a5-01a4-4d4c-b480-b9d6825dc4d0", finding.title)
                        self.assertEqual("Medium", finding.severity)
                        self.assertEqual("Django", finding.component_name)
                        self.assertEqual("2.0", finding.component_version)
                        vulnerability_ids = finding.unsaved_vulnerability_ids
                        self.assertEqual(2, len(vulnerability_ids))
                        self.assertEqual("CVE-2018-7536", vulnerability_ids[1])
                        self.assertEqual("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L", finding.cvssv3)
                        self.assertIn(
                            "An issue was discovered in Django 2.0 before 2.0.3, 1.11 before 1.11.11, and 1.8 before 1.8.19.",
                            finding.description,
                        )
                        self.assertEqual(datetime.date(2022, 1, 28), datetime.datetime.date(finding.date))
                elif finding.vuln_id_from_tool == "90cfba6a-ddc9-4708-b131-5d875e8c558d":
                    with self.subTest(i="CVE-2018-6188"):
                        self.assertEqual("High", finding.severity)
                        self.assertEqual("Django", finding.component_name)
                        self.assertEqual("2.0", finding.component_version)
                        vulnerability_ids = finding.unsaved_vulnerability_ids
                        self.assertEqual(2, len(vulnerability_ids))
                        self.assertEqual("CVE-2018-6188", vulnerability_ids[1])
                        self.assertEqual("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", finding.cvssv3)
                        self.assertIn(
                            "django.contrib.auth.forms.AuthenticationForm in Django 2.0 before 2.0.2, and 1.11.8 and 1.11.9, allows remote attackers to obtain potentially sensitive information",
                            finding.description,
                        )
                        self.assertEqual(datetime.date(2022, 1, 28), datetime.datetime.date(finding.date))

    def test_cyclonedx_1_4_xml_cvssv31(self):
        """CycloneDX version 1.4 XML format"""
        with (get_unit_tests_scans_path("cyclonedx") / "log4j.xml").open(encoding="utf-8") as file:
            parser = CycloneDXParser()
            findings = parser.get_findings(file, Test())
            for finding in findings:
                self.assertIn(finding.severity, Finding.SEVERITIES)
                finding.clean()
            self.assertEqual(8, len(findings))
            with self.subTest(i=0):
                finding = findings[0]
                self.assertEqual("log4j-core:2.13.2 | CVE-2021-44228", finding.title)
                self.assertEqual("Critical", finding.severity)
                self.assertEqual("log4j-core", finding.component_name)
                self.assertEqual("2.13.2", finding.component_version)
                self.assertEqual("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", finding.cvssv3)

    def test_cyclonedx_1_4_json_cvssv31(self):
        """CycloneDX version 1.4 JSON format"""
        with (get_unit_tests_scans_path("cyclonedx") / "log4j.json").open(encoding="utf-8") as file:
            parser = CycloneDXParser()
            findings = parser.get_findings(file, Test())
            for finding in findings:
                self.assertIn(finding.severity, Finding.SEVERITIES)
                finding.clean()
            self.assertEqual(8, len(findings))
            with self.subTest(i=0):
                finding = findings[0]
                self.assertEqual("log4j-core:2.13.2 | CVE-2021-44228", finding.title)
                self.assertEqual("Critical", finding.severity)
                self.assertEqual("log4j-core", finding.component_name)
                self.assertEqual("2.13.2", finding.component_version)
                self.assertEqual("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", finding.cvssv3)

    def test_cyclonedx_1_4_json_nested_cvssv31(self):
        """CycloneDX version 1.4 JSON format"""
        with (get_unit_tests_scans_path("cyclonedx") / "nested-component-log4j.json").open(encoding="utf-8") as file:
            parser = CycloneDXParser()
            findings = parser.get_findings(file, Test())
            for finding in findings:
                self.assertIn(finding.severity, Finding.SEVERITIES)
                finding.clean()
            self.assertEqual(8, len(findings))
            with self.subTest(i=0):
                finding = findings[0]
                self.assertEqual("log4j-core:2.13.2 | CVE-2021-44228", finding.title)
                self.assertEqual("Critical", finding.severity)
                self.assertEqual("log4j-core", finding.component_name)
                self.assertEqual("2.13.2", finding.component_version)
                self.assertEqual("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", finding.cvssv3)

    def test_cyclonedx_issue_9277(self):
        """CycloneDX version 1.5 JSON format"""
        with (get_unit_tests_scans_path("cyclonedx") / "issue_9277.json").open(encoding="utf-8") as file:
            parser = CycloneDXParser()
            findings = parser.get_findings(file, Test())
            for finding in findings:
                self.assertIn(finding.severity, Finding.SEVERITIES)
                finding.clean()
            self.assertEqual(14, len(findings))
            with self.subTest(i=0):
                finding = findings[1]
                self.assertEqual("Description was not provided.", finding.description)

    def test_cyclonedx_issue_8022(self):
        """CycloneDX version 1.4 JSON format"""
        with (get_unit_tests_scans_path("cyclonedx") / "issue_8022.json").open(encoding="utf-8") as file:
            parser = CycloneDXParser()
            findings = parser.get_findings(file, Test())
            for finding in findings:
                self.assertIn(finding.severity, Finding.SEVERITIES)
                finding.clean()
            self.assertEqual(1, len(findings))

    def test_cyclonedx_no_severity(self):
        """CycloneDX version 1.4 JSON format"""
        with (get_unit_tests_scans_path("cyclonedx") / "no-severity.json").open(encoding="utf-8") as file:
            parser = CycloneDXParser()
            findings = parser.get_findings(file, Test())
            self.assertEqual(1, len(findings))
            finding = findings[0]
            # There is so little information in the vulnerability, that we cannot build a proper title
            self.assertEqual("None:None | CVE-2021-44228", finding.title)
            self.assertEqual("Critical", finding.severity)
            # The score will be evaluated when the finding save method is ran
            # self.assertEqual(10.0, finding.cvssv3_score)
            self.assertEqual("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", finding.cvssv3)

    def test_cyclonedx_vex_bom_link_purl_off_by_default(self):
        """With the System Settings option off, a reference missing from the BOM keeps an empty component, as in earlier releases"""
        with (get_unit_tests_scans_path("cyclonedx") / "vex_bom_link_purl.json").open(encoding="utf-8") as file:
            findings = CycloneDXParser().get_findings(file, Test())
            self.assertEqual(5, len(findings))
            for finding in findings:
                self.assertIsNone(finding.component_name)
                self.assertIsNone(finding.component_version)
                self.assertTrue(finding.title.startswith("None:None | "), finding.title)

    @with_system_setting("cyclonedx_component_from_purl_ref", value=True)
    def test_cyclonedx_vex_bom_link_purl(self):
        """A VEX kept apart from its SBOM points at components through BOM-links whose bom-ref is a purl"""
        with (get_unit_tests_scans_path("cyclonedx") / "vex_bom_link_purl.json").open(encoding="utf-8") as file:
            parser = CycloneDXParser()
            findings = parser.get_findings(file, Test())
            for finding in findings:
                self.assertIn(finding.severity, Finding.SEVERITIES)
                finding.clean()
            self.assertEqual(5, len(findings))
            with self.subTest(i=0):
                finding = findings[0]
                self.assertEqual("libssl3t64:3.5.4-1~deb13u1 | CVE-2025-11187", finding.title)
                self.assertEqual("libssl3t64", finding.component_name)
                self.assertEqual("3.5.4-1~deb13u1", finding.component_version)
                self.assertEqual("Critical", finding.severity)
            with self.subTest(i=1):
                finding = findings[1]
                self.assertEqual("openssl:3.5.4-1~deb13u1 | CVE-2025-11187", finding.title)
                self.assertEqual("openssl", finding.component_name)
                self.assertEqual("3.5.4-1~deb13u1", finding.component_version)
            with self.subTest(i=2):
                finding = findings[2]
                self.assertEqual("passwd:1:4.17.4-2 | CVE-2024-56433", finding.title)
                self.assertEqual("passwd", finding.component_name)
                self.assertEqual("1:4.17.4-2", finding.component_version)
                self.assertEqual("High", finding.severity)
            with self.subTest(i=3):
                # %23 is part of the version, not the start of a subpath
                finding = findings[3]
                self.assertEqual("example:1.0#build | CVE-2024-56433", finding.title)
                self.assertEqual("example", finding.component_name)
                self.assertEqual("1.0#build", finding.component_version)
            with self.subTest(i=4):
                # the purl of i=2, with the whole bom-ref percent-encoded
                finding = findings[4]
                self.assertEqual("passwd", finding.component_name)
                self.assertEqual("1:4.17.4-2", finding.component_version)

    @with_system_setting("cyclonedx_component_from_purl_ref", value=True)
    def test_cyclonedx_xml_empty_affects_ref(self):
        """An empty <ref/> in a vulnerability's affects does not crash the parser and gives no component"""
        with (get_unit_tests_scans_path("cyclonedx") / "empty_affects_ref.xml").open(encoding="utf-8") as file:
            parser = CycloneDXParser()
            findings = parser.get_findings(file, Test())
            self.assertEqual(1, len(findings))
            finding = findings[0]
            finding.clean()
            self.assertEqual("None:None | CVE-2021-0001", finding.title)
            self.assertIsNone(finding.component_name)
            self.assertIsNone(finding.component_version)
            self.assertEqual("High", finding.severity)
