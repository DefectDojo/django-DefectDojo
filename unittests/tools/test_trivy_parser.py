import io
import json
import re

from dojo.models import Test
from dojo.tools.trivy.parser import TrivyParser
from unittests.dojo_test_case import DojoTestCase, get_unit_tests_scans_path, skip_unless_v3


def sample_path(file_name):
    return get_unit_tests_scans_path("trivy") / file_name


class TestTrivyParser(DojoTestCase):

    def test_legacy_no_vuln(self):
        with sample_path("legacy_no_vuln.json").open(encoding="utf-8") as test_file:
            parser = TrivyParser()
            trivy_findings = parser.get_findings(test_file, Test())
            self.assertEqual(len(trivy_findings), 0)

    def test_legacy_many_vulns(self):
        with sample_path("legacy_many_vulns.json").open(encoding="utf-8") as test_file:
            parser = TrivyParser()
            findings = parser.get_findings(test_file, Test())
            self.assertEqual(len(findings), 93)
            # Legacy reports have no "Class" field; tags must not contain None
            # or the import pipeline crashes in clean_tags (TypeError)
            for finding in findings:
                self.assertNotIn(None, finding.unsaved_tags)
            finding = findings[0]
            self.assertEqual("Low", finding.severity)
            self.assertEqual(1, len(finding.unsaved_vulnerability_ids))
            self.assertEqual("CVE-2011-3374", finding.unsaved_vulnerability_ids[0])
            self.assertEqual(347, finding.cwe)
            self.assertEqual("apt", finding.component_name)
            self.assertEqual("1.8.2.2", finding.component_version)

    def test_scheme_2_no_vuln(self):
        with sample_path("scheme_2_no_vuln.json").open(encoding="utf-8") as test_file:
            parser = TrivyParser()
            trivy_findings = parser.get_findings(test_file, Test())
            self.assertEqual(len(trivy_findings), 0)

    def test_scheme_2_many_vulns(self):
        with sample_path("scheme_2_many_vulns.json").open(encoding="utf-8") as test_file:
            parser = TrivyParser()
            findings = parser.get_findings(test_file, Test())
            self.assertEqual(len(findings), 5)
            finding = findings[0]
            self.assertEqual("Medium", finding.severity)
            self.assertEqual("CVE-2020-15999 freetype 2.9.1-r2", finding.title)
            self.assertEqual(1, len(finding.unsaved_vulnerability_ids))
            self.assertEqual("CVE-2020-15999", finding.unsaved_vulnerability_ids[0])
            self.assertEqual(787, finding.cwe)
            self.assertEqual("freetype", finding.component_name)
            self.assertEqual("app/libs/freetype-2.9.1-r2", finding.file_path)
            self.assertEqual("2.9.1-r2", finding.component_version)
            self.assertIsNotNone(finding.description)
            self.assertIsNotNone(finding.references)
            self.assertEqual("2.9.1-r3", finding.mitigation)
            self.assertEqual("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H", finding.cvssv3)
            self.assertTrue(finding.static_finding)
            self.assertFalse(finding.dynamic_finding)
            finding = findings[1]
            self.assertEqual("High", finding.severity)
            self.assertEqual("CVE-2020-28196 krb5-libs 1.15.5-r0", finding.title)
            self.assertEqual(1, len(finding.unsaved_vulnerability_ids))
            self.assertEqual("CVE-2020-28196", finding.unsaved_vulnerability_ids[0])
            self.assertEqual(674, finding.cwe)
            self.assertEqual("krb5-libs", finding.component_name)
            self.assertEqual("app/libs/krb5-libs-1.15.5-r0", finding.file_path)
            self.assertEqual("1.15.5-r0", finding.component_version)
            self.assertIsNotNone(finding.description)
            self.assertIsNotNone(finding.references)
            self.assertEqual("1.15.5-r1", finding.mitigation)
            self.assertEqual("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", finding.cvssv3)
            self.assertTrue(finding.static_finding)
            self.assertFalse(finding.dynamic_finding)
            self.assertTrue(finding.fix_available)

    def test_misconfigurations_and_secrets(self):
        with sample_path("misconfigurations_and_secrets.json").open(encoding="utf-8") as test_file:
            parser = TrivyParser()
            findings = parser.get_findings(test_file, Test())
            self.assertEqual(len(findings), 5)
            finding = findings[2]
            self.assertEqual("DS002 - Image user should not be 'root'", finding.title)
            self.assertEqual("High", finding.severity)
            description = """**Target:** Dockerfile
**Type:** Dockerfile Security Check

Running containers with 'root' user can lead to a container escape situation. It is a best practice to run containers as non-root users, which can be done by adding a 'USER' statement to the Dockerfile.
Specify at least 1 USER command in Dockerfile with non-root user as argument
"""
            self.assertEqual(description, finding.description)
            self.assertEqual("Add 'USER <non root user name>' line to the Dockerfile", finding.mitigation)
            references = """https://avd.aquasec.com/misconfig/ds002
https://docs.docker.com/develop/develop-images/dockerfile_best-practices/"""
            self.assertEqual(references, finding.references)
            self.assertEqual(["dockerfile", "config"], finding.unsaved_tags)
            finding = findings[3]
            self.assertEqual("Secret detected in Dockerfile - GitHub Personal Access Token", finding.title)
            self.assertEqual("Critical", finding.severity)
            description = """GitHub Personal Access Token
**Category:** GitHub
**Match:** ENV GITHUB_PAT=*****
"""
            self.assertEqual(description, finding.description)
            self.assertEqual("Dockerfile", finding.file_path)
            self.assertEqual(24, finding.line)
            self.assertEqual(["secret"], finding.unsaved_tags)

    def test_kubernetes(self):
        with sample_path("kubernetes.json").open(encoding="utf-8") as test_file:
            parser = TrivyParser()
            findings = parser.get_findings(test_file, Test())
            self.assertEqual(len(findings), 20)
            finding = findings[0]
            self.assertEqual("CVE-2020-27350 apt 1.8.2.1", finding.title)
            self.assertEqual("Medium", finding.severity)
            description = """apt: integer overflows and underflows while parsing .deb packages
**Target:** gcr.io/google_samples/gb-redis-follower:v2 (debian 10.4)
**Type:** debian
**Fixed version:** 1.8.2.2

APT had several integer overflows and underflows while parsing .deb packages, aka GHSL-2020-168 GHSL-2020-169, in files apt-pkg/contrib/extracttar.cc, apt-pkg/deb/debfile.cc, and apt-pkg/contrib/arfile.cc. This issue affects: apt 1.2.32ubuntu0 versions prior to 1.2.32ubuntu0.2; 1.6.12ubuntu0 versions prior to 1.6.12ubuntu0.2; 2.0.2ubuntu0 versions prior to 2.0.2ubuntu0.2; 2.1.10ubuntu0 versions prior to 2.1.10ubuntu0.1;
"""
            self.assertEqual(description, finding.description)
            self.assertEqual("1.8.2.2", finding.mitigation)
            self.assertEqual(1, len(finding.unsaved_vulnerability_ids))
            self.assertEqual("CVE-2020-27350", finding.unsaved_vulnerability_ids[0])
            self.assertEqual(["debian", "os-pkgs"], finding.unsaved_tags)
            self.assertEqual("apt", finding.component_name)
            self.assertEqual("1.8.2.1", finding.component_version)
            self.assertEqual("default / Deployment / redis-follower", finding.service)
            self.assertEqual(finding.file_path, "gcr.io/google_samples/gb-redis-follower:v2 (debian 10.4)")
            finding = findings[5]
            self.assertEqual("CVE-2020-27350 apt 1.8.2.1", finding.title)
            self.assertEqual("Medium", finding.severity)
            description = """apt: integer overflows and underflows while parsing .deb packages
**Target:** docker.io/redis:6.0.5 (debian 10.4)
**Type:** debian
**Fixed version:** 1.8.2.2

APT had several integer overflows and underflows while parsing .deb packages, aka GHSL-2020-168 GHSL-2020-169, in files apt-pkg/contrib/extracttar.cc, apt-pkg/deb/debfile.cc, and apt-pkg/contrib/arfile.cc. This issue affects: apt 1.2.32ubuntu0 versions prior to 1.2.32ubuntu0.2; 1.6.12ubuntu0 versions prior to 1.6.12ubuntu0.2; 2.0.2ubuntu0 versions prior to 2.0.2ubuntu0.2; 2.1.10ubuntu0 versions prior to 2.1.10ubuntu0.1;
"""
            self.assertEqual(description, finding.description)
            self.assertEqual("1.8.2.2", finding.mitigation)
            self.assertEqual(1, len(finding.unsaved_vulnerability_ids))
            self.assertEqual("CVE-2020-27350", finding.unsaved_vulnerability_ids[0])
            self.assertEqual(["debian", "os-pkgs"], finding.unsaved_tags)
            self.assertEqual("apt", finding.component_name)
            self.assertEqual("1.8.2.1", finding.component_version)
            self.assertEqual("default / Deployment / redis-leader", finding.service)
            finding = findings[10]
            self.assertEqual("KSV001 - Process can elevate its own privileges", finding.title)
            self.assertEqual("Medium", finding.severity)
            description = """**Target:** Deployment/redis-follower
**Type:** Kubernetes Security Check

A program inside the container can elevate its own privileges and run as root, which might give the program control over the container and node.
Container 'follower' of Deployment 'redis-follower' should set 'securityContext.allowPrivilegeEscalation' to false
Number  Content
132                     - image: gcr.io/google_samples/gb-redis-follower:v2
133                       imagePullPolicy: IfNotPresent
134                       name: follower
135                       ports:
136                         - containerPort: 6379
137                           protocol: TCP
138                       resources:
139                         requests:
140                             cpu: 100m
141"""
            re_description = re.sub(r"\s+", " ", description)
            re_finding_description = re.sub(r"\s+", " ", finding.description)
            self.assertEqual(re_description.strip(), re_finding_description.strip())
            self.assertEqual("Set 'set containers[].securityContext.allowPrivilegeEscalation' to 'false'.", finding.mitigation)
            self.assertEqual(finding.unsaved_vulnerability_ids, ["KSV001"])
            self.assertEqual(["kubernetes", "config"], finding.unsaved_tags)
            self.assertIsNone(finding.component_name)
            self.assertIsNone(finding.component_version)
            self.assertEqual("default / Deployment / redis-follower", finding.service)

    def test_license_scheme(self):
        with sample_path("license_scheme.json").open(encoding="utf-8") as test_file:
            parser = TrivyParser()
            findings = parser.get_findings(test_file, Test())
            self.assertEqual(len(findings), 19)
            finding = findings[0]
            self.assertEqual("High", finding.severity)
            self.assertEqual("", finding.file_path)
            self.assertEqual(1, finding.scanner_confidence)
            self.assertEqual("", finding.url)
            description = """GPL-2.0
**Category:** restricted
**Package:** alpine-baselayout
"""
            self.assertEqual(description, finding.description)

    def test_issue_9092(self):
        with sample_path("issue_9092.json").open(encoding="utf-8") as test_file:
            parser = TrivyParser()
            findings = parser.get_findings(test_file, Test())
            self.assertEqual(len(findings), 1)
            finding = findings[0]
            self.assertEqual("High", finding.severity)
            self.assertEqual(finding.file_path, "requirements.txt")

    def test_issue_9170(self):
        with sample_path("issue_9170.json").open(encoding="utf-8") as test_file:
            parser = TrivyParser()
            findings = parser.get_findings(test_file, Test())
            self.assertEqual(len(findings), 37)
            finding = findings[0]
            self.assertEqual("Low", finding.severity)
            self.assertEqual("KSV116 - Runs with a root primary or supplementary GID", finding.title)

    def test_issue_9263(self):
        with sample_path("issue_9263.json").open(encoding="utf-8") as test_file:
            parser = TrivyParser()
            findings = parser.get_findings(test_file, Test())
            self.assertEqual(len(findings), 1)
            finding = findings[0]
            self.assertEqual("High", finding.severity)

    def test_issue_9333(self):
        with sample_path("issue_9333.json").open(encoding="utf-8") as test_file:
            parser = TrivyParser()
            findings = parser.get_findings(test_file, Test())
            self.assertEqual(len(findings), 13)
            finding = findings[0]
            self.assertEqual("Low", finding.severity)

    def test_issue_10991(self):
        with sample_path("issue_10991.json").open(encoding="utf-8") as test_file:
            parser = TrivyParser()
            findings = parser.get_findings(test_file, Test())
            self.assertEqual(len(findings), 37)

    def test_all_statuses(self):
        with sample_path("all_statuses.json").open(encoding="utf-8") as test_file:
            parser = TrivyParser()
            findings = parser.get_findings(test_file, Test())
            self.assertEqual(len(findings), 8)

            with self.subTest("unknown"):
                finding = findings[0]
                self.assertEqual(True, finding.active)
                self.assertEqual(False, finding.verified)
                self.assertEqual(False, finding.false_p)
                self.assertEqual(False, finding.out_of_scope)
                self.assertEqual(False, finding.is_mitigated)

            with self.subTest("not_affected"):
                finding = findings[1]
                self.assertEqual(False, finding.active)
                self.assertEqual(True, finding.verified)
                self.assertEqual(False, finding.false_p)
                self.assertEqual(False, finding.out_of_scope)
                self.assertEqual(True, finding.is_mitigated)

            with self.subTest("affected"):
                finding = findings[2]
                self.assertEqual(True, finding.active)
                self.assertEqual(True, finding.verified)
                self.assertEqual(False, finding.false_p)
                self.assertEqual(False, finding.out_of_scope)
                self.assertEqual(False, finding.is_mitigated)

            with self.subTest("fixed"):
                finding = findings[3]
                self.assertEqual(True, finding.active)
                self.assertEqual(True, finding.verified)
                self.assertEqual(False, finding.false_p)
                self.assertEqual(False, finding.out_of_scope)
                self.assertEqual(False, finding.is_mitigated)

            with self.subTest("under_investigation"):
                finding = findings[4]
                self.assertEqual(True, finding.active)
                self.assertEqual(False, finding.verified)
                self.assertEqual(False, finding.false_p)
                self.assertEqual(False, finding.out_of_scope)
                self.assertEqual(False, finding.is_mitigated)

            with self.subTest("will_not_fix"):
                finding = findings[5]
                self.assertEqual(True, finding.active)
                self.assertEqual(True, finding.verified)
                self.assertEqual(False, finding.false_p)
                self.assertEqual(False, finding.out_of_scope)
                self.assertEqual(False, finding.is_mitigated)

            with self.subTest("fix_deferred"):
                finding = findings[6]
                self.assertEqual(True, finding.active)
                self.assertEqual(True, finding.verified)
                self.assertEqual(False, finding.false_p)
                self.assertEqual(False, finding.out_of_scope)
                self.assertEqual(False, finding.is_mitigated)

            with self.subTest("end_of_life"):
                finding = findings[7]
                self.assertEqual(True, finding.active)
                self.assertEqual(True, finding.verified)
                self.assertEqual(False, finding.false_p)
                self.assertEqual(False, finding.out_of_scope)
                self.assertEqual(False, finding.is_mitigated)

            with self.subTest("multiple_cwes"):
                # CVE-2018-1000876 reports CweIDs ["CWE-190", "CWE-787"].
                # primary cwe is the first entry; the full list is persisted via unsaved_cwes
                finding = findings[3]
                self.assertEqual("CVE-2018-1000876 binutils 2.31.1-16", finding.title)
                self.assertEqual(190, finding.cwe)
                self.assertEqual([190, 787], finding.unsaved_cwes)

            with self.subTest("single_cwe"):
                # CVE-2018-12697 reports a single CweID; unsaved_cwes mirrors it
                finding = findings[4]
                self.assertEqual(476, finding.cwe)
                self.assertEqual([476], finding.unsaved_cwes)

            with self.subTest("no_cwe"):
                # findings without CweIDs leave unsaved_cwes unset
                finding = findings[2]
                self.assertEqual(0, finding.cwe)
                self.assertIsNone(finding.unsaved_cwes)

    def test_cvss_severity_sources(self):
        """Testing with two findings - one where SeveritySource matches the CVSS entry, and one that does not"""
        with sample_path("cvss_severity_source.json").open(encoding="utf-8") as test_file:
            parser = TrivyParser()
            findings = parser.get_findings(test_file, Test())
            self.assertEqual(len(findings), 2)
            with self.subTest("SeveritySource matches the CVSS entry"):
                finding = findings[0]
                self.assertEqual("Medium", finding.severity)
                self.assertEqual("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N", finding.cvssv3)
                self.assertEqual(6.5, finding.cvssv3_score)

            with self.subTest("SeveritySource does not match the CVSS entry"):
                finding = findings[1]
                self.assertEqual("High", finding.severity)
                self.assertEqual("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N", finding.cvssv3)
                self.assertEqual(7.5, finding.cvssv3_score)

    def test_cvssv3_and_cvssv4_from_the_same_source(self):
        """A source that gives both a CVSSv4 and a CVSSv3 vector keeps both, and a bare V40Score is read"""
        with sample_path("cvssv3_and_cvssv4_same_source.json").open(encoding="utf-8") as test_file:
            parser = TrivyParser()
            findings = parser.get_findings(test_file, Test())
            self.assertEqual(len(findings), 2)
            with self.subTest("CVSSv4 and CVSSv3 vectors"):
                finding = findings[0]
                self.assertEqual("Medium", finding.severity)
                self.assertEqual("CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N", finding.cvssv4)
                self.assertEqual(6.3, finding.cvssv4_score)
                self.assertEqual("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:N", finding.cvssv3)
                self.assertEqual(5.3, finding.cvssv3_score)
            with self.subTest("CVSSv4 score only"):
                finding = findings[1]
                self.assertEqual("Low", finding.severity)
                self.assertIsNone(finding.cvssv4)
                self.assertEqual(2.3, finding.cvssv4_score)

    def test_severity_prio(self):
        # this tests issue #13647. The unittest file is just a copy of cvss_severity_source.json with edited severities
        with sample_path("severity_prio.json").open(encoding="utf-8") as test_file:
            parser = TrivyParser()
            findings = parser.get_findings(test_file, Test())
            self.assertEqual(len(findings), 2)
            with self.subTest("SeveritySource matches the CVSS entry"):
                finding = findings[0]
                self.assertEqual("Low", finding.severity)
                self.assertEqual("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N", finding.cvssv3)
                self.assertEqual(6.5, finding.cvssv3_score)

            with self.subTest("SeveritySource does not match the CVSS entry"):
                finding = findings[1]
                self.assertEqual("Critical", finding.severity)
                self.assertEqual("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N", finding.cvssv3)
                self.assertEqual(7.5, finding.cvssv3_score)

    def test_misconfig_fields(self):
        # this tests issue #14136. The unittest file is just a copy of cvss_severity_source.json with edited severities
        with sample_path("issue_14136.json").open(encoding="utf-8") as test_file:
            parser = TrivyParser()
            findings = parser.get_findings(test_file, Test())
            self.assertEqual(len(findings), 1)
            self.assertEqual("Low", findings[0].severity)

    def test_cvssv4_severity_sources(self):
        """Testing with three findings with CVSSv4 scores"""
        with sample_path("cvssv4_severity_source.json").open(encoding="utf-8") as test_file:
            parser = TrivyParser()
            findings = parser.get_findings(test_file, Test())
            self.assertEqual(len(findings), 3)
            with self.subTest("CVSSv4 finding"):
                finding = findings[0]
                self.assertEqual("Medium", finding.severity)
                self.assertEqual("CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N", finding.cvssv4)
                self.assertEqual(6.3, finding.cvssv4_score)

    def test_cwe_placeholders_are_skipped(self):
        def vulnerability(vuln_id, cwe_ids):
            return {
                "VulnerabilityID": vuln_id,
                "PkgName": "openssl",
                "InstalledVersion": "3.0.11-1",
                "Severity": "HIGH",
                "CweIDs": cwe_ids,
            }

        report = {
            "SchemaVersion": 2,
            "ArtifactName": "example:latest",
            "Results": [
                {
                    "Target": "example:latest (debian 12)",
                    "Class": "os-pkgs",
                    "Type": "debian",
                    "Vulnerabilities": [
                        vulnerability("CVE-2023-0001", ["NVD-CWE-noinfo"]),
                        vulnerability("CVE-2023-0002", ["NVD-CWE-Other", "CWE-79", "CWE-80"]),
                    ],
                },
            ],
        }
        findings = TrivyParser().get_findings(io.StringIO(json.dumps(report)), Test())
        self.assertEqual([0, 79], [finding.cwe for finding in findings])
        self.assertEqual([79, 80], findings[1].unsaved_cwes)


class TestTrivyParserDependencyLocations(DojoTestCase):

    """A vulnerability's package becomes a Dependency location, by Package URL when Trivy reports one."""

    def _dependency_locations(self, finding):
        return [loc.data for loc in finding.unsaved_locations if loc.type == "dependency"]

    @skip_unless_v3
    def test_the_reported_package_url_identifies_the_dependency(self):
        with (get_unit_tests_scans_path("trivy") / "cvss_severity_source.json").open(encoding="utf-8") as test_file:
            findings = TrivyParser().get_findings(test_file, Test())
        curl = next(finding for finding in findings if finding.component_name == "curl")
        dependencies = self._dependency_locations(curl)
        self.assertEqual(1, len(dependencies))
        self.assertEqual("pkg:deb/ubuntu/curl@7.81.0-1ubuntu1.14?arch=amd64&distro=ubuntu-22.04", dependencies[0]["purl"])
        self.assertEqual("", dependencies[0]["name"])

    @skip_unless_v3
    def test_a_package_without_a_package_url_falls_back_to_name_and_version(self):
        with (get_unit_tests_scans_path("trivy") / "cvss_severity_source.json").open(encoding="utf-8") as test_file:
            findings = TrivyParser().get_findings(test_file, Test())
        certifi = next(finding for finding in findings if finding.component_name == "certifi")
        dependencies = self._dependency_locations(certifi)
        self.assertEqual(1, len(dependencies))
        self.assertEqual("", dependencies[0]["purl"])
        self.assertEqual("certifi", dependencies[0]["name"])
        self.assertEqual(certifi.component_version, dependencies[0]["version"])

    @skip_unless_v3
    def test_a_package_url_that_does_not_parse_falls_back_to_name_and_version(self):
        report = {
            "SchemaVersion": 2,
            "Results": [
                {
                    "Target": "requirements.txt",
                    "Class": "lang-pkgs",
                    "Type": "pip",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2023-37920",
                            "PkgName": "certifi",
                            "PkgIdentifier": {"PURL": "not-a-package-url"},
                            "InstalledVersion": "2022.12.7",
                            "Severity": "HIGH",
                        },
                    ],
                },
            ],
        }
        (finding,) = TrivyParser().get_findings(io.BytesIO(json.dumps(report).encode()), Test())
        dependencies = self._dependency_locations(finding)
        self.assertEqual(1, len(dependencies))
        self.assertEqual("", dependencies[0]["purl"])
        self.assertEqual("certifi", dependencies[0]["name"])
        self.assertEqual("2022.12.7", dependencies[0]["version"])


class TestTrivyParserImageLocations(DojoTestCase):

    """A container_image scan attaches the scanned image to every finding as an Image location."""

    def _image_locations(self, finding):
        return [loc.data for loc in finding.unsaved_locations if loc.type == "image"]

    @skip_unless_v3
    def test_tag_only_image_when_no_digest_is_reported(self):
        with (get_unit_tests_scans_path("trivy") / "scheme_2_many_vulns.json").open(encoding="utf-8") as test_file:
            findings = TrivyParser().get_findings(test_file, Test())
        self.assertTrue(findings)
        for finding in findings:
            self.assertEqual(
                [{"registry": "", "repository": "teamdojo", "digest": "", "tag": "latest", "oci_source": "", "oci_revision": ""}],
                self._image_locations(finding),
            )

    @skip_unless_v3
    def test_one_image_location_per_repo_digest(self):
        with (get_unit_tests_scans_path("trivy") / "image_multi_digest.json").open(encoding="utf-8") as test_file:
            findings = TrivyParser().get_findings(test_file, Test())
        self.assertEqual(1, len(findings))
        self.assertEqual(
            [
                {"registry": "ghcr.io", "repository": "example/api", "digest": "sha256:a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1", "tag": "1.4.2", "oci_source": "", "oci_revision": ""},
                {"registry": "ghcr.io", "repository": "example/api", "digest": "sha256:b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2", "tag": "1.4.2", "oci_source": "", "oci_revision": ""},
            ],
            self._image_locations(findings[0]),
        )

    @skip_unless_v3
    def test_non_image_artifacts_add_no_image_location(self):
        with (get_unit_tests_scans_path("trivy") / "misconfigurations_and_secrets.json").open(encoding="utf-8") as test_file:
            findings = TrivyParser().get_findings(test_file, Test())
        self.assertTrue(findings)
        for finding in findings:
            self.assertEqual([], self._image_locations(finding))
