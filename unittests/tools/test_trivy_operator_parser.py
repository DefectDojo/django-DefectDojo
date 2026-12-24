import io
import json
from datetime import date

from dojo.models import System_Settings, Test
from dojo.tools.trivy_operator.parser import TrivyOperatorParser
from dojo.tools.trivy_operator.service import build_replicaset_note, build_service
from unittests.dojo_test_case import (
    DojoTestCase,
    get_unit_tests_scans_path,
    refresh_system_settings_cache,
    skip_unless_v3,
    with_system_setting,
)


def sample_path(file_name):
    return get_unit_tests_scans_path("trivy_operator") / file_name


class TestTrivyOperatorParser(DojoTestCase):

    def test_configauditreport_no_vuln(self):
        with sample_path("configauditreport_no_vuln.json").open(encoding="utf-8") as test_file:
            parser = TrivyOperatorParser()
            findings = parser.get_findings(test_file, Test())
            self.assertEqual(len(findings), 0)

    def test_configauditreport_single_vulns(self):
        with sample_path("configauditreport_single_vuln.json").open(encoding="utf-8") as test_file:
            parser = TrivyOperatorParser()
            findings = parser.get_findings(test_file, Test())
            self.assertEqual(len(findings), 1)
            finding = findings[0]
            self.assertEqual("Low", finding.severity)
            self.assertEqual(1, len(finding.unsaved_vulnerability_ids))
            self.assertEqual("AVD-KSV-0014", finding.unsaved_vulnerability_ids[0])
            self.assertEqual("KSV014 - Root file system is not read-only", finding.title)

    def test_configauditreport_many_vulns(self):
        with sample_path("configauditreport_many.json").open(encoding="utf-8") as test_file:
            parser = TrivyOperatorParser()
            findings = parser.get_findings(test_file, Test())
            self.assertEqual(len(findings), 13)
            finding = findings[0]
            self.assertEqual("Low", finding.severity)
            self.assertEqual(1, len(finding.unsaved_vulnerability_ids))
            self.assertEqual("AVD-KSV-0014", finding.unsaved_vulnerability_ids[0])
            self.assertEqual("KSV014 - Root file system is not read-only", finding.title)
            finding = findings[1]
            self.assertEqual("Low", finding.severity)
            self.assertEqual(1, len(finding.unsaved_vulnerability_ids))
            self.assertEqual("AVD-KSV-0016", finding.unsaved_vulnerability_ids[0])
            self.assertEqual("KSV016 - Memory requests not specified", finding.title)

    def test_vulnerabilityreport_no_vuln(self):
        with sample_path("vulnerabilityreport_no_vuln.json").open(encoding="utf-8") as test_file:
            parser = TrivyOperatorParser()
            findings = parser.get_findings(test_file, Test())
            self.assertEqual(len(findings), 0)

    def test_vulnerabilityreport_single_vulns(self):
        with sample_path("vulnerabilityreport_single_vuln.json").open(encoding="utf-8") as test_file:
            parser = TrivyOperatorParser()
            findings = parser.get_findings(test_file, Test())
            self.assertEqual(len(findings), 1)
            finding = findings[0]
            self.assertEqual("Critical", finding.severity)
            self.assertEqual(1, len(finding.unsaved_vulnerability_ids))
            self.assertEqual("CVE-2023-23914", finding.unsaved_vulnerability_ids[0])
            self.assertEqual("CVE-2023-23914 curl 7.87.0-r1", finding.title)
            self.assertEqual("7.87.0-r2", finding.mitigation)
            self.assertEqual(4.2, finding.cvssv3_score)
            self.assertEqual(True, finding.fix_available)

    def test_vulnerabilityreport_service_keeps_replicaset_hash_by_default(self):
        with sample_path("vulnerabilityreport_single_vuln.json").open(encoding="utf-8") as test_file:
            findings = TrivyOperatorParser().get_findings(test_file, Test())
        self.assertEqual(
            "default/ReplicaSet/nginx-deployment-965685897/nginx",
            findings[0].service,
            "with the setting off the service must match earlier releases",
        )
        self.assertIn("**resource.name:** nginx-deployment-965685897\n", findings[0].description)
        self.assertIsNone(findings[0].steps_to_reproduce)

    @with_system_setting("trivy_operator_strip_replicaset_hash", value=True)
    def test_vulnerabilityreport_service_drops_replicaset_hash(self):
        with sample_path("vulnerabilityreport_single_vuln.json").open(encoding="utf-8") as test_file:
            parser = TrivyOperatorParser()
            findings = parser.get_findings(test_file, Test())
            self.assertEqual(
                "default/ReplicaSet/nginx-deployment/nginx",
                findings[0].service,
                "service should not contain the ReplicaSet hash, which changes on every rollout",
            )

    def parse_with_resource_name(self, file_name, resource_name):
        with sample_path(file_name).open(encoding="utf-8") as test_file:
            report = json.load(test_file)
        report["metadata"]["labels"]["trivy-operator.resource.name"] = resource_name
        return TrivyOperatorParser().get_findings(io.StringIO(json.dumps(report)), Test())

    @with_system_setting("trivy_operator_strip_replicaset_hash", value=True)
    def test_replicaset_rollouts_give_identical_description_and_service(self):
        for file_name in (
            "vulnerabilityreport_single_vuln.json",
            "configauditreport_single_vuln.json",
            "exposedsecretreport_single_vuln.json",
        ):
            with self.subTest(file_name=file_name):
                before = self.parse_with_resource_name(file_name, "nginx-deployment-965685897")
                after = self.parse_with_resource_name(file_name, "nginx-deployment-c868466d4")
                self.assertEqual(len(before), len(after))
                self.assertGreater(len(after), 0)
                for old, new in zip(before, after, strict=True):
                    self.assertEqual(old.service, new.service)
                    self.assertEqual(old.description, new.description)
                    self.assertIn("**resource.name:** nginx-deployment\n", new.description)
                    self.assertNotIn("c868466d4", new.description)
                    self.assertNotIn("c868466d4", new.service)
                    self.assertEqual("**replicaset:** nginx-deployment-c868466d4", new.steps_to_reproduce)

    def test_resource_name_kept_when_not_a_replicaset_hash(self):
        findings = self.parse_with_resource_name("vulnerabilityreport_single_vuln.json", "nginx-app")
        self.assertIn("**resource.name:** nginx-app\n", findings[0].description)
        self.assertEqual("default/ReplicaSet/nginx-app/nginx", findings[0].service)
        self.assertIsNone(findings[0].steps_to_reproduce)

    def test_vulnerabilityreport_many(self):
        with sample_path("vulnerabilityreport_many.json").open(encoding="utf-8") as test_file:
            parser = TrivyOperatorParser()
            findings = parser.get_findings(test_file, Test())
            self.assertEqual(len(findings), 41)
            finding = findings[0]
            self.assertEqual("Critical", finding.severity)
            self.assertEqual(1, len(finding.unsaved_vulnerability_ids))
            self.assertEqual("CVE-2023-23914", finding.unsaved_vulnerability_ids[0])
            self.assertEqual("CVE-2023-23914 curl 7.87.0-r1", finding.title)
            self.assertEqual("7.87.0-r2", finding.mitigation)
            self.assertEqual(4.2, finding.cvssv3_score)
            finding = findings[1]
            self.assertEqual("High", finding.severity)
            self.assertEqual(1, len(finding.unsaved_vulnerability_ids))
            self.assertEqual("CVE-2023-23916", finding.unsaved_vulnerability_ids[0])
            self.assertEqual("CVE-2023-23916 curl 7.87.0-r1", finding.title)
            self.assertEqual("7.87.0-r2", finding.mitigation)
            self.assertEqual(6.5, finding.cvssv3_score)

    def test_exposedsecretreport_no_vuln(self):
        with sample_path("exposedsecretreport_no_vuln.json").open(encoding="utf-8") as test_file:
            parser = TrivyOperatorParser()
            findings = parser.get_findings(test_file, Test())
            self.assertEqual(len(findings), 0)

    def test_exposedsecretreport_single_vulns(self):
        with sample_path("exposedsecretreport_single_vuln.json").open(encoding="utf-8") as test_file:
            parser = TrivyOperatorParser()
            findings = parser.get_findings(test_file, Test())
            self.assertEqual(len(findings), 1)
            finding = findings[0]
            self.assertEqual("Critical", finding.severity)
            self.assertEqual("aws-secret-access-key", finding.references)
            self.assertEqual("root/aws_secret.txt", finding.file_path)
            self.assertEqual("Secret detected in root/aws_secret.txt - AWS Secret Access Key", finding.title)

    def test_exposedsecretreport_many(self):
        with sample_path("exposedsecretreport_many.json").open(encoding="utf-8") as test_file:
            parser = TrivyOperatorParser()
            findings = parser.get_findings(test_file, Test())
            self.assertEqual(len(findings), 2)
            finding = findings[0]
            self.assertEqual("Critical", finding.severity)
            self.assertEqual("aws-secret-access-key", finding.references)
            self.assertEqual("root/aws_secret.txt", finding.file_path)
            self.assertEqual("Secret detected in root/aws_secret.txt - AWS Secret Access Key", finding.title)
            finding = findings[1]
            self.assertEqual("Critical", finding.severity)
            self.assertEqual("github-pat", finding.references)
            self.assertEqual("root/github_secret.txt", finding.file_path)
            self.assertEqual("Secret detected in root/github_secret.txt - GitHub Personal Access Token", finding.title)

    def test_vulnerabilityreport_extended(self):
        with sample_path("vulnerabilityreport_extended.json").open(encoding="utf-8") as test_file:
            parser = TrivyOperatorParser()
            findings = parser.get_findings(test_file, Test())
            self.assertEqual(len(findings), 5)
            finding = findings[0]
            self.assertEqual("Medium", finding.severity)
            self.assertEqual(1, len(finding.unsaved_vulnerability_ids))
            self.assertEqual("CVE-2024-0553", finding.unsaved_vulnerability_ids[0])
            self.assertEqual("CVE-2024-0553 libgnutls30 3.6.13-2ubuntu1.9", finding.title)
            self.assertEqual("3.6.13-2ubuntu1.10", finding.mitigation)
            self.assertEqual(5.9, finding.cvssv3_score)
            self.assertEqual("ubuntu:20.04 (ubuntu 20.04)", finding.file_path)
            self.assertEqual(["lbc", "ubuntu", "os-pkgs"], finding.unsaved_tags)
            self.assertEqual(date(2024, 1, 16), finding.publish_date)
            # Second vuln has publishedDate "" -> None
            self.assertIsNone(findings[1].publish_date)

    def test_cis_benchmark(self):
        with sample_path("cis_benchmark.json").open(encoding="utf-8") as test_file:
            parser = TrivyOperatorParser()
            findings = parser.get_findings(test_file, Test())
            self.assertEqual(len(findings), 795)
            finding = findings[0]
            self.assertEqual("5.1.2 AVD-KSV-0041 /clusterrole-admin", finding.title)
            self.assertEqual("Critical", finding.severity)
            self.assertEqual(1, len(finding.unsaved_vulnerability_ids))
            self.assertEqual("AVD-KSV-0041", finding.unsaved_vulnerability_ids[0])
            finding = findings[40]
            self.assertEqual("5.2.2 AVD-KSV-0017 kube-system/daemonset-csi-azuredisk-node", finding.title)
            self.assertEqual("High", finding.severity)
            self.assertEqual(1, len(finding.unsaved_vulnerability_ids))
            self.assertEqual("AVD-KSV-0017", finding.unsaved_vulnerability_ids[0])
            finding = findings[150]
            self.assertEqual("5.2.7 AVD-KSV-0012 opentelemetry-demo/replicaset-opentelemetry-demo-frauddetectionservice-6c6c4b7994", finding.title)
            self.assertEqual("Medium", finding.severity)
            self.assertEqual(1, len(finding.unsaved_vulnerability_ids))
            self.assertEqual("AVD-KSV-0012", finding.unsaved_vulnerability_ids[0])

    def test_findings_in_list(self):
        with sample_path("findings_in_list.json").open(encoding="utf-8") as test_file:
            parser = TrivyOperatorParser()
            findings = parser.get_findings(test_file, Test())
            self.assertEqual(len(findings), 18)

    def test_findings_all_reports_in_dict(self):
        with sample_path("all_reports_in_dict.json").open(encoding="utf-8") as test_file:
            parser = TrivyOperatorParser()
            findings = parser.get_findings(test_file, Test())
            self.assertEqual(len(findings), 43)

    def test_findings_clustercompliancereport(self):
        with sample_path("clustercompliancereport.json").open(encoding="utf-8") as test_file:
            parser = TrivyOperatorParser()
            findings = parser.get_findings(test_file, Test())
            self.assertEqual(len(findings), 2)

    def test_compliance_severity_logic(self):
        with sample_path("compliance_severity.json").open(encoding="utf-8") as test_file:
            parser = TrivyOperatorParser()
            findings = parser.get_findings(test_file, Test())
            self.assertEqual(len(findings), 2)
            # First check has severity MEDIUM, result has severity HIGH -> uses check's MEDIUM
            self.assertEqual("Medium", findings[0].severity)
            # Second check has empty severity, result has severity HIGH -> falls back to HIGH
            self.assertEqual("High", findings[1].severity)

    def test_configauditreport_missing_checkid(self):
        with sample_path("configauditreport_missing_checkid.json").open(encoding="utf-8") as test_file:
            parser = TrivyOperatorParser()
            findings = parser.get_findings(test_file, Test())
            self.assertEqual(len(findings), 1)
            finding = findings[0]
            self.assertEqual("Medium", finding.severity)
            self.assertEqual("0 - Missing checkID test", finding.title)
            # When checkID is "0", references should be empty (not a bogus URL)
            self.assertEqual("", finding.references)

    def test_configauditreport_with_remediation(self):
        with sample_path("configauditreport_with_remediation.json").open(encoding="utf-8") as test_file:
            parser = TrivyOperatorParser()
            findings = parser.get_findings(test_file, Test())
            self.assertEqual(len(findings), 2)
            # First check: has both remediation and messages
            finding = findings[0]
            self.assertEqual("Low", finding.severity)
            self.assertIn("Set 'securityContext.readOnlyRootFilesystem' to true.", finding.mitigation)
            self.assertIn("Container 'nginx' of Deployment 'nginx-app'", finding.mitigation)
            self.assertEqual(["production", "Kubernetes Security Check"], finding.unsaved_tags)
            # Second check: messages only, no remediation or category
            finding = findings[1]
            self.assertEqual(
                "Container 'nginx' of Deployment 'nginx-app' should add 'ALL' to 'securityContext.capabilities.drop'",
                finding.mitigation,
            )
            self.assertEqual(["production"], finding.unsaved_tags)


class TestTrivyOperatorParserImageLocations(DojoTestCase):
    @skip_unless_v3
    def test_vulnerability_reports_carry_the_scanned_image(self):
        with (get_unit_tests_scans_path("trivy_operator") / "all_reports_in_dict.json").open(encoding="utf-8") as test_file:
            findings = TrivyOperatorParser().get_findings(test_file, Test())
        expected = {"registry": "index.docker.io", "repository": "library/nginx", "digest": "", "tag": "alpine", "oci_source": "", "oci_revision": ""}
        with_image = [f for f in findings if any(loc.type == "image" and loc.data == expected for loc in f.unsaved_locations)]
        self.assertEqual(41, len(with_image))


class TestTrivyOperatorService(DojoTestCase):

    def setUp(self):
        super().setUp()
        self.set_strip(True)

    def set_strip(self, value):
        # Cleanups run before the test's rollback, so put the old value back before refreshing the cache.
        old_value = System_Settings.objects.get(no_cache=True).trivy_operator_strip_replicaset_hash
        System_Settings.objects.update(trivy_operator_strip_replicaset_hash=value)
        refresh_system_settings_cache()
        self.addCleanup(self.restore_strip, old_value)

    def restore_strip(self, value):
        System_Settings.objects.update(trivy_operator_strip_replicaset_hash=value)
        refresh_system_settings_cache()

    def labels(self, kind, name, container="nginx"):
        return {
            "trivy-operator.resource.namespace": "default",
            "trivy-operator.resource.kind": kind,
            "trivy-operator.resource.name": name,
            "trivy-operator.container.name": container,
        }

    def test_service_is_stable_across_rollouts(self):
        before = build_service(self.labels("ReplicaSet", "nginx-deployment-965685897"))
        after = build_service(self.labels("ReplicaSet", "nginx-deployment-c868466d4"))
        self.assertEqual(before, after, "two rollouts of one Deployment should share a service")
        self.assertEqual("default/ReplicaSet/nginx-deployment/nginx", after)

    def test_service_keeps_names_of_other_workloads_apart(self):
        first = build_service(self.labels("ReplicaSet", "frontend-6c6c4b7994"))
        second = build_service(self.labels("ReplicaSet", "backend-6c6c4b7994"))
        self.assertNotEqual(first, second, "different Deployments in one namespace must not share a service")

    def test_service_keeps_suffix_that_is_not_a_pod_template_hash(self):
        self.assertEqual(
            "default/ReplicaSet/test-deployment-12345/nginx",
            build_service(self.labels("ReplicaSet", "test-deployment-12345")),
            "a suffix with characters outside the hash alphabet is part of the name",
        )

    def test_service_keeps_name_for_other_kinds(self):
        self.assertEqual(
            "default/Pod/ubuntu-7f456874f4/nginx",
            build_service(self.labels("Pod", "ubuntu-7f456874f4")),
            "only ReplicaSet names carry a generated hash to remove",
        )

    def test_service_without_container(self):
        self.assertEqual(
            "default/ReplicaSet/nginx-deployment",
            build_service(self.labels("ReplicaSet", "nginx-deployment-965685897", container="")),
            "container is only appended when the report names one",
        )

    def test_service_keeps_suffix_shorter_than_a_pod_template_hash(self):
        self.assertEqual(
            "default/ReplicaSet/web-7d4f8b6/nginx",
            build_service(self.labels("ReplicaSet", "web-7d4f8b6")),
            "a pod-template-hash has 8 to 10 characters",
        )
        self.assertEqual(
            "default/ReplicaSet/web/nginx",
            build_service(self.labels("ReplicaSet", "web-7d4f8b6c")),
        )

    def test_replicaset_note(self):
        self.assertEqual(
            "**replicaset:** nginx-deployment-965685897",
            build_replicaset_note(self.labels("ReplicaSet", "nginx-deployment-965685897")),
        )
        self.assertIsNone(build_replicaset_note(self.labels("ReplicaSet", "nginx-app")))
        self.assertIsNone(build_replicaset_note(self.labels("Pod", "ubuntu-7f456874f4")))

    def test_service_keeps_replicaset_hash_when_setting_is_off(self):
        self.set_strip(False)
        labels = self.labels("ReplicaSet", "nginx-deployment-965685897")
        self.assertEqual("default/ReplicaSet/nginx-deployment-965685897/nginx", build_service(labels))
        self.assertIsNone(build_replicaset_note(labels))
