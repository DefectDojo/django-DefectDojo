"""
Deduplication registration for the hardening and CIS parsers.

Each of these parsers must be registered under the scan type it actually produces
(``get_scan_types()``), with an explicit algorithm and, for ``hash_code``, an explicit
field list. A key that names no scan type is silently ignored, and the scan type then
falls back to the legacy algorithm.

The tests read the ``*_SHIPPED`` maps: open source's own values, taken before the
environment override and before any plugin settings, so they mean the same in every stack.
"""

from django.conf import settings
from django.test import override_settings

from dojo.models import Finding, Test, Test_Type, User, UserContactInfo
from dojo.tools.aws_prowler.parser import AWSProwlerParser
from dojo.tools.checkov.parser import CheckovParser
from dojo.tools.chefinspect.parser import ChefInspectParser
from dojo.tools.dockerbench.parser import DockerBenchParser
from dojo.tools.kubeaudit.parser import KubeAuditParser
from dojo.tools.kubebench.parser import KubeBenchParser
from dojo.tools.lynis.parser import LynisParser
from dojo.tools.openscap.parser import OpenscapParser
from dojo.tools.pingcastle.parser import PingCastleParser
from dojo.tools.prowler.parser import ProwlerParser
from dojo.tools.wazuh.parser import WazuhParser
from dojo.tools.whispers.parser import WhispersParser
from unittests.dojo_test_case import DojoAPITestCase, DojoTestCase, get_unit_tests_scans_path

LEGACY_FIELDS = ["title", "cwe", "line", "file_path", "description"]

# parser class -> (algorithm, hash_code field list or None when the scan type has none)
EXPECTED: dict[type, tuple[str, list[str] | None]] = {
    WazuhParser: ("unique_id_from_tool", None),
    WhispersParser: ("hash_code", ["vuln_id_from_tool", "file_path", "line"]),
    DockerBenchParser: ("hash_code", ["title", "unique_id_from_tool"]),
    KubeBenchParser: ("hash_code", ["title", "vuln_id_from_tool", "description"]),
    OpenscapParser: ("hash_code", LEGACY_FIELDS),
    ChefInspectParser: ("legacy", LEGACY_FIELDS),
    ProwlerParser: ("legacy", LEGACY_FIELDS),
    KubeAuditParser: ("hash_code", LEGACY_FIELDS),
    PingCastleParser: ("legacy", LEGACY_FIELDS),
    AWSProwlerParser: ("hash_code", LEGACY_FIELDS),
    CheckovParser: ("hash_code", LEGACY_FIELDS),
    LynisParser: ("hash_code", LEGACY_FIELDS),
}

# Sample reports for the parsers whose legacy field list is pinned, as (scans dir, file name).
LEGACY_SAMPLES: dict[type, list[tuple[str, str]]] = {
    OpenscapParser: [("openscap", "many_vuln_rhsa.xml")],
    ChefInspectParser: [("chefinspect", "failed_controls.log")],
    ProwlerParser: [("prowler", "example_output_aws.ocsf.json"), ("prowler", "example_output_aws.csv")],
    KubeAuditParser: [("kubeaudit", "kubeaudit.json")],
    PingCastleParser: [("pingcastle", "many.xml")],
    AWSProwlerParser: [("aws_prowler", "many_vuln.csv")],
    CheckovParser: [("checkov", "checkov-report-many-vuln.json")],
    LynisParser: [("lynis", "lynis_many_vuln.dat")],
}


def scan_test(scan_type: str) -> Test:
    """An unsaved Test of the given scan type, enough to resolve its deduplication settings."""
    return Test(test_type=Test_Type(name=scan_type), scan_type=scan_type)


def scan_type_of(parser: type) -> str:
    return parser().get_scan_types()[0]


class TestHardeningParserRegistration(DojoTestCase):

    def test_each_parser_scan_type_has_its_algorithm(self):
        for parser, (algorithm, _fields) in EXPECTED.items():
            scan_type = scan_type_of(parser)
            with self.subTest(scan_type=scan_type):
                # Every entry is explicit: a field list without an algorithm trips the dojo.W001 check.
                self.assertIn(scan_type, settings.DEDUPLICATION_ALGORITHM_PER_PARSER_SHIPPED)
                self.assertEqual(settings.DEDUPLICATION_ALGORITHM_PER_PARSER_SHIPPED[scan_type], algorithm)

    def test_each_hash_code_parser_has_its_field_list(self):
        for parser, (_algorithm, fields) in EXPECTED.items():
            scan_type = scan_type_of(parser)
            with self.subTest(scan_type=scan_type):
                if fields is None:
                    self.assertNotIn(scan_type, settings.HASHCODE_FIELDS_PER_SCANNER_SHIPPED)
                else:
                    self.assertEqual(settings.HASHCODE_FIELDS_PER_SCANNER_SHIPPED.get(scan_type), fields)

    def test_dead_keys_are_gone(self):
        for dead in ("Wazuh Scan", "Whispers"):
            with self.subTest(key=dead):
                self.assertNotIn(dead, settings.DEDUPLICATION_ALGORITHM_PER_PARSER_SHIPPED)
                self.assertNotIn(dead, settings.HASHCODE_FIELDS_PER_SCANNER_SHIPPED)

    def test_a_test_resolves_its_algorithm(self):
        with override_settings(DEDUPLICATION_ALGORITHM_PER_PARSER=settings.DEDUPLICATION_ALGORITHM_PER_PARSER_SHIPPED):
            for parser, (algorithm, _fields) in EXPECTED.items():
                scan_type = scan_type_of(parser)
                with self.subTest(scan_type=scan_type):
                    self.assertEqual(scan_test(scan_type).deduplication_algorithm, algorithm)

    def test_pinned_legacy_lists_keep_the_legacy_hash(self):
        """Pinning the legacy field list must not move any stored hash_code."""
        pinned = [parser for parser, (_algorithm, fields) in EXPECTED.items() if fields == LEGACY_FIELDS]
        self.assertEqual(set(pinned), set(LEGACY_SAMPLES))
        with override_settings(
            HASHCODE_FIELDS_PER_SCANNER=settings.HASHCODE_FIELDS_PER_SCANNER_SHIPPED,
            FINDING_COMPUTE_HASH_METHOD=None,
        ):
            for parser in pinned:
                scan_type = scan_type_of(parser)
                for scans_dir, file_name in LEGACY_SAMPLES[parser]:
                    with self.subTest(scan_type=scan_type, report=file_name):
                        with (get_unit_tests_scans_path(scans_dir) / file_name).open(encoding="utf-8") as report:
                            findings = list(parser().get_findings(report, Test()))
                        self.assertGreater(len(findings), 0)
                        for finding in findings:
                            finding.test = scan_test(scan_type)
                            self.assertEqual(finding.compute_hash_code(), finding.compute_hash_code_legacy())


# (scans dir, report, scan type) for the two CIS benchmark parsers whose reports name no host.
HOST_CASES = [
    ("dockerbench", "docker-bench-report-single-vuln.json", "docker-bench-security Scan"),
    ("kubebench", "kube-bench-report-one-vuln.json", "kube-bench Scan"),
]


class TestHardeningHostIdentity(DojoAPITestCase):

    """
    Neither report names a host, so the import's ``service`` is what tells two hosts apart.

    ``service`` is always part of the hash (``HASH_CODE_FIELDS_ALWAYS``), so these scan types must use
    ``hash_code``. ``unique_id_from_tool`` ignores the service and merges two hosts' results.
    """

    def setUp(self):
        super().setUp()

        testuser = User.objects.create(username="admin")
        testuser.is_superuser = True
        testuser.is_staff = True
        testuser.save()
        # block_execution runs deduplication in-line instead of through celery
        UserContactInfo.objects.create(user=testuser, block_execution=True)

        self.login_as_admin()

        self.system_settings(enable_product_grade=False)
        self.system_settings(enable_github=False)
        self.system_settings(enable_deduplication=True)

    def _import(self, case, service, engagement_name, product_name):
        scans_dir, report, scan_type = case
        return self.import_scan_with_params(
            f"scans/{scans_dir}/{report}",
            scan_type=scan_type,
            minimum_severity="Info",
            engagement=None,
            product_type_name=f"PT {scan_type}",
            product_name=product_name,
            engagement_name=engagement_name,
            auto_create_context=True,
            service=service,
        )["test"]

    def test_two_services_stay_separate(self):
        for case in HOST_CASES:
            scan_type = case[2]
            with self.subTest(scan_type=scan_type):
                product = f"P separate {scan_type}"
                self._import(case, "host-a", f"E a {scan_type}", product)
                second = self._import(case, "host-b", f"E b {scan_type}", product)
                self.assertGreater(Finding.objects.filter(test_id=second).count(), 0)
                self.assertEqual(Finding.objects.filter(test_id=second, duplicate=True).count(), 0)

    def test_same_service_second_import_is_duplicate(self):
        for case in HOST_CASES:
            scan_type = case[2]
            with self.subTest(scan_type=scan_type):
                product = f"P same {scan_type}"
                self._import(case, "host-a", f"E 1 {scan_type}", product)
                second = self._import(case, "host-a", f"E 2 {scan_type}", product)
                findings = Finding.objects.filter(test_id=second)
                self.assertGreater(findings.count(), 0)
                self.assertEqual(findings.filter(duplicate=True).count(), findings.count())

    def test_same_service_reimport_matches(self):
        for scans_dir, report, scan_type in HOST_CASES:
            with self.subTest(scan_type=scan_type):
                test_id = self._import((scans_dir, report, scan_type), "host-a", f"E reimport {scan_type}", f"P reimport {scan_type}")
                before = Finding.objects.filter(test_id=test_id).count()
                self.assertGreater(before, 0)
                self.reimport_scan_with_params(
                    test_id,
                    str(get_unit_tests_scans_path(scans_dir) / report),
                    scan_type=scan_type,
                    minimum_severity="Info",
                    engagement=None,
                    service="host-a",
                )
                findings = Finding.objects.filter(test_id=test_id)
                self.assertEqual(findings.count(), before)
                self.assertEqual(findings.filter(is_mitigated=True).count(), 0)

    def test_no_host_context_still_collapses(self):
        """Pin the documented limit: the report names no host, so imports with no service and no endpoint merge."""
        for case in HOST_CASES:
            scan_type = case[2]
            with self.subTest(scan_type=scan_type):
                product = f"P no host {scan_type}"
                self._import(case, None, f"E no host 1 {scan_type}", product)
                second = self._import(case, None, f"E no host 2 {scan_type}", product)
                findings = Finding.objects.filter(test_id=second)
                self.assertGreater(findings.count(), 0)
                self.assertEqual(findings.filter(duplicate=True).count(), findings.count())

    def test_checks_without_id_stay_distinct(self):
        """Two checks with no CIS id must not collapse onto one hash."""
        scan_type = "docker-bench-security Scan"
        with (get_unit_tests_scans_path("dockerbench") / "docker-bench-report-no-ids.json").open(encoding="utf-8") as report:
            findings = list(DockerBenchParser().get_findings(report, Test()))
        self.assertEqual(len(findings), 2)
        for finding in findings:
            self.assertTrue(finding.title.startswith("No test number - "))
            self.assertIsNone(finding.unique_id_from_tool)
            finding.test = scan_test(scan_type)
        with override_settings(
            HASHCODE_FIELDS_PER_SCANNER=settings.HASHCODE_FIELDS_PER_SCANNER_SHIPPED,
            FINDING_COMPUTE_HASH_METHOD=None,
        ):
            self.assertNotEqual(findings[0].compute_hash_code(), findings[1].compute_hash_code())
