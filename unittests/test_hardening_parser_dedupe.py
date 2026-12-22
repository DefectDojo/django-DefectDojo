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

from dojo.models import Test, Test_Type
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
from unittests.dojo_test_case import DojoTestCase, get_unit_tests_scans_path

LEGACY_FIELDS = ["title", "cwe", "line", "file_path", "description"]

# parser class -> (algorithm, hash_code field list or None when the scan type has none)
EXPECTED: dict[type, tuple[str, list[str] | None]] = {
    WazuhParser: ("unique_id_from_tool", None),
    WhispersParser: ("hash_code", ["vuln_id_from_tool", "file_path", "line"]),
    DockerBenchParser: ("hash_code", ["title", "unique_id_from_tool"]),
    KubeBenchParser: ("hash_code", ["title", "vuln_id_from_tool", "description"]),
    OpenscapParser: ("hash_code", LEGACY_FIELDS),
    ChefInspectParser: ("hash_code", LEGACY_FIELDS),
    ProwlerParser: ("hash_code", LEGACY_FIELDS),
    KubeAuditParser: ("hash_code", LEGACY_FIELDS),
    PingCastleParser: ("hash_code", LEGACY_FIELDS),
    AWSProwlerParser: ("hash_code", LEGACY_FIELDS),
    CheckovParser: ("hash_code", LEGACY_FIELDS),
    LynisParser: ("hash_code", LEGACY_FIELDS),
}

# Sample reports for the parsers whose legacy field list is pinned, as (scans dir, file name).
LEGACY_SAMPLES: dict[type, list[tuple[str, str]]] = {
    OpenscapParser: [("openscap", "many_vuln_rhsa.xml")],
    ChefInspectParser: [("chefinspect", "many_findings.log")],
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
                self.assertEqual(settings.DEDUPLICATION_ALGORITHM_PER_PARSER_SHIPPED.get(scan_type), algorithm)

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
