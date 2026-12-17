"""API Scan Configurations and the six API pull parsers are removed in 3.6.0."""
from pathlib import Path

from django.apps import apps
from django.urls import NoReverseMatch, reverse

import dojo.models
from dojo.api_v2.serializers import ImportScanSerializer, ReImportScanSerializer
from dojo.authorization.roles_permissions import Permissions
from dojo.deprecations import get_deprecation
from dojo.models import Test
from dojo.tools.factory import PARSERS
from unittests.dojo_test_case import DojoAPITestCase, get_unit_tests_scans_path, versioned_fixtures

REMOVED_SCAN_TYPES = (
    "BlackDuck API",
    "Bugcrowd API Import",
    "Cobalt.io API Import",
    "Edgescan Scan",
    "SonarQube API Import",
    "Vulners",
)


@versioned_fixtures
class TestApiScanConfigurationRemoved(DojoAPITestCase):
    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        super().setUp()
        self.login_as_admin()

    def test_the_pull_parsers_are_not_registered(self):
        for scan_type in REMOVED_SCAN_TYPES:
            with self.subTest(scan_type=scan_type):
                self.assertNotIn(scan_type, PARSERS)

    def test_the_file_parsers_of_the_same_tools_stay(self):
        for scan_type in ("BugCrowd Scan", "Cobalt.io Scan", "SonarQube Scan", "Coverity API"):
            with self.subTest(scan_type=scan_type):
                self.assertIn(scan_type, PARSERS)

    def test_the_parser_packages_are_gone(self):
        tools = Path(dojo.models.__file__).parent / "tools"
        for name in ("api_blackduck", "api_bugcrowd", "api_cobalt", "api_edgescan", "api_sonarqube", "api_vulners"):
            with self.subTest(package=name):
                self.assertFalse((tools / name / "parser.py").exists())

    def test_the_model_and_the_test_field_are_gone(self):
        self.assertFalse(hasattr(dojo.models, "Product_API_Scan_Configuration"))
        with self.assertRaises(LookupError):
            apps.get_model("dojo", "Product_API_Scan_Configuration")
        self.assertNotIn("api_scan_configuration", {field.name for field in Test._meta.get_fields()})

    def test_the_permissions_are_gone(self):
        self.assertFalse([name for name in Permissions.__members__ if name.startswith("Product_API_Scan_Configuration")])

    def test_the_declaration_is_gone(self):
        self.assertIsNone(get_deprecation("api_scan_configuration"))

    def test_the_endpoints_are_gone(self):
        for basename in ("product_api_scan_configuration", "asset_api_scan_configuration"):
            with self.subTest(basename=basename), self.assertRaises(NoReverseMatch):
                reverse(f"{basename}-list")
        for path in ("/api/v2/product_api_scan_configurations/", "/api/v2/asset_api_scan_configurations/"):
            with self.subTest(path=path):
                self.assertEqual(404, self.client.get(path).status_code)

    def test_the_classic_pages_are_gone(self):
        for name in ("add_api_scan_configuration", "view_api_scan_configurations"):
            with self.subTest(name=name), self.assertRaises(NoReverseMatch):
                reverse(name, args=(1,))

    def test_the_import_serializers_have_no_such_field(self):
        for serializer in (ImportScanSerializer, ReImportScanSerializer):
            with self.subTest(serializer=serializer.__name__):
                self.assertNotIn("api_scan_configuration", serializer().fields)

    def test_an_import_that_still_sends_the_parameter_succeeds(self):
        with (get_unit_tests_scans_path("zap") / "0_zap_sample.xml").open(encoding="utf-8") as scan:
            response = self.import_scan(
                {
                    "scan_type": "ZAP Scan",
                    "engagement": 1,
                    "file": scan,
                    "api_scan_configuration": 1,
                },
                201,
            )
        test = Test.objects.get(id=response["test"])
        self.assertEqual("ZAP Scan", test.test_type.name)
        self.assertNotIn("api_scan_configuration", self.get_test_api(test.id))
