"""
The v2 import routes accept asset_name / organization_name / close_old_findings_asset_scope as aliases of
product_name / product_type_name / close_old_findings_product_scope.

The aliases are translated before the permission classes read the request, so the target an alias names is
authorized exactly as the canonical field would be.
"""
import datetime
import json

from django.core.files.uploadedfile import SimpleUploadedFile
from django.http import QueryDict
from django.test import SimpleTestCase
from django.utils import timezone
from rest_framework.authtoken.models import Token
from rest_framework.exceptions import ValidationError
from rest_framework.test import APIClient

from dojo.endpoint.models import Endpoint
from dojo.importers.name_aliases import normalize_import_name_aliases
from dojo.location.feature import locations_enabled
from dojo.location.models import LocationProductReference
from dojo.models import Development_Environment, Dojo_User, Engagement, Product, Product_Type, Test, Test_Type

from .dojo_test_case import DojoTestCase

SCAN_TYPE = "Generic Findings Import"
FINDING = {"title": "alias", "severity": "Low", "description": "x", "date": "2026-12-18"}


class TestNormalizeImportNameAliases(SimpleTestCase):

    def test_no_alias_returns_the_same_object(self):
        data = QueryDict("product_name=A&engagement_name=E")
        self.assertIs(normalize_import_name_aliases(data), data)
        body = {"product_name": "A"}
        self.assertIs(normalize_import_name_aliases(body), body)

    def test_querydict_is_copied_and_left_unchanged(self):
        data = QueryDict("asset_name=A&organization_name=O&close_old_findings_asset_scope=true")
        normalized = normalize_import_name_aliases(data)
        self.assertEqual(
            normalized.dict(),
            {"product_name": "A", "product_type_name": "O", "close_old_findings_product_scope": "true"},
        )
        self.assertFalse(data._mutable)
        self.assertEqual(data.dict(), {"asset_name": "A", "organization_name": "O", "close_old_findings_asset_scope": "true"})

    def test_querydict_list_values_are_kept(self):
        normalized = normalize_import_name_aliases(QueryDict("asset_name=A&asset_name=B"))
        self.assertEqual(normalized.getlist("product_name"), ["A", "B"])
        self.assertNotIn("asset_name", normalized)

    def test_querydict_with_an_uploaded_file_is_copied(self):
        data = QueryDict("asset_name=A", mutable=True)
        report = SimpleUploadedFile("report.json", b"{}", "application/json")
        data["file"] = report
        normalized = normalize_import_name_aliases(data)
        self.assertIs(normalized["file"], report)
        self.assertEqual(normalized["product_name"], "A")
        self.assertIn("asset_name", data)

    def test_dict_is_copied(self):
        body = {"asset_name": "A", "organization_name": "O", "close_old_findings_asset_scope": True}
        self.assertEqual(
            normalize_import_name_aliases(body),
            {"product_name": "A", "product_type_name": "O", "close_old_findings_product_scope": True},
        )
        self.assertIn("asset_name", body)

    def test_both_spellings_with_the_same_value_are_accepted(self):
        normalized = normalize_import_name_aliases(QueryDict("asset_name=A&product_name=A"))
        self.assertEqual(normalized.dict(), {"product_name": "A"})

    def test_both_spellings_that_the_field_reads_the_same_are_accepted(self):
        normalized = normalize_import_name_aliases(QueryDict("asset_name=%20A&product_name=A"))
        self.assertEqual(normalized.getlist("product_name"), ["A"])
        normalized = normalize_import_name_aliases(
            QueryDict("close_old_findings_asset_scope=true&close_old_findings_product_scope=True"),
        )
        self.assertEqual(normalized.getlist("close_old_findings_product_scope"), ["True"])
        self.assertNotIn("close_old_findings_asset_scope", normalized)
        with self.assertRaises(ValidationError):
            normalize_import_name_aliases({"close_old_findings_asset_scope": "true", "close_old_findings_product_scope": "false"})

    def test_both_spellings_with_different_values_name_both_fields(self):
        with self.assertRaises(ValidationError) as raised:
            normalize_import_name_aliases({"organization_name": "O", "product_type_name": "P"})
        message = str(raised.exception.detail["organization_name"][0])
        self.assertIn("organization_name", message)
        self.assertIn("product_type_name", message)

    def test_only_the_given_aliases_are_translated(self):
        normalized = normalize_import_name_aliases({"asset_name": "A", "organization_name": "O"}, {"asset_name": "product_name"})
        self.assertEqual(normalized, {"product_name": "A", "organization_name": "O"})


class TestImportNameAliasesApi(DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        today = datetime.date(2026, 12, 18)
        cls.admin = Dojo_User.objects.create_user(username="alias_admin", is_active=True, is_superuser=True, is_staff=True)
        cls.admin_token = Token.objects.create(user=cls.admin)
        cls.member = Dojo_User.objects.create_user(username="alias_member", is_active=True)
        cls.member_token = Token.objects.create(user=cls.member)
        Development_Environment.objects.get_or_create(name="Development")

        cls.own_product = Product.objects.create(
            name="Alias Own Asset", description="own", prod_type=Product_Type.objects.create(name="Alias Own Organization"),
        )
        cls.own_product.authorized_users.add(cls.member)
        cls.own_engagement = Engagement.objects.create(
            name="Alias Own Engagement", product=cls.own_product, target_start=today, target_end=today,
        )
        cls.own_test = Test.objects.create(
            engagement=cls.own_engagement,
            test_type=Test_Type.objects.get_or_create(name=SCAN_TYPE)[0],
            scan_type=SCAN_TYPE,
            title="Alias Own Test",
            target_start=timezone.now(),
            target_end=timezone.now(),
        )

        cls.other_product = Product.objects.create(
            name="Alias Other Asset", description="other", prod_type=Product_Type.objects.create(name="Alias Other Organization"),
        )
        other_engagement = Engagement.objects.create(
            name="Alias Other Engagement", product=cls.other_product, target_start=today, target_end=today,
        )
        Test.objects.create(
            engagement=other_engagement,
            test_type=Test_Type.objects.get(name=SCAN_TYPE),
            scan_type=SCAN_TYPE,
            target_start=timezone.now(),
            target_end=timezone.now(),
        )

    def _post(self, path, token, **fields):
        client = APIClient()
        client.credentials(HTTP_AUTHORIZATION=f"Token {token.key}")
        report = SimpleUploadedFile("report.json", json.dumps({"findings": [FINDING]}).encode(), "application/json")
        return client.post(f"/api/v2/{path}/", {"file": report, "scan_type": SCAN_TYPE, **fields}, format="multipart")

    def test_import_auto_creates_the_asset_and_organization_the_aliases_name(self):
        response = self._post(
            "import-scan", self.admin_token,
            asset_name="Alias New Asset", organization_name="Alias New Organization",
            engagement_name="Alias New Engagement", auto_create_context=True,
        )
        self.assertEqual(response.status_code, 201, response.content[:500])
        product = Product.objects.get(name="Alias New Asset")
        self.assertEqual(product.prod_type.name, "Alias New Organization")
        self.assertEqual(response.json()["product_id"], product.id)
        self.assertEqual(response.json()["product_name"], "Alias New Asset")
        self.assertNotIn("asset_name", response.json())

    def test_import_into_an_existing_engagement_by_asset_name(self):
        response = self._post(
            "import-scan", self.member_token,
            asset_name=self.own_product.name, engagement_name=self.own_engagement.name,
        )
        self.assertEqual(response.status_code, 201, response.content[:500])
        self.assertEqual(response.json()["engagement_id"], self.own_engagement.id)

    def test_reimport_finds_the_test_by_asset_name(self):
        response = self._post(
            "reimport-scan", self.member_token,
            asset_name=self.own_product.name, engagement_name=self.own_engagement.name, test_title=self.own_test.title,
        )
        self.assertEqual(response.status_code, 201, response.content[:500])
        self.assertEqual(response.json()["test_id"], self.own_test.id)

    def test_import_with_both_spellings_and_different_values_is_refused(self):
        response = self._post(
            "import-scan", self.admin_token,
            product_name=self.own_product.name, asset_name=self.other_product.name,
            engagement_name=self.own_engagement.name,
        )
        self.assertEqual(response.status_code, 400, response.content[:500])
        self.assertIn("asset_name", response.content.decode())
        self.assertIn("product_name", response.content.decode())

    def test_reimport_with_both_spellings_and_different_values_is_refused(self):
        response = self._post(
            "reimport-scan", self.admin_token,
            product_name=self.own_product.name, asset_name=self.other_product.name,
            engagement_name=self.own_engagement.name,
        )
        self.assertEqual(response.status_code, 400, response.content[:500])

    def test_import_with_both_spellings_and_the_same_value_is_accepted(self):
        response = self._post(
            "import-scan", self.member_token,
            product_name=self.own_product.name, asset_name=self.own_product.name,
            engagement_name=self.own_engagement.name,
        )
        self.assertEqual(response.status_code, 201, response.content[:500])

    def test_permission_denial_is_the_same_under_either_spelling(self):
        for field in ("product_name", "asset_name"):
            with self.subTest(field=field):
                response = self._post(
                    "import-scan", self.member_token,
                    **{field: self.other_product.name}, engagement_name="Alias Other Engagement",
                )
                self.assertEqual(response.status_code, 403, response.content[:500])
                response = self._post(
                    "reimport-scan", self.member_token,
                    **{field: self.other_product.name}, engagement_name="Alias Other Engagement",
                )
                self.assertEqual(response.status_code, 403, response.content[:500])

    def test_endpoint_meta_import_by_asset_name(self):
        client = APIClient()
        client.credentials(HTTP_AUTHORIZATION=f"Token {self.admin_token.key}")
        response = client.post(
            "/api/v2/endpoint_meta_import/",
            {"file": SimpleUploadedFile("meta.csv", b"hostname,team\nalias.example.com,own\n", "text/csv"),
             "asset_name": self.own_product.name},
            format="multipart",
        )
        self.assertEqual(response.status_code, 201, response.content[:500])
        if locations_enabled():
            self.assertTrue(LocationProductReference.objects.filter(product=self.own_product).exists())
        else:
            self.assertTrue(Endpoint.objects.filter(product=self.own_product, host="alias.example.com").exists())

    def test_endpoint_meta_import_refuses_another_asset_by_asset_name(self):
        client = APIClient()
        client.credentials(HTTP_AUTHORIZATION=f"Token {self.member_token.key}")
        response = client.post(
            "/api/v2/endpoint_meta_import/",
            {"file": SimpleUploadedFile("meta.csv", b"hostname,team\nalias.example.com,own\n", "text/csv"),
             "asset_name": self.other_product.name},
            format="multipart",
        )
        self.assertEqual(response.status_code, 403, response.content[:500])
