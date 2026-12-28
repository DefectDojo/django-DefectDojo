"""
Regression tests for OPTIONS on the scan-import endpoints.

DRF runs a view's permission classes for every method, OPTIONS included.
``UserHasImportPermission``, ``UserHasReimportPermission`` and
``UserHasMetaImportPermission`` resolve the import target from ``request.data``
before the serializer runs, so an OPTIONS request (empty body) raised the
"parameter missing" ``ValidationError`` and the endpoint answered 400 instead of
returning its metadata. Only POST names an import target on these create-only
views, so the three classes let every safe method through.
"""
from rest_framework.authtoken.models import Token
from rest_framework.test import APIClient

from dojo.models import Dojo_User

from .dojo_test_case import DojoTestCase

IMPORT_ENDPOINTS = (
    "/api/v2/import-scan/",
    "/api/v2/reimport-scan/",
    "/api/v2/endpoint_meta_import/",
)


class TestImportEndpointOptions(DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        # A plain active user, not a superuser: OPTIONS needs no permission on any product.
        cls.user = Dojo_User.objects.create_user(username="import_options_user", is_active=True)
        cls.token = Token.objects.create(user=cls.user)

    def _client(self):
        client = APIClient()
        client.credentials(HTTP_AUTHORIZATION=f"Token {self.token.key}")
        return client

    def test_options_returns_metadata_instead_of_400(self):
        for path in IMPORT_ENDPOINTS:
            with self.subTest(endpoint=path):
                response = self._client().options(path)
                self.assertEqual(200, response.status_code, response.content[:500])
                # DRF's metadata describes the view and what a POST takes.
                self.assertIn("name", response.data)
                self.assertIn("parses", response.data)
