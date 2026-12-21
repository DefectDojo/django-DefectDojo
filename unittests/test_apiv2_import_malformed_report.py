"""
A scan report that a parser cannot read is user input, so the import API has to
answer it with a 400 and the reason. Malformed JSON already does that, because
``json.JSONDecodeError`` is a ``ValueError`` and the importer turns ``ValueError``
into a ``ValidationError``. ``xml.etree.ElementTree.ParseError`` is a
``SyntaxError`` instead, so a malformed XML report escaped the importer and came
back as a 500.
"""
from django.core.files.uploadedfile import SimpleUploadedFile
from django.urls import reverse
from rest_framework.authtoken.models import Token
from rest_framework.test import APIClient, APITestCase

from unittests.dojo_test_case import versioned_fixtures

MALFORMED_XML = b'<?xml version="1.0"?><OWASPZAPReport version="2.7.0"><site'
MALFORMED_JSON = b'{"Results": ['


@versioned_fixtures
class ImportMalformedReportTest(APITestCase):

    """Upload a report that the parser cannot read."""

    fixtures = ["dojo_testdata.json"]

    def import_scan(self, scan_type, filename, content):
        token = Token.objects.get(user__username="admin")
        client = APIClient()
        client.credentials(HTTP_AUTHORIZATION="Token " + token.key)
        return client.post(
            reverse("importscan-list"),
            {
                "engagement": 1,
                "scan_type": scan_type,
                "file": SimpleUploadedFile(filename, content),
            },
        )

    def test_malformed_xml_report_is_rejected_with_400(self):
        response = self.import_scan("ZAP Scan", "malformed.xml", MALFORMED_XML)
        self.assertEqual(400, response.status_code)
        self.assertIn("unclosed token", response.json()["message"])

    def test_malformed_json_report_is_rejected_with_400(self):
        response = self.import_scan("Trivy Scan", "malformed.json", MALFORMED_JSON)
        self.assertEqual(400, response.status_code)
        self.assertIn("Expecting value", response.json()["message"])
