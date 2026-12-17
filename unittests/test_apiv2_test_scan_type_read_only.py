"""
API v2: a Test's ``scan_type`` is set at create and never changed by an update.

Reimport finds its target Test by an exact ``scan_type`` match, so an update that rewrote it made
every later reimport miss the Test and create a new one. Create (``TestCreateSerializer``) keeps the
field writable; update (``TestSerializer``) treats it as read-only, as the UI edit form does.
"""
from django.urls import reverse
from rest_framework.authtoken.models import Token
from rest_framework.test import APIClient

from dojo.models import Engagement, Test, Test_Type, User

from .dojo_test_case import DojoTestCase, versioned_fixtures


@versioned_fixtures
class TestApiV2TestScanTypeReadOnlyAfterCreate(DojoTestCase):

    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        token, _ = Token.objects.get_or_create(user=User.objects.get(username="admin"))
        self.client = APIClient()
        self.client.credentials(HTTP_AUTHORIZATION="Token " + token.key)
        self.test_type = Test_Type.objects.first()
        self.test = Test.objects.create(
            engagement=Engagement.objects.first(), test_type=self.test_type, scan_type="ZAP Scan",
            target_start="2024-01-01T00:00:00Z", target_end="2024-01-02T00:00:00Z",
        )

    def test_create_sets_scan_type(self):
        response = self.client.post(reverse("test-list"), {
            "engagement": self.test.engagement_id, "test_type": self.test_type.id, "scan_type": "ZAP Scan",
            "target_start": "2024-01-01T00:00:00Z", "target_end": "2024-01-02T00:00:00Z",
        }, format="json")
        self.assertEqual(201, response.status_code, response.content[:500])
        self.assertEqual("ZAP Scan", Test.objects.get(pk=response.json()["id"]).scan_type)

    def test_patch_leaves_scan_type_unchanged(self):
        response = self.client.patch(
            reverse("test-detail", args=(self.test.id,)), {"scan_type": "Other Scan"}, format="json",
        )
        self.assertEqual(200, response.status_code, response.content[:500])
        self.assertEqual("ZAP Scan", response.json()["scan_type"])
        self.test.refresh_from_db()
        self.assertEqual("ZAP Scan", self.test.scan_type)

    def test_put_leaves_scan_type_unchanged(self):
        response = self.client.put(reverse("test-detail", args=(self.test.id,)), {
            "engagement": self.test.engagement_id, "test_type": self.test_type.id, "scan_type": "Other Scan",
            "target_start": "2024-01-01T00:00:00Z", "target_end": "2024-01-02T00:00:00Z",
        }, format="json")
        self.assertEqual(200, response.status_code, response.content[:500])
        self.test.refresh_from_db()
        self.assertEqual("ZAP Scan", self.test.scan_type)
