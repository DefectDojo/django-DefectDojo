from datetime import timedelta
from urllib.parse import quote

from django.utils.timezone import now
from rest_framework.test import APITestCase

from dojo.models import (
    Dojo_User,
    Engagement,
    Finding,
    Product,
    Product_Type,
    Test,
    Test_Type,
)


class TestFindingFixAvailableSinceAPI(APITestCase):

    """``fix_available_since`` is returned read-only and can be filtered on by date."""

    @classmethod
    def setUpTestData(cls):
        cls.user = Dojo_User.objects.create(username="fas_user", is_staff=True, is_superuser=True)
        prod_type = Product_Type.objects.create(name="FAS Product Type")
        product = Product.objects.create(name="FAS Product", prod_type=prod_type, description="FAS")
        engagement = Engagement.objects.create(name="FAS Engagement", product=product, target_start=now(), target_end=now())
        test_type = Test_Type.objects.create(name="FAS Test Type")
        cls.test = Test.objects.create(
            title="FAS Test", engagement=engagement, test_type=test_type, target_start=now(), target_end=now(),
        )
        cls.old_fix = Finding.objects.create(title="FAS old fix", test=cls.test, reporter=cls.user, severity="High", fix_available=True)
        cls.new_fix = Finding.objects.create(title="FAS new fix", test=cls.test, reporter=cls.user, severity="High", fix_available=True)
        cls.no_fix = Finding.objects.create(title="FAS no fix", test=cls.test, reporter=cls.user, severity="High", fix_available=False)
        # Age one fix without going through save(), which would keep the existing timestamp anyway.
        Finding.objects.filter(id=cls.old_fix.id).update(fix_available_since=now() - timedelta(days=40))

    def setUp(self):
        self.client.force_authenticate(user=self.user)

    def _ids(self, query):
        response = self.client.get(f"/api/v2/findings/?test={self.test.id}&{query}")
        self.assertEqual(200, response.status_code, response.content[:1000])
        return {finding["id"] for finding in response.json()["results"]}

    def test_field_is_returned(self):
        response = self.client.get(f"/api/v2/findings/{self.no_fix.id}/")
        self.assertEqual(200, response.status_code, response.content[:1000])
        self.assertIn("fix_available_since", response.json())
        self.assertIsNone(response.json()["fix_available_since"])

    def test_filter_before_and_after(self):
        cutoff = quote((now() - timedelta(days=30)).isoformat())
        self.assertEqual({self.old_fix.id}, self._ids(f"fix_available_since_before={cutoff}"))
        self.assertEqual({self.new_fix.id}, self._ids(f"fix_available_since_after={cutoff}"))

    def test_field_is_read_only(self):
        since = Finding.objects.get(id=self.new_fix.id).fix_available_since
        response = self.client.patch(
            f"/api/v2/findings/{self.new_fix.id}/",
            {"fix_available_since": (now() - timedelta(days=365)).isoformat()},
            format="json",
        )
        self.assertEqual(200, response.status_code, response.content[:1000])
        self.assertEqual(since, Finding.objects.get(id=self.new_fix.id).fix_available_since)
