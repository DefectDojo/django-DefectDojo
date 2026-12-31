from django.utils import timezone
from rest_framework.authtoken.models import Token

from dojo.models import Dojo_User, Engagement, Product, Product_Type, Test, Test_Type
from unittests.dojo_test_case import DojoAPITestCase


class TestListOrdering(DojoAPITestCase):

    def test_ordering_by_identifier_before_pagination(self):
        user = Dojo_User.objects.create(username="test-list-ordering", is_superuser=True, is_staff=True)
        self.client.credentials(HTTP_AUTHORIZATION=f"Token {Token.objects.get_or_create(user=user)[0].key}")
        product = Product.objects.create(
            name="Ordering", description="Test ordering", prod_type=Product_Type.objects.create(name="Ordering"),
            sla_configuration=self.create_sla_configuration("Ordering"),
        )
        now = timezone.now()
        engagement = Engagement.objects.create(name="Ordering", product=product, target_start=now.date(), target_end=now.date())
        test_type, _ = Test_Type.objects.get_or_create(name="Checkmarx Scan")
        ids = [
            Test.objects.create(
                engagement=engagement, test_type=test_type, scan_type=test_type.name,
                target_start=now, target_end=now, title=title,
            ).pk
            for title in ("B", "A", "C")
        ]
        for params, expected in (
            ({"ordering": "-id"}, ids[::-1]),
            ({"ordering": "-pk"}, ids[::-1]),
            ({"ordering": "id"}, ids),
            ({"ordering": "-title"}, [ids[2], ids[0], ids[1]]),
            ({"o": "-id"}, ids[::-1]),
            ({"o": "title"}, [ids[1], ids[0], ids[2]]),
            ({"ordering": "-id", "o": "title"}, [ids[1], ids[0], ids[2]]),
        ):
            with self.subTest(params=params):
                response = self.client.get("/api/v2/tests/", {"engagement": engagement.pk, "limit": 2, **params})
                self.assertEqual(200, response.status_code, response.content[:500])
                self.assertEqual(expected[:2], [row["id"] for row in response.json()["results"]])
