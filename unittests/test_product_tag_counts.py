"""Asset Tag Counts metrics page (/metrics/asset/tag/counts, legacy /metrics/product/tag/counts)."""

import re

from django.urls import reverse

from dojo.models import Product, User
from unittests.dojo_test_case import DojoTestCase, versioned_fixtures


@versioned_fixtures
class ProductTagCountsTest(DojoTestCase):
    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        self.client.force_login(User.objects.get(username="admin"))
        # One tag shared by two products: the picker's queryset joins through the product<->tag
        # table, so without distinct() the tag came back once per product.
        products = list(Product.objects.order_by("id")[:2])
        self.assertEqual(len(products), 2)
        for product in products:
            product.tags.add("shared-tag-counts")
        self.tag = Product.tags.tag_model.objects.get(name="shared-tag-counts")

    def test_tag_used_by_several_products_is_listed_once(self):
        response = self.client.get(reverse("product_tag_counts"))

        self.assertEqual(response.status_code, 200)
        tag_select = re.search(r'<select name="product_tag".*?</select>', response.content.decode(), re.DOTALL)
        self.assertIsNotNone(tag_select)
        options = re.findall(r'<option value="(\d+)"', tag_select.group(0))
        self.assertEqual(options.count(str(self.tag.id)), 1)

    def test_selecting_tag_used_by_several_products_renders(self):
        # Before the fix, ModelChoiceField's queryset.get(pk=...) raised MultipleObjectsReturned (HTTP 500).
        response = self.client.get(
            reverse("product_tag_counts"),
            {"month": "1", "year": "2024", "product_tag": str(self.tag.id)},
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.context["form"].cleaned_data["product_tag"], self.tag)
