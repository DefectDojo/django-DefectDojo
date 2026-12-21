from django.urls import reverse

from dojo.models import Dojo_User, Product, Product_Type
from dojo.product_type.ui.views import prefetch_for_product_type
from unittests.dojo_test_case import DojoTestCase, versioned_fixtures


@versioned_fixtures
class TestProductTypeCounts(DojoTestCase):
    fixtures = ["dojo_testdata.json"]

    def test_prefetch_for_product_type_prod_count_matches_direct_count(self):
        product_type = Product_Type.objects.create(name="PT count test")
        Product.objects.create(name="PT product 1", description="test", prod_type=product_type)
        Product.objects.create(name="PT product 2", description="test", prod_type=product_type)

        annotated = prefetch_for_product_type(Product_Type.objects.filter(id=product_type.id))
        annotated_count = annotated.values_list("prod_count", flat=True).get()

        direct_count = Product.objects.filter(prod_type_id=product_type.id).count()
        self.assertEqual(annotated_count, direct_count)

    def test_view_product_type_orders_by_findings_count(self):
        # ProductFilter offers findings_count as ordering, so the product type page must annotate it
        product_type = Product_Type.objects.create(name="PT ordering test")
        Product.objects.create(name="PT ordering product 1", description="test", prod_type=product_type)
        Product.objects.create(name="PT ordering product 2", description="test", prod_type=product_type)
        self.client.force_login(Dojo_User.objects.get(username="admin"))

        for ordering in ("findings_count", "-findings_count"):
            with self.subTest(ordering=ordering):
                response = self.client.get(reverse("view_product_type", args=(product_type.id,)), {"o": ordering})
                self.assertEqual(response.status_code, 200)
                products = list(response.context["products"])
                self.assertEqual(len(products), 2)
                for product in products:
                    self.assertEqual(product.findings_count, 0)
                    self.assertEqual(product.findings_active_verified_count, 0)
