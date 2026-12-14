from django.urls import reverse

from dojo.models import Product, Product_Type, User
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

    def test_product_type_view_sort_by_findings_count_renders(self):
        # Before the fix, ProductFilter's ordering by findings_count raised FieldError (HTTP 500)
        # because view_product_type did not annotate the count the way the product list view does.
        self.client.force_login(User.objects.get(username="admin"))
        product_type = Product_Type.objects.create(name="PT findings sort test")
        Product.objects.create(name="PT findings sort product", description="test", prod_type=product_type)

        response = self.client.get(
            reverse("view_product_type", args=(product_type.id,)),
            {"o": "-findings_count"},
        )

        self.assertEqual(response.status_code, 200)
