# Regression: tags.add() of a name the object already links raised the tag's count with no new link.
from django.contrib.auth.models import User
from django.test import Client, override_settings
from django.urls import reverse
from django.utils import timezone
from parameterized import parameterized
from rest_framework.test import APIClient

from dojo.models import Engagement, Finding, Product, Product_Type, Test, Test_Type, UserContactInfo

from .dojo_test_case import DojoAPITestCase


@override_settings(SECURE_SSL_REDIRECT=False)
class TagAddCountTest(DojoAPITestCase):

    def setUp(self):
        super().setUp()
        self.admin = User.objects.create(username="tag_add_count_admin", is_staff=True, is_superuser=True)
        UserContactInfo.objects.create(user=self.admin, block_execution=True)
        self.system_settings(enable_jira=False, enable_github=False, enable_product_tag_inheritance=False)
        now = timezone.now()
        self.product = Product.objects.create(
            name="Tag add count product", description="test",
            prod_type=Product_Type.objects.create(name="Tag add count org"),
        )
        engagement = Engagement.objects.create(product=self.product, target_start=now, target_end=now)
        test_type = Test_Type.objects.get_or_create(name="Manual Test")[0]
        self.test = Test.objects.create(engagement=engagement, test_type=test_type, target_start=now, target_end=now)

    def _finding(self, title="Tag add count finding"):
        return Finding.objects.create(test=self.test, title=title, severity="High", reporter=self.admin)

    def assertCountMatchesLinks(self, name):
        tag = Finding.tags.tag_model.objects.get(name=name)
        links = Finding.objects.filter(tags=tag).count()
        self.assertEqual(tag.count, links, msg=f"tag {name!r}: count={tag.count}, linked findings={links}")

    @parameterized.expand([
        ("new_name", [], ["foo"]),
        ("same_name", ["foo"], ["foo"]),
        ("other_case", ["foo"], ["Foo"]),
        ("twice_in_one_call", [], ["foo", "foo"]),
    ])
    def test_add_counts_each_link_once(self, label, linked, added):
        finding = self._finding(label)
        finding.tags.add(*linked)
        Finding.objects.get(pk=finding.pk).tags.add(*added)
        self.assertCountMatchesLinks("foo")

    def test_add_keeps_the_order_the_tags_were_given_in(self):
        # add() locks the tag rows in id order; an API answer repeats the manager's list, so that list must not move.
        finding = self._finding()
        finding.tags.add("linked")
        finding.tags.add("order-c", "linked", "order-a", "order-b")
        self.assertEqual(finding.tags.get_tag_list(), ["linked", "order-c", "order-a", "order-b"])

    def test_second_merge_into_same_finding_counts_merged_tag_once(self):
        destination = self._finding("Merge destination")
        client = Client()
        client.force_login(self.admin)
        for source in (self._finding("Merge source 1"), self._finding("Merge source 2")):
            response = client.post(
                f"{reverse('merge_finding_product', kwargs={'pid': self.product.id})}"
                f"?finding_to_update={destination.id}&finding_to_update={source.id}",
                {
                    "finding_to_merge_into": destination.id,
                    "findings_to_merge": [source.id],
                    "finding_action": "inactive",
                    "mark_tag_finding": "on",
                },
            )
            self.assertEqual(response.status_code, 302)
        self.assertCountMatchesLinks("merged")

    def test_patch_after_inheritance_turned_on_counts_inherited_tag_once(self):
        self.product.tags.add("product-tag")
        finding = self._finding()
        finding.tags.add("product-tag")
        # Turn inheritance on without the save signal, so the finding has no inherited_tags yet.
        Product.objects.filter(pk=self.product.pk).update(enable_product_tag_inheritance=True)

        api = APIClient()
        api.force_authenticate(self.admin)
        response = api.patch(
            reverse("finding-detail", args=(finding.id,)), {"tags": ["product-tag", "own-tag"]}, format="json",
        )
        self.assertEqual(response.status_code, 200, response.content[:500])
        self.assertCountMatchesLinks("product-tag")
