import html
import json
import re

from django.test import override_settings
from django.urls import reverse
from django.utils.timezone import now

from dojo.location.feature import locations_enabled
from dojo.models import (
    Development_Environment,
    Dojo_User,
    Endpoint,
    Engagement,
    Finding,
    Product,
    Product_Type,
    System_Settings,
    Test,
    Test_Type,
)
from dojo.url.models import URL
from unittests.dojo_test_case import DojoTestCase, versioned_fixtures


def tag_choices(response):
    """Every tag name offered by the page: the tag widgets' lists and the select options."""
    page = response.content.decode()
    names = set(re.findall(r'<option value="([^"]*)"', page))
    for tag_list in re.findall(r'data-tag-list="([^"]*)"', page):
        names.update(json.loads(html.unescape(html.unescape(tag_list))))
    return {name for name in names if name.startswith("scoping-")}


@versioned_fixtures
@override_settings(SECURE_SSL_REDIRECT=False)
class TestTagChoiceScoping(DojoTestCase):

    fixtures = ["dojo_testdata.json"]

    MODELS = ("product", "engagement", "test", "finding", "endpoint")

    @classmethod
    def setUpTestData(cls):
        cls.superuser = Dojo_User.objects.create_user(username="tag_scoping_admin", is_superuser=True)
        cls.objects_a = cls.create_tagged_tree("a")
        cls.objects_b = cls.create_tagged_tree("b")
        cls.member = Dojo_User.objects.create_user(username="tag_scoping_member")
        cls.objects_a["product"].authorized_users.add(cls.member)
        cls.outsider = Dojo_User.objects.create_user(username="tag_scoping_outsider")

    @classmethod
    def create_tagged_tree(cls, suffix):
        prod_type = Product_Type.objects.create(name=f"Tag Scoping PT {suffix}")
        product = Product.objects.create(name=f"Tag Scoping {suffix}", description="x", prod_type=prod_type)
        engagement = Engagement.objects.create(name=suffix, product=product, target_start=now(), target_end=now())
        test = Test.objects.create(
            engagement=engagement, test_type=Test_Type.objects.first(), target_start=now(), target_end=now(),
            environment=Development_Environment.objects.first(),
        )
        finding = Finding.objects.create(
            test=test, title=f"Tag scoping {suffix}", description="x", severity="High", reporter=cls.superuser,
            active=True, verified=True,
        )
        if locations_enabled():
            url = URL.get_or_create_from_values(protocol="https", host=f"tag-scoping-{suffix}.example.com")
            endpoint = url.location
            endpoint.associate_with_product(product)
        else:
            endpoint = Endpoint.objects.create(product=product, protocol="https", host=f"tag-scoping-{suffix}.example.com")
        tree = {"product": product, "engagement": engagement, "test": test, "finding": finding, "endpoint": endpoint}
        for model, obj in tree.items():
            obj.tags.add(f"scoping-{model}-{suffix}", "scoping-shared")
        return tree

    def tags_of(self, *models, suffixes="a"):
        return {f"scoping-{model}-{suffix}" for model in models for suffix in suffixes} | {"scoping-shared"}

    def offered(self, user, url):
        self.client.force_login(user)
        response = self.client.get(url)
        self.assertEqual(response.status_code, 200, url)
        return tag_choices(response)

    def list_pages(self):
        finding_tags = ("product", "engagement", "test", "finding")
        return {
            reverse("all_findings"): finding_tags,
            reverse("open_findings"): finding_tags,
            reverse("report_builder"): finding_tags,
            reverse("report_findings"): finding_tags,
            reverse("engagement"): ("engagement",),
            reverse("all_engagements"): ("engagement",),
            reverse("engagements_all"): ("product",),
            reverse("product"): ("product",),
        }

    def edit_pages(self):
        a = self.objects_a
        return {
            reverse("edit_product", args=(a["product"].id,)): "product",
            reverse("edit_engagement", args=(a["engagement"].id,)): "engagement",
            reverse("edit_test", args=(a["test"].id,)): "test",
            reverse("edit_finding", args=(a["finding"].id,)): "finding",
            reverse("add_findings", args=(a["test"].id,)): "finding",
            reverse("ad_hoc_finding", args=(a["product"].id,)): "finding",
            reverse("edit_endpoint", args=(a["endpoint"].id,)): "endpoint",
            reverse("add_endpoint", args=(a["product"].id,)): "endpoint",
        }

    def test_list_pages_offer_a_member_only_visible_tags(self):
        for url, models in self.list_pages().items():
            with self.subTest(url=url):
                offered = self.offered(self.member, url)
                self.assertFalse(offered & self.tags_of(*self.MODELS, suffixes="b") - {"scoping-shared"})
                self.assertLessEqual(self.tags_of(models[-1]), offered)

    def test_list_pages_offer_nothing_without_access(self):
        for url in self.list_pages():
            with self.subTest(url=url):
                self.assertEqual(self.offered(self.outsider, url), set())

    def test_list_pages_offer_a_superuser_every_tag(self):
        for url, models in self.list_pages().items():
            with self.subTest(url=url):
                self.assertLessEqual(self.tags_of(models[-1], suffixes="ab"), self.offered(self.superuser, url))

    def test_metrics_pages_offer_only_visible_tags(self):
        for query in ("", "?type=Endpoint"):
            for string_matching in (False, True):
                System_Settings.objects.update(filter_string_matching=string_matching)
                url = reverse("metrics") + query
                with self.subTest(url=url, string_matching=string_matching):
                    self.assertEqual(self.offered(self.outsider, url), set())
                    self.assertFalse(
                        self.offered(self.member, url) & self.tags_of(*self.MODELS, suffixes="b") - {"scoping-shared"},
                    )

    def test_edit_pages_offer_only_visible_tags(self):
        self.objects_a["product"].prod_type.authorized_users.add(self.member)
        for url, model in self.edit_pages().items():
            with self.subTest(url=url):
                offered = self.offered(self.member, url)
                self.assertFalse(offered & self.tags_of(*self.MODELS, suffixes="b") - {"scoping-shared"})
                if not (model == "endpoint" and url.endswith("/add") and not locations_enabled()):
                    self.assertLessEqual(self.tags_of(model), offered)

    def test_edit_pages_offer_a_superuser_every_tag(self):
        for url, model in self.edit_pages().items():
            if model == "endpoint" and url.endswith("/add") and not locations_enabled():
                continue
            with self.subTest(url=url):
                self.assertLessEqual(self.tags_of(model, suffixes="ab"), self.offered(self.superuser, url))

    def test_tag_filter_still_selects_a_visible_tag(self):
        self.client.force_login(self.member)
        for param in ("tags", "tags_and"):
            with self.subTest(param=param):
                response = self.client.get(reverse("all_findings"), {param: "scoping-finding-a"})
                self.assertEqual([self.objects_a["finding"].id], [f.id for f in response.context["findings"]])
