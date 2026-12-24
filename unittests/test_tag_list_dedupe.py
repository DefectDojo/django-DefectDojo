# Regression: two tag names that Postgres UPPER() folds together linked the tag once and counted it twice
from django.contrib.auth.models import User
from django.db import connection
from django.test import override_settings
from django.urls import reverse

from dojo.api_v2.serializers import TagListSerializerField
from dojo.models import Finding, Product_Type, Test, Test_Type
from unittests.dojo_test_case import DojoAPITestCase

# Python's lower() keeps each of these apart from its plain letter, Postgres UPPER() folds them together.
DOTLESS_I = "\u0131"
LONG_S = "\u017f"
FINAL_SIGMA = "\u03c2"
SIGMA = "\u03c3"
SHARP_S = "\u00df"
CAPITAL_SHARP_S = "\u1e9e"

REPRO = [f"{DOTLESS_I}tag-x", "itag-x", f"{LONG_S}tag-y", "stag-y", f"{FINAL_SIGMA}tag", f"{SIGMA}tag"]
STORED = ["itag-x", "stag-y", f"{SIGMA}tag"]


@override_settings(SECURE_SSL_REDIRECT=False)
class TagListDedupeTests(DojoAPITestCase):
    def setUp(self):
        super().setUp()
        admin = User.objects.create_superuser("admin", "admin@example.com", "pw")
        self.login_as_admin()
        product = self.create_product("tag dedupe", prod_type=Product_Type.objects.create(name="tag dedupe"))
        Test_Type.objects.get_or_create(name="Manual Code Review")
        engagement = self.create_engagement("tag dedupe", product)
        self.test = self.create_test(engagement=engagement, scan_type="Manual Code Review", title="tag dedupe")
        self.finding = Finding.objects.create(test=self.test, title="tag dedupe", severity="High", reporter=admin)

    def _targets(self):
        return [
            (reverse("finding-detail", args=(self.finding.id,)), Finding, self.finding.id),
            (reverse("test-detail", args=(self.test.id,)), Test, self.test.id),
        ]

    def _patch(self, url, tags):
        response = self.client.patch(url, {"tags": tags}, format="json")
        self.assertEqual(200, response.status_code, response.content[:1000])
        return response

    def _assert_counts_match(self, model, obj_id):
        for tag in model.objects.get(id=obj_id).tags.all():
            stored = model.tags.tag_model.objects.get(pk=tag.pk)
            links = model.objects.filter(tags=stored).count()
            self.assertEqual(links, stored.count, msg=f"tag {stored.name!r}: count={stored.count}, links={links}")

    def test_issue_payload_links_and_counts_each_tag_once(self):
        for url, model, obj_id in self._targets():
            with self.subTest(model=model.__name__):
                for name in STORED:
                    model.tags.tag_model.objects.create(name=name, count=0)
                response = self._patch(url, REPRO)
                self.assertEqual(STORED, sorted(response.data["tags"]))
                persisted = sorted(tag.name for tag in model.objects.get(id=obj_id).tags.all())
                self.assertEqual(STORED, persisted, msg=f"persisted={persisted}")
                for name in STORED:
                    self.assertEqual(1, model.tags.tag_model.objects.get(name=name).count, msg=name)
                self._assert_counts_match(model, obj_id)

    def test_plain_and_ascii_case_duplicates_count_once(self):
        url, model, obj_id = self._targets()[0]
        for tags in (["foo", "foo"], ["Foo", "foo"]):
            with self.subTest(tags=tags):
                self._patch(url, [])
                response = self._patch(url, tags)
                self.assertEqual(["foo"], [name.lower() for name in response.data["tags"]])
                self.assertEqual(1, model.tags.tag_model.objects.get(name__iexact="foo").count)
                self._assert_counts_match(model, obj_id)

    def test_two_new_names_that_fold_together_create_one_row(self):
        url, model, obj_id = self._targets()[0]
        self._patch(url, [f"{DOTLESS_I}tag-new", "itag-new"])
        rows = model.tags.tag_model.objects.filter(name__iexact="itag-new")
        self.assertEqual(1, rows.count(), msg=[row.name for row in rows])
        self.assertEqual(1, rows.get().count)
        self._assert_counts_match(model, obj_id)

    def test_sharp_s_and_capital_sharp_s_keep_counts_right(self):
        url, model, obj_id = self._targets()[0]
        self._patch(url, [f"{SHARP_S}tag", f"{CAPITAL_SHARP_S}tag"])
        self.assertTrue(model.objects.get(id=obj_id).tags.exists())
        self._assert_counts_match(model, obj_id)

    def test_field_folds_ascii_in_python_without_a_query(self):
        with self.assertNumQueries(0):
            self.assertEqual(["Foo", "bar"], TagListSerializerField().to_internal_value(["Foo", "foo", "bar", "BAR"]))

    def test_field_folds_non_ascii_in_one_query(self):
        tags = [f"{DOTLESS_I}tag-x", "itag-x", f"{LONG_S}tag-y", "STAG-Y", f"{SHARP_S}tag", f"{CAPITAL_SHARP_S}tag"]
        # Whether ß and ẞ fold together depends on the database collation, exactly as
        # iexact does, so read the answer from the server instead of hard-coding it.
        with connection.cursor() as cursor:
            cursor.execute("SELECT UPPER(%s) = UPPER(%s)", [f"{SHARP_S}tag", f"{CAPITAL_SHARP_S}tag"])
            sharp_s_folds = cursor.fetchone()[0]
        expected = [f"{DOTLESS_I}tag-x", f"{LONG_S}tag-y", f"{SHARP_S}tag"]
        if not sharp_s_folds:
            expected.append(f"{CAPITAL_SHARP_S}tag")
        with self.assertNumQueries(1):
            self.assertEqual(expected, TagListSerializerField().to_internal_value(tags))
