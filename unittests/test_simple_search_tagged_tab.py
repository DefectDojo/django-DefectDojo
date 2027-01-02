"""
The Simple Search "Tagged" tab gives one readable count and lists its rows in the page's tab order.

The tab title was a bare positional list, "Tagged (0, 2, 12, 0, 0, 0)", with nothing saying which
number counted which type; the table inside listed the types in a different order from that list;
and "Tagged" was not translatable.
"""

import re
from pathlib import Path

from django.conf import settings
from django.test import SimpleTestCase, override_settings
from django.urls import reverse

from dojo.models import Dojo_User, Engagement, Finding, Product, Test, UserContactInfo
from unittests.dojo_test_case import DojoTestCase

TAG = "taggedtabcheck"
TAGGED_LISTS = (
    "tagged_findings",
    "tagged_products",
    "tagged_engagements",
    "tagged_tests",
    "tagged_endpoints",
    "tagged_finding_templates",
)


# V3_FEATURE_LOCATIONS is pinned off: watson still registers the legacy Endpoint model, whose __init__
# raises with Locations on. The pin goes with the Endpoint model.
@override_settings(SECURE_SSL_REDIRECT=False, V3_FEATURE_LOCATIONS=False)
class TestSimpleSearchTaggedTab(DojoTestCase):
    fixtures = ["dojo_testdata_locations.json"]

    def setUp(self):
        admin = Dojo_User.objects.get(username="admin")
        UserContactInfo.objects.get_or_create(user=admin)
        self.client.force_login(admin)
        self.finding = Finding.objects.order_by("id").first()
        self.product = Product.objects.order_by("id").first()
        self.engagement = Engagement.objects.order_by("id").first()
        self.test = Test.objects.order_by("id").first()
        for obj in (self.finding, self.product, self.engagement, self.test):
            obj.tags.add(TAG)

    def search(self):
        response = self.client.get(reverse("simple_search"), {"query": f"tag:{TAG}"})
        self.assertEqual(response.status_code, 200)
        return response

    def test_tab_shows_a_single_total(self):
        response = self.search()
        content = response.content.decode()

        total = sum(len(response.context[name] or []) for name in TAGGED_LISTS)
        self.assertGreaterEqual(total, 4)
        match = re.search(r'href="#tabs-10"[^>]*>(.*?)</a>', content, re.DOTALL)
        self.assertIsNotNone(match, "Tagged tab did not render")
        self.assertEqual(" ".join(match.group(1).split()), f"Tagged ({total})")

    def test_table_rows_follow_the_tab_order(self):
        content = self.search().content.decode()

        pane = re.search(r'id="tabs-10".*?</table>', content, re.DOTALL)
        self.assertIsNotNone(pane, "Tagged pane did not render")
        # Same order as the page's own tabs: Findings, Assets, Engagements, Tests (then Endpoints, Finding Templates).
        urls = [
            reverse("view_finding", args=[self.finding.id]),
            reverse("view_product", args=[self.product.id]),
            reverse("view_engagement", args=[self.engagement.id]),
            reverse("view_test", args=[self.test.id]),
        ]
        positions = [pane.group(0).find(f'href="{url}"') for url in urls]
        self.assertNotIn(-1, positions, f"a tagged object is missing from the table: {dict(zip(urls, positions, strict=True))}")
        self.assertEqual(positions, sorted(positions), f"rows are out of order: {dict(zip(urls, positions, strict=True))}")


class TaggedCatalogTest(SimpleTestCase):

    """
    "Tagged" is translated in every catalog.

    Unit tests run on a checkout mounted over the image, which hides the .mo files the image build compiles,
    so the .po files are read directly rather than rendering the page in another language.
    """

    def _entry(self, path):
        for block in path.read_text(encoding="utf-8").split("\n\n"):
            lines = block.strip().splitlines()
            if 'msgid "Tagged"' in lines:
                msgstr = next(line for line in lines if line.startswith("msgstr "))
                return msgstr[len('msgstr "') : -1], any(line.startswith("#,") and "fuzzy" in line for line in lines)
        return None, False

    def test_every_catalog_translates_tagged(self):
        locale_dir = next(
            (Path(p) for p in settings.LOCALE_PATHS if str(p).endswith("dojo/locale")),
            Path(settings.LOCALE_PATHS[0]),
        )
        catalogs = sorted(locale_dir.glob("*/LC_MESSAGES/django.po"))
        self.assertGreater(len(catalogs), 1)
        for path in catalogs:
            language = path.parts[-3]
            with self.subTest(language=language):
                msgstr, fuzzy = self._entry(path)
                self.assertIsNotNone(msgstr, f'{language}: no entry for "Tagged"')
                self.assertFalse(fuzzy, f"{language}: the entry is marked fuzzy")
                if language == "en":
                    self.assertEqual(msgstr, "", "the English source catalog keeps an empty msgstr")
                else:
                    self.assertNotIn(msgstr, ("", "Tagged"), f"{language}: not translated")
