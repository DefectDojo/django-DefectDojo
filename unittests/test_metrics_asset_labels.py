"""
The Metrics Dashboard and Engineer Metrics pages name the asset through the label system.

Both pages hard-coded "Products" / "product", so they read wrong when the product is shown under another
name (Asset), and the engineer page's text was not translatable at all.
"""

import re
from pathlib import Path

from django.conf import settings
from django.urls import reverse
from django.utils import timezone

from dojo.labels import get_labels
from dojo.models import Finding, User
from unittests.dojo_test_case import DojoTestCase, versioned_fixtures

TOP_TEN_DESCRIPTION = (
    "This bar chart represents the number of bugs categorized by severity for each entry in the ranking. "
    "The x-axis lists the entries, and the y-axis represents the count of bugs for each severity. "
    "The following table represents the same data in text format."
)


@versioned_fixtures
class MetricsAssetLabelsTest(DojoTestCase):
    fixtures = ["dojo_testdata.json"]

    def assert_on_page(self, text, content):
        self.assertTrue(text in content, f"{text!r} not on the page")

    def assert_not_on_page(self, text, content):
        self.assertFalse(text in content, f"{text!r} still on the page")

    def setUp(self):
        self.admin = User.objects.get(username="admin")
        self.client.force_login(self.admin)
        self.labels = get_labels()
        # A finding dated today puts its product in the dashboard's top-ten and on the engineer page.
        Finding.objects.create(
            title="Asset label check",
            severity="High",
            date=timezone.now().date(),
            test_id=3,
            reporter=self.admin,
            active=True,
            verified=True,
            numerical_severity="S1",
        )

    def test_dashboard_top_ten_uses_asset_labels(self):
        response = self.client.get(reverse("metrics"), {"date": "5", "view": "dashboard"})

        self.assertEqual(response.status_code, 200)
        content = response.content.decode()
        self.assertTrue(response.context["top_ten_products"])
        self.assert_on_page(str(self.labels.ASSET_METRICS_TOP_TEN_BY_SEVERITY_LABEL), content)
        self.assert_on_page(f"<th>{self.labels.ASSET_LABEL}</th>", content)
        self.assert_not_on_page("Products By Bug", content)
        self.assert_not_on_page("for top products", content)
        description = re.search(r'<p id="top-ten-description">(.*?)</p>', content, re.DOTALL)
        self.assertIsNotNone(description)
        self.assertEqual(" ".join(description.group(1).split()), TOP_TEN_DESCRIPTION)

    def test_engineer_page_uses_asset_labels(self):
        response = self.client.get(reverse("view_engineer", args=[self.admin.id]))

        self.assertEqual(response.status_code, 200)
        content = response.content.decode()
        self.assert_on_page(str(self.labels.ASSET_METRICS_TOP_TEN_BY_SEVERITY_LABEL), content)
        self.assert_not_on_page("Top 10 products by bug severity", content)
        self.assert_on_page(f"<th>{self.labels.ASSET_LABEL}</th>", content)
        if str(self.labels.ASSET_LABEL) != "Product":
            self.assertIsNone(re.search(r"<th>\s*Product</th>", content), "hard-coded Product column header")


class MetricsDescriptionCatalogTest(DojoTestCase):

    """
    The new chart description is translated in every catalog.

    Unit tests run on a checkout mounted over the image, which hides the .mo files the image build compiles,
    so the .po files are read directly rather than rendering the page in another language.
    """

    def _entry(self, path):
        for block in path.read_text(encoding="utf-8").split("\n\n"):
            lines = block.strip().splitlines()
            if f'msgid "{TOP_TEN_DESCRIPTION}"' in lines:
                msgstr = next(line for line in lines if line.startswith("msgstr "))
                return msgstr[len('msgstr "') : -1], any(line.startswith("#,") and "fuzzy" in line for line in lines)
        return None, False

    def test_every_catalog_translates_the_description(self):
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
                self.assertIsNotNone(msgstr, f"{language}: no entry for the top-ten chart description")
                self.assertFalse(fuzzy, f"{language}: the entry is marked fuzzy")
                if language == "en":
                    self.assertEqual(msgstr, "", "the English source catalog keeps an empty msgstr")
                else:
                    self.assertNotIn(msgstr, ("", TOP_TEN_DESCRIPTION), f"{language}: not translated")
