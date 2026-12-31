from html.parser import HTMLParser
from pathlib import Path

from django.conf import settings
from django.test import override_settings
from django.urls import reverse

from dojo.labels import get_labels
from dojo.models import Dojo_User, UserContactInfo
from unittests.dojo_test_case import DojoTestCase, versioned_fixtures

POPOVER_MESSAGE = (
    "This simple search function returns findings and finding templates whose title, URL, description, endpoints, tags, references, "
    "languages or technologies contain the search query. %(asset_plural_label)s whose name, tags or description contain the search query "
    "are also returned (product: restricts results to %(asset_plural_label)s).<br> Advanced search operators (restrict results to a "
    "certain type): product:, engagement:, finding:, endpoint:, tag:, language:, technology: or vulnerability_id:. test-tag and test-tags "
    "show findings in tests tagged with the provided tag or tags, similarly for engagement-tag, engagement-tags, product-tag and "
    "product-tags. After submitting the search query, tabbed results will be displayed. The findings tab can perform more fine-grained "
    "filtering on status fields, test type, etc."
)
TAB_LABEL_MESSAGE = "Application Technologies"


class _SimpleSearchPopoverParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.popover_values = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "i" and "has-popover" in (attrs.get("class") or ""):
            self.popover_values.append(attrs.get("data-content") or "")


@override_settings(SECURE_SSL_REDIRECT=False, V3_FEATURE_LOCATIONS=False, WATSON_SEARCH_ENABLED=True)
@versioned_fixtures
class TestSimpleSearchHelpPopover(DojoTestCase):
    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        admin = Dojo_User.objects.get(username="admin")
        UserContactInfo.objects.get_or_create(user=admin)
        self.client.force_login(admin)

    def _rendered_page(self):
        response = self.client.get(reverse("simple_search"), {"query": "technology:Tomcat"})
        self.assertEqual(response.status_code, 200)
        return response.content.decode()

    def test_help_popover_uses_asset_label_without_renaming_query_operators(self):
        parser = _SimpleSearchPopoverParser()
        parser.feed(self._rendered_page())
        popover = next((value for value in parser.popover_values if "simple search" in value.lower()), None)
        self.assertIsNotNone(popover, "Simple Search help popover did not render")

        asset_plural_label = str(get_labels().ASSET_PLURAL_LABEL)
        self.assertIn(f"{asset_plural_label} whose name, tags or description contain the search query", popover)
        self.assertIn(f"(product: restricts results to {asset_plural_label})", popover)
        self.assertIn("test-tag and test-tags", popover)
        self.assertIn("product-tag and product-tags", popover)
        self.assertNotIn("products whose", popover.lower())
        self.assertIn("<br>", popover)
        self.assertNotIn("</br>", popover)
        self.assertIn("fine-grained", popover)
        self.assertNotIn("finegrained", popover)
        self.assertNotIn("to to perform", popover)

    def test_application_technologies_tab_label_is_spelled_correctly(self):
        content = self._rendered_page()
        self.assertIn("Application Technologies", content)
        self.assertNotIn("Application Technolgies", content)

    def test_every_catalog_translates_the_popover_message(self):
        locale_dir = next(
            (Path(p) for p in settings.LOCALE_PATHS if str(p).endswith("dojo/locale")),
            Path(settings.LOCALE_PATHS[0]),
        )
        catalogs = sorted(locale_dir.glob("*/LC_MESSAGES/django.po"))
        self.assertGreater(len(catalogs), 1)
        for path in catalogs:
            language = path.parent.parent.name
            with self.subTest(language=language):
                blocks = path.read_text(encoding="utf-8").split("\n\n")
                entry = next((block for block in blocks if f'msgid "{POPOVER_MESSAGE}"' in block), None)
                self.assertIsNotNone(entry, f"{language}: no entry for the Simple Search popover")
                self.assertFalse(
                    any(line.startswith("#,") and "fuzzy" in line for line in entry.splitlines()),
                    f"{language}: the entry is marked fuzzy",
                )
                msgstr = next(line for line in entry.splitlines() if line.startswith("msgstr "))
                translation = msgstr[len('msgstr "') : -1]

                tab_entry = next((block for block in blocks if f'msgid "{TAB_LABEL_MESSAGE}"' in block), None)
                self.assertIsNotNone(tab_entry, f"{language}: no entry for the Application Technologies tab label")
                self.assertFalse(
                    any(line.startswith("#,") and "fuzzy" in line for line in tab_entry.splitlines()),
                    f"{language}: the Application Technologies entry is marked fuzzy",
                )
                tab_msgstr = next(line for line in tab_entry.splitlines() if line.startswith("msgstr "))
                tab_translation = tab_msgstr[len('msgstr "') : -1]

                if language == "en":
                    self.assertEqual(translation, "", "the English source catalog keeps an empty msgstr")
                    self.assertEqual(tab_translation, "", "the English source catalog keeps an empty msgstr")
                else:
                    self.assertNotIn(translation, ("", POPOVER_MESSAGE), f"{language}: not translated")
                    self.assertEqual(
                        translation.count("%(asset_plural_label)s"),
                        2,
                        f"{language}: placeholder count changed",
                    )
                    self.assertNotIn(tab_translation, ("", TAB_LABEL_MESSAGE), f"{language}: tab label not translated")
