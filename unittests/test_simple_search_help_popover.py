from html.parser import HTMLParser

from django.test import override_settings
from django.urls import reverse

from dojo.labels import get_labels
from dojo.models import Dojo_User, UserContactInfo
from unittests.dojo_test_case import DojoTestCase, versioned_fixtures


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
