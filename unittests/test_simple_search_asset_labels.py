"""
The Simple Search page names the asset through the label system.

The page hard-coded "Products" / "Product" in its result tab, its column headers, the Tagged
table's type cell, and printed the raw model class name in the Generic table, so it read
"Products (2)" while the rest of the UI said "Assets".
"""

import re

from django.test import override_settings
from django.urls import reverse

from dojo.labels import get_labels
from dojo.models import Dojo_User, Product, UserContactInfo
from unittests.dojo_test_case import DojoTestCase

TAG = "searchlabelcheck"


# V3_FEATURE_LOCATIONS is pinned off: watson still registers the legacy Endpoint model, whose __init__
# raises with Locations on. The pin goes with the Endpoint model.
@override_settings(SECURE_SSL_REDIRECT=False, V3_FEATURE_LOCATIONS=False, WATSON_SEARCH_ENABLED=True)
class TestSimpleSearchAssetLabels(DojoTestCase):
    fixtures = ["dojo_testdata_locations.json"]

    def setUp(self):
        admin = Dojo_User.objects.get(username="admin")
        UserContactInfo.objects.get_or_create(user=admin)
        self.client.force_login(admin)
        self.labels = get_labels()
        self.product = Product.objects.order_by("id").first()
        self.product.tags.add(TAG)

    def search(self, query):
        response = self.client.get(reverse("simple_search"), {"query": query})
        self.assertEqual(response.status_code, 200)
        return response.content.decode()

    def test_tag_search_uses_asset_labels(self):
        content = self.search(f"tag:{TAG}")

        # Result tab: "Assets (1)", not "Products (1)".
        self.assertRegex(content, rf">\s*{re.escape(str(self.labels.ASSET_PLURAL_LABEL))} \(1\)\s*</a>")
        # Column header and the Tagged table's type cell.
        self.assertIn(f"<th>{self.labels.ASSET_LABEL}</th>", content)
        self.assertIn(f"<td>{self.labels.ASSET_LABEL}</td>", content)
        # With the relabel off (DD_ENABLE_V3_ORGANIZATION_ASSET_RELABEL=False) the label *is* "Product",
        # so the hard-coded strings can only be told apart from the label when it is something else.
        if str(self.labels.ASSET_LABEL) != "Product":
            self.assertNotRegex(content, r">\s*Products \(\d+\)")
            self.assertNotIn("<th>Product</th>", content)
            self.assertNotIn("<td>Product</td>", content)

    def test_generic_results_name_the_asset(self):
        response = self.client.get(reverse("simple_search"), {"query": self.product.name, "tab": "experimental"})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.context["activetab"], "generic")
        content = response.content.decode()

        generic = re.search(r'id="tabs-11".*?</table>', content, re.DOTALL)
        self.assertIsNotNone(generic, "generic result pane did not render")
        # The Type column is the second cell of each result row.
        type_cells = []
        for row in re.findall(r"<tr>(.*?)</tr>", generic.group(0), re.DOTALL):
            cells = re.findall(r"<td>(.*?)</td>", row, re.DOTALL)
            if len(cells) > 1:
                type_cells.append(" ".join(re.sub(r"<[^>]+>", " ", cells[1]).split()))
        self.assertIn(str(self.labels.ASSET_LABEL), type_cells)
        # Other model types still show their class name.
        self.assertIn("Finding", type_cells)
        if str(self.labels.ASSET_LABEL) != "Product":
            self.assertNotIn("Product", type_cells)
