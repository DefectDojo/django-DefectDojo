"""
The Organization / Asset Tag Counts period form must not force a fixed height on its selects.

pt_counts.html pinned `form.biweekly-metrics select` to `height: 27px` (a Bootstrap 3 era value). The Tailwind
form base gives selects 8px vertical padding and a 24px line height, so the fixed height clipped the Month, Year
and Organization/Asset Tag values.
"""

import re

from django.urls import reverse

from dojo.models import User
from unittests.dojo_test_case import DojoTestCase, versioned_fixtures

SELECT_RULE = re.compile(r"form\.biweekly-metrics\s+select\s*\{([^}]*)\}")


@versioned_fixtures
class CountsFormSelectHeightTest(DojoTestCase):
    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        self.client.force_login(User.objects.get(username="admin"))

    def assert_no_fixed_select_height(self, url_name):
        response = self.client.get(reverse(url_name))

        self.assertEqual(response.status_code, 200)
        content = response.content.decode()
        self.assertIn('class="biweekly-metrics"', content)
        for declarations in SELECT_RULE.findall(content):
            self.assertNotRegex(declarations, r"(^|;)\s*height\s*:", "the counts form forces a fixed select height")

    def test_organization_counts_form(self):
        self.assert_no_fixed_select_height("product_type_counts")

    def test_asset_tag_counts_form(self):
        self.assert_no_fixed_select_height("product_tag_counts")
