"""Rendering checks for the metrics.html template (Critical Asset / Organization metrics pages)."""

import re

from django.urls import reverse

from dojo.models import Product_Type, User
from unittests.dojo_test_case import DojoTestCase, versioned_fixtures

# A CSS identifier usable as `#<id>` in document.querySelector() without escaping.
SAFE_CSS_ID = re.compile(r"^[A-Za-z][A-Za-z0-9_-]*$")


@versioned_fixtures
class MetricsTemplateTest(DojoTestCase):
    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        self.client.force_login(User.objects.get(username="admin"))

    def test_critical_gauge_ids_are_safe_css_selectors(self):
        # Names with spaces, '&', '+', '%' and '#' used to become the gauge's DOM id. The gauge
        # script looks the container up with querySelector('#' + id), which throws a SyntaxError on
        # such ids and stops every gauge on the page from rendering.
        prod_type = Product_Type.objects.create(name="R&D + 100% #1", critical_product=True)

        response = self.client.get(reverse("critical_product_metrics"))

        self.assertEqual(response.status_code, 200)
        content = response.content.decode()
        gauge_ids = re.findall(r'<div[^>]*class="gaugeloop[^"]*"[^>]*\sid="([^"]*)"', content)
        self.assertIn(f"gauge-{prod_type.id}", gauge_ids)
        for gauge_id in gauge_ids:
            self.assertRegex(gauge_id, SAFE_CSS_ID)

    def test_metric_counts_tabs_are_not_floated_beside_their_content(self):
        # The Bootstrap 2 `.tabs-left` sidebar rules floated the (now horizontal, full-width) tab
        # strip left, squeezing the active tab's table into whatever width remained -- often none.
        response = self.client.get(reverse("metrics_product_type"))

        self.assertEqual(response.status_code, 200)
        content = response.content.decode()
        self.assertIn('id="metric_counts"', content)
        for legacy_class in ("tabs-left", "tabs-right"):
            self.assertFalse(legacy_class in content, f"legacy floated-tab class {legacy_class!r} still on the page")
