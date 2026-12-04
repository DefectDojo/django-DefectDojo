"""
Metrics tables right-align numeric columns (`td.text-end`); their headers must be right-aligned too.

`.table th` is left-aligned, so a header without `text-end` sits at the opposite edge of the column from its
numbers. On wide tables such as Simple Metrics each number then reads as belonging to the next column.
"""

import lxml.html
from django.urls import reverse
from django.utils import timezone

from dojo.models import Finding, User
from unittests.dojo_test_case import DojoTestCase, versioned_fixtures


def misaligned_headers(content):
    """Return (header, cell classes) pairs where the cell is text-end but its header is not, and the count checked."""
    problems, checked = [], 0
    for table in lxml.html.fromstring(content).iter("table"):
        header = next((tr for tr in table.iter("tr") if tr.xpath("./th") and not tr.xpath("./td")), None)
        body = next((tr for tr in table.xpath(".//tbody/tr | ./tr") if tr.xpath("./td") and tr is not header), None)
        if header is None or body is None:
            continue
        ths, tds = header.xpath("./th"), body.xpath("./td")
        if len(ths) != len(tds):
            continue
        for th, td in zip(ths, tds, strict=True):
            if "text-end" in td.classes:
                checked += 1
                if "text-end" not in th.classes:
                    problems.append(" ".join(th.text_content().split()))
    return problems, checked


@versioned_fixtures
class MetricsNumericHeaderAlignmentTest(DojoTestCase):
    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        admin = User.objects.get(username="admin")
        self.client.force_login(admin)
        # A finding dated today fills the current-period tables on the organization pages.
        finding = Finding.objects.create(
            title="Alignment check",
            severity="High",
            date=timezone.now().date(),
            test_id=3,
            reporter=admin,
            active=True,
            verified=True,
            numerical_severity="S1",
        )
        self.product_type_id = finding.test.engagement.product.prod_type_id

    def assert_numeric_headers_aligned(self, response):
        self.assertEqual(response.status_code, 200)
        problems, checked = misaligned_headers(response.content.decode())
        self.assertGreater(checked, 0, "no right-aligned numeric column found to check")
        self.assertEqual(problems, [], "numeric column headers not right-aligned")

    def test_simple_metrics(self):
        self.assert_numeric_headers_aligned(self.client.get(reverse("simple_metrics")))

    def test_organization_counts(self):
        today = timezone.now()
        self.assert_numeric_headers_aligned(
            self.client.get(
                reverse("product_type_counts"),
                {"month": str(today.month), "year": str(today.year), "product_type": str(self.product_type_id)},
            ),
        )

    def test_organization_metrics(self):
        self.assert_numeric_headers_aligned(self.client.get(reverse("metrics_product_type")))
