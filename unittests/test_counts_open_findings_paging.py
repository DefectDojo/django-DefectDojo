"""
The "<Organization> Open Findings" table on Organization Counts and Asset Tag Counts is paginated.

Both pages listed every open finding in the organization (or tag) on one page -- 7,377 rows for one
organization on a demo instance.
"""

import re

import lxml.html
from django.urls import reverse
from django.utils import timezone

from dojo.models import Finding, Test, User
from unittests.dojo_test_case import DojoTestCase, versioned_fixtures


@versioned_fixtures
class CountsOpenFindingsPagingTest(DojoTestCase):
    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        admin = User.objects.get(username="admin")
        self.client.force_login(admin)
        test = Test.objects.get(id=3)
        self.product = test.engagement.product
        self.product.tags.add("open-findings-paging")
        self.tag = self.product.tags.tag_model.objects.get(name="open-findings-paging")
        self.today = timezone.now()
        for i in range(30):
            Finding.objects.create(
                title=f"Open findings paging {i}",
                severity="High",
                numerical_severity="S1",
                date=self.today.date(),
                test=test,
                reporter=admin,
                active=True,
                verified=True,
            )

    def period(self, **extra):
        return {"month": str(self.today.month), "year": str(self.today.year), **extra}

    def open_findings_rows(self, response):
        table = lxml.html.fromstring(response.content.decode()).get_element_by_id("open_findings")
        return [tr for tr in table.iter("tr") if tr.xpath("./td")]

    def assert_paginated(self, url, params):
        response = self.client.get(url, params)
        self.assertEqual(response.status_code, 200)
        page = response.context["all_current_in_pt"]
        self.assertGreater(page.paginator.count, 25)
        rows = self.open_findings_rows(response)
        self.assertEqual(len(rows), 25)
        self.assertEqual(rows[0].xpath("./td")[0].text_content().strip(), "1")

        # The paging links keep the period and organization/tag filters.
        links = re.findall(r'href="\?([^"]*openpage=2[^"]*)"', response.content.decode())
        self.assertTrue(links, "no link to page 2 of the open findings")
        for key, value in params.items():
            self.assertIn(f"{key}={value}", links[0].replace("&amp;", "&"))

        second = self.client.get(url, {**params, "openpage": "2"})
        self.assertEqual(second.status_code, 200)
        second_rows = self.open_findings_rows(second)
        self.assertEqual(second_rows[0].xpath("./td")[0].text_content().strip(), "26")

    def test_organization_counts(self):
        self.assert_paginated(
            reverse("product_type_counts"),
            self.period(product_type=str(self.product.prod_type_id)),
        )

    def test_asset_tag_counts(self):
        self.assert_paginated(reverse("product_tag_counts"), self.period(product_tag=str(self.tag.id)))
