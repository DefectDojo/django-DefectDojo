"""
Engineer Metrics' Detail Breakdown is paginated and ordered by severity rank.

The table used to list every open finding the engineer reported on one page (tens of thousands of rows on a
large instance), built as an in-memory list and sorted by the severity *name*, which put Info before Low and
Medium.
"""

import lxml.html
from django.urls import reverse
from django.utils import timezone

from dojo.models import Finding, User
from unittests.dojo_test_case import DojoTestCase, versioned_fixtures

SEVERITY_RANK = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}


@versioned_fixtures
class EngineerDetailsPagingTest(DojoTestCase):
    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        self.engineer = User.objects.get(username="admin")
        self.client.force_login(self.engineer)
        today = timezone.now().date()
        self.created_ids = set()
        for i in range(30):
            severity = list(SEVERITY_RANK)[i % 5]
            finding = Finding.objects.create(
                title=f"Paging check {i}",
                severity=severity,
                numerical_severity=Finding.get_numerical_severity(severity),
                date=today,
                test_id=3,
                reporter=self.engineer,
                active=True,
                verified=True,
            )
            self.created_ids.add(finding.id)

    def get_details(self, **params):
        response = self.client.get(reverse("view_engineer", args=[self.engineer.id]), params)
        self.assertEqual(response.status_code, 200)
        return response, response.context["details"]

    def detail_rows(self, response):
        tree = lxml.html.fromstring(response.content.decode())
        table = next(t for t in tree.iter("table") if "Short Description" in t.text_content())
        return [tr for tr in table.iter("tr") if tr.xpath("./td")]

    def test_first_page_is_limited(self):
        response, details = self.get_details()

        self.assertGreater(details.paginator.count, 25)
        self.assertEqual(len(details.object_list), 25)
        self.assertEqual(len(self.detail_rows(response)), 25)

    def test_second_page_holds_the_rest(self):
        _, first = self.get_details()
        _, second = self.get_details(detailspage=2)

        self.assertEqual(second.number, 2)
        self.assertEqual(len(first.object_list) + len(second.object_list), min(first.paginator.count, 50))
        self.assertFalse({f.id for f in first.object_list} & {f.id for f in second.object_list})

    def test_rows_follow_severity_rank(self):
        # Only this test's findings: some fixture rows carry a numerical_severity that doesn't match their
        # severity (fixtures load without save(), which keeps the two in sync in the application).
        _, details = self.get_details(detailspage_size=100)

        ranks = [SEVERITY_RANK[f.severity] for f in details.object_list if f.id in self.created_ids]
        self.assertEqual(len(ranks), len(self.created_ids))
        self.assertEqual(ranks, sorted(ranks))
