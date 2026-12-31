from datetime import UTC, date, datetime
from unittest.mock import patch

from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone

from dojo.models import Finding, Product_Type, Test, User
from unittests.dojo_test_case import DojoTestCase, versioned_fixtures


@versioned_fixtures
class SimpleMetricsCountsTest(DojoTestCase):
    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        super().setUp()
        self.user = User.objects.create_user(username="metrics-reader")
        self.client.force_login(self.user)
        self.test = Test.objects.get(pk=3)
        self.organization = self.test.engagement.product.prod_type
        self.empty = Product_Type.objects.create(name="No findings this month")

    def finding(self, severity, discovery, **fields):
        return Finding(test=fields.pop("test", self.test), reporter=self.user, title=severity, severity=severity,
                       date=discovery, verified=fields.pop("verified", True), **fields)

    def report(self):
        return self.client.post(reverse("simple_metrics"), {"date_month": 4, "date_year": 2024})

    def test_monthly_counts_and_empty_organization(self):
        april = date(2024, 4, 1)
        march = date(2024, 3, 31)
        hidden_test = Test.objects.exclude(engagement__product__prod_type=self.organization).first()
        Finding.objects.bulk_create([
            self.finding("High", april),
            self.finding("High", april),
            self.finding("Info", april),
            self.finding("Unclassified", april),
            self.finding("Critical", march, active=False, is_mitigated=True, mitigated=datetime(2024, 5, 1, 1, tzinfo=UTC)),
            self.finding("Medium", april, out_of_scope=True),
            self.finding("Low", april, false_p=True),
            self.finding("High", april, duplicate=True),
            self.finding("Medium", april, verified=False),
            self.finding("Critical", april, test=hidden_test),
        ])
        self.system_settings(enforce_verified_status=False, enforce_verified_status_metrics=True)
        self.organization.authorized_users.add(self.user.pk)
        self.empty.authorized_users.add(self.user.pk)
        # The May 1 UTC closure is dated April 30 in the report's timezone.
        # A plugin's default queryset hook may yield the same finding more than once.
        hooks = {"dojo.finding": {"joined": lambda qs: qs.filter(test__finding__isnull=False)}}
        with (
            patch.dict("dojo.query_hooks._DEFAULT_QUERYSET_FILTERS", hooks),
            timezone.override("America/New_York"),
        ):
            response = self.report()

        self.assertEqual(response.status_code, 200)
        rows = response.context["findings"]
        self.assertEqual(set(rows), {self.organization, self.empty})
        self.assertEqual(rows[self.organization], {
            "Total": 4, "Opened": 4, "Closed": 1, "S0": 0, "S1": 2, "S2": 0, "S3": 0, "S4": 2,
        })
        self.assertEqual(set(rows[self.empty].values()), {0})

    def test_counts_do_not_load_finding_instances_or_query_per_organization(self):
        self.client.force_login(User.objects.get(username="admin"))
        Finding.objects.bulk_create([self.finding("Low", date(2024, 4, 3), verified=False)])
        self.system_settings(enforce_verified_status=False, enforce_verified_status_metrics=False)
        # More organizations than the number of queries needed to count their findings.
        for i in range(3):
            Product_Type.objects.create(name=f"Extra organization {i}")

        with patch.object(Finding, "from_db", wraps=Finding.from_db) as hydrate, \
             CaptureQueriesContext(connection) as queries:
            response = self.report()

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.context["findings"][self.organization]["S3"], 1)
        queries_for_findings = [query["sql"] for query in queries if 'FROM "dojo_finding"' in query["sql"]]
        self.assertLessEqual(len(queries_for_findings), 2)
        hydrate.assert_not_called()
