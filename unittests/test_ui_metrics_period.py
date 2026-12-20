"""
Metrics pages say which period they show and let you change it from the title bar.

The period filter no longer offers a "---------" choice (an empty value already meant Past 30
days), a picker in each metrics title bar names the current period and links to the others
while keeping the page's filters, and an empty period is reported as that period rather than
as today. The home dashboard's two severity charts say what each one counts.
"""

from datetime import timedelta

from django.test import RequestFactory
from django.urls import reverse
from django.utils import timezone
from django_filters import FilterSet

from dojo.filters import MetricsDateRangeFilter
from dojo.metrics.utils import get_date_range
from dojo.models import Finding, Product, Product_Type, User
from dojo.templatetags.filter_tags import metrics_period
from unittests.dojo_test_case import DojoTestCase, versioned_fixtures


class PeriodFilter(FilterSet):
    date = MetricsDateRangeFilter()

    class Meta:
        model = Finding
        fields = ["severity"]


class MetricsPeriodTagTest(DojoTestCase):
    def period(self, params):
        request = RequestFactory().get("/metrics/organization", params)
        return metrics_period(request, PeriodFilter(request.GET, queryset=Finding.objects.none()).form)

    def test_the_default_period_is_named_and_has_no_placeholder(self):
        period = self.period({})
        self.assertEqual(period["label"], "Past 30 days")
        labels = [option["label"] for option in period["options"]]
        self.assertEqual(labels[0], "Past 30 days")
        self.assertIn("Any date", labels)
        self.assertNotIn("---------", labels)

    def test_links_keep_the_filters_and_restart_at_page_one(self):
        period = self.period({"severity": "High", "date": "2", "page": "3"})
        self.assertEqual(period["label"], "Past 90 days")
        urls = {option["label"]: option["url"] for option in period["options"]}
        self.assertEqual(urls["Past 30 days"], "/metrics/organization?severity=High")
        self.assertEqual(urls["Any date"], "/metrics/organization?severity=High&date=7")
        self.assertEqual([o["label"] for o in period["options"] if o["active"]], ["Past 90 days"])

    def test_an_unknown_period_is_not_named(self):
        self.assertIsNone(self.period({"date": "99"})["label"])

    def test_a_form_without_a_period_has_no_picker(self):
        request = RequestFactory().get("/")
        self.assertIsNone(metrics_period(request, None))

    def test_an_empty_period_is_reported_as_that_period(self):
        period_filter = PeriodFilter({"date": "1"}, queryset=Finding.objects.none())
        period_filter.qs  # noqa: B018 - evaluating qs runs the filter, which records the period
        start, end = get_date_range(Finding.objects.none(), period_filter.filters["date"])
        self.assertEqual(start.date(), (timezone.now() - timedelta(days=7)).date())
        self.assertEqual(end.date(), (timezone.now() + timedelta(days=1)).date())


@versioned_fixtures
class MetricsPeriodPagesTest(DojoTestCase):
    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        self.client.force_login(User.objects.get(username="admin"))

    def html(self, url, data=None):
        response = self.client.get(url, data or {})
        self.assertEqual(response.status_code, 200, url)
        return response

    def test_organization_metrics_name_the_period_and_report_it_when_empty(self):
        response = self.html(reverse("metrics_product_type"), {"date": "1"})
        html = response.content.decode()
        self.assertIn('id="dd-period-toggle"', html)
        self.assertIn("Past 7 days", html)
        self.assertEqual(response.context["start_date"].date(), (timezone.now() - timedelta(days=7)).date())

    def test_metrics_dashboard_has_the_picker_and_a_labelled_exit(self):
        html = self.html(reverse("metrics"), {"date": "5", "view": "dashboard"}).content.decode()
        self.assertIn('id="dd-period-toggle"', html)
        self.assertIn("Past 6 Months", html)
        self.assertIn("Exit dashboard", html)
        self.assertNotIn("&times;</a>", html)

    def test_an_empty_asset_period_offers_the_other_periods(self):
        product = Product.objects.create(name="Quiet asset", description="nothing yet", prod_type=Product_Type.objects.first())
        html = self.html(reverse("view_product_metrics", args=(product.id,))).content.decode()
        self.assertIn("No findings since", html)
        self.assertNotIn("Open Filters", html)
        url = reverse("view_product_metrics", args=(product.id,))
        self.assertIn(f'<a class="dd-filter-chip" href="{url}?date=7">Any date</a>', html)

    def test_home_dashboard_charts_say_what_they_count(self):
        html = self.html(reverse("dashboard")).content.decode()
        self.assertIn("All findings, open and closed", html)
        self.assertIn("By the month they were added, last 6 months", html)
