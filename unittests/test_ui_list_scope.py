"""
Findings and finding group lists show their status and their filters on the page.

A switch with counts moves between Open, Accepted, Closed and All (Open, Closed and All for
finding groups) and keeps the page's filters. The global findings list shows the switch
without counts, since counting there scans every finding. Each filter in force is a chip that removes just
that filter, and a filtered list that comes back empty says so and offers to clear the filters.
"""

from crum import impersonate
from django import forms
from django.test import RequestFactory
from django.urls import reverse

from dojo.finding.ui.views import ListFindings
from dojo.models import Engagement, Finding, Product, System_Settings, User
from dojo.templatetags.filter_tags import active_filters
from dojo.utils import status_tab
from unittests.dojo_test_case import DojoTestCase, versioned_fixtures


class SampleFilterForm(forms.Form):
    title = forms.CharField(label="Title contains")
    severity = forms.ChoiceField(choices=[("Critical", "Critical"), ("High", "High")])
    verified = forms.NullBooleanField()
    date = forms.CharField(label="Date")
    o = forms.CharField()


def chips_for(query):
    request = RequestFactory().get("/finding/open", query)
    return active_filters(request, SampleFilterForm(request.GET))


class ActiveFiltersTagTest(DojoTestCase):
    def test_each_filter_in_force_is_a_chip_that_removes_only_itself(self):
        result = chips_for({"title": "xss", "severity": "High", "page": "3", "page_size": "50", "o": "title"})
        self.assertEqual([(c["label"], c["value"]) for c in result["chips"]], [("Title contains", "xss"), ("Severity", "High")])
        self.assertEqual(result["chips"][0]["remove_url"], "/finding/open?severity=High&page_size=50&o=title")
        self.assertEqual(result["clear_url"], "/finding/open?page_size=50")

    def test_paging_sorting_and_unset_values_are_not_filters(self):
        result = chips_for({"o": "title", "page": "2", "verified": "unknown", "title": ""})
        self.assertEqual(result["chips"], [])
        self.assertEqual(result["clear_url"], "/finding/open")

    def test_values_read_as_the_person_picked_them(self):
        self.assertEqual(chips_for({"verified": "true"})["chips"][0]["value"], "Yes")
        self.assertEqual(chips_for({"verified": "false"})["chips"][0]["value"], "No")
        self.assertEqual(chips_for({"severity": ["Critical", "High"]})["chips"][0]["value"], "Critical, High")

    def test_a_range_is_one_chip(self):
        both = chips_for({"date_after": "2026-01-01", "date_before": "2026-02-01"})["chips"]
        self.assertEqual([(c["label"], c["value"]) for c in both], [("Date", "2026-01-01 to 2026-02-01")])
        self.assertEqual(both[0]["remove_url"], "/finding/open")
        self.assertEqual(chips_for({"date_after": "2026-01-01"})["chips"][0]["value"], "from 2026-01-01")
        self.assertEqual(chips_for({"date_before": "2026-02-01"})["chips"][0]["value"], "up to 2026-02-01")

    def test_long_values_are_shortened(self):
        value = chips_for({"title": "x" * 80})["chips"][0]["value"]
        self.assertEqual(len(value), 40)
        self.assertTrue(value.endswith("\u2026"))

    def test_no_form_gives_no_chips(self):
        self.assertEqual(active_filters(RequestFactory().get("/"), ""), {"chips": [], "clear_url": ""})

    def test_status_tab_keeps_filters_and_restarts_paging(self):
        request = RequestFactory().get("/finding/open", {"title": "xss", "page": "4"})
        self.assertEqual(status_tab(request, "Closed", "/finding/closed", 3, active=False),
                         {"label": "Closed", "url": "/finding/closed?title=xss", "count": 3, "active": False})


@versioned_fixtures
class ListScopePagesTest(DojoTestCase):
    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        self.client.force_login(User.objects.get(username="admin"))

    def get(self, url, data=None):
        response = self.client.get(url, data or {})
        self.assertEqual(response.status_code, 200, url)
        return response

    def tabs(self, response):
        return [(str(tab["label"]), tab["count"], tab["active"]) for tab in response.context["status_tabs"]]

    def product_with_findings(self):
        return Product.objects.filter(engagement__test__finding__isnull=False).order_by("id").first()

    def test_the_global_findings_list_has_a_status_switch_without_counts(self):
        # Counting every status over every finding on each render is a full scan on a large
        # instance, so only scoped lists count.
        response = self.get(reverse("open_findings"))
        tabs = self.tabs(response)
        self.assertEqual([label for label, _count, _active in tabs], ["Open", "Accepted", "Closed", "All"])
        self.assertEqual([active for *_rest, active in tabs], [True, False, False, False])
        self.assertEqual([count for _label, count, _active in tabs], [None, None, None, None])
        html = response.content.decode()
        self.assertIn('class="dd-status-tab active" aria-current="page"', html)
        self.assertNotIn("dd-status-count", html)

    def test_asset_findings_lists_have_a_status_switch_with_counts(self):
        product = self.product_with_findings()
        response = self.get(reverse("product_open_findings", args=(product.id,)))
        tabs = self.tabs(response)
        self.assertEqual([label for label, _count, _active in tabs], ["Open", "Accepted", "Closed", "All"])
        self.assertEqual([active for *_rest, active in tabs], [True, False, False, False])
        self.assertEqual(tabs[0][1], response.context["findings"].paginator.count)
        self.assertEqual(tabs[3][1], self.get(reverse("product_all_findings", args=(product.id,))).context["findings"].paginator.count)
        self.assertGreaterEqual(tabs[3][1], tabs[0][1])
        self.assertIn('class="dd-status-tab active" aria-current="page"', response.content.decode())

    def test_switch_counts_and_links_follow_the_filters(self):
        product = self.product_with_findings()
        response = self.get(reverse("product_open_findings", args=(product.id,)), {"severity": "Critical", "page": "2"})
        closed = response.context["status_tabs"][2]
        closed_url = reverse("product_closed_findings", args=(product.id,))
        self.assertEqual(closed["url"], closed_url + "?severity=Critical")
        self.assertEqual(closed["count"], self.get(closed_url, {"severity": "Critical"}).context["findings"].paginator.count)

    def list_count(self, url_name, params, args=()):
        return self.get(reverse(url_name, args=args), params).context["findings"].paginator.count

    def assert_tabs_match_their_lists(self, params):
        products = Product.objects.filter(engagement__test__finding__isnull=False).distinct().order_by("id")
        self.assertTrue(products)
        lists = {"Open": "product_open_findings", "Accepted": "product_accepted_findings", "Closed": "product_closed_findings", "All": "product_all_findings"}
        for product in products:
            args = (product.id,)
            tabs = self.tabs(self.get(reverse("product_open_findings", args=args), params))
            self.assertEqual(
                {label: count for label, count, _active in tabs},
                {label: self.list_count(name, params, args) for label, name in lists.items()},
                product.id,
            )

    def test_switch_counts_equal_each_status_list(self):
        finding = Finding.objects.filter(is_mitigated=True).first()
        finding.tags.add("perf-tag")
        Finding.objects.filter(active=True).first().tags.add("perf-tag")
        for params in ({}, {"severity": "High"}, {"tag": "perf"}, {"tags": "perf-tag"}):
            with self.subTest(params=params):
                self.assert_tabs_match_their_lists(params)

    def test_risk_acceptance_filters_count_the_accepted_tab_as_its_list_does(self):
        # The Open list ignores the Accepted list's own fields; its Accepted tab must not.
        self.assert_tabs_match_their_lists({"risk_acceptance__created__date": "1"})

    def test_switch_counts_with_string_matching_filters(self):
        settings = System_Settings.objects.get(no_cache=True)
        settings.filter_string_matching = True
        settings.save()
        for params in ({"severity": "High"}, {"risk_acceptance__created__date": "1"}, {"risk_acceptance__name_contains": "zzz"}):
            with self.subTest(params=params):
                self.assert_tabs_match_their_lists(params)

    def test_the_other_tabs_cost_one_aggregate(self):
        request = RequestFactory().get(reverse("open_findings"), {"severity": "High"})
        request.user = User.objects.get(username="admin")
        view = ListFindings()
        view.filter_name = "Open"
        with impersonate(request.user):
            page_filter = view.get_fully_filtered_findings(request)
            page_filter.qs.count()
            # One aggregate, plus the earliest-finding lookup the date filter makes on every use.
            with self.assertNumQueries(2):
                counts = view.count_statuses(request, page_filter, ["Accepted", "Closed", "All"])
        self.assertEqual(counts["All"], self.list_count("all_findings", {"severity": "High"}))
        self.assertGreater(counts["All"], 0)

    def test_asset_and_engagement_lists_link_within_their_scope(self):
        product = Product.objects.first()
        tabs = self.get(reverse("product_open_findings", args=(product.id,))).context["status_tabs"]
        self.assertEqual(tabs[3]["url"], reverse("product_all_findings", args=(product.id,)))
        engagement = Engagement.objects.first()
        tabs = self.get(reverse("engagement_open_findings", args=(engagement.id,))).context["status_tabs"]
        self.assertEqual(tabs[2]["url"], reverse("engagement_closed_findings", args=(engagement.id,)))

    def test_a_status_from_the_findings_menu_is_shown_selected(self):
        product = Product.objects.first()
        tabs = self.tabs(self.get(reverse("product_verified_findings", args=(product.id,))))
        self.assertEqual([label for label, *_rest in tabs], ["Open", "Verified", "Accepted", "Closed", "All"])
        self.assertTrue(tabs[1][2])

    def test_filters_show_as_chips_and_an_empty_result_offers_to_clear_them(self):
        product = Product.objects.first()
        url = reverse("product_open_findings", args=(product.id,))
        html = self.get(url, {"title": "no finding has this title"}).content.decode()
        self.assertIn('class="dd-filter-chip"', html)
        self.assertIn("No findings match these filters", html)
        self.assertIn(f'href="{url}" class="btn btn-primary btn-sm">Clear filters</a>', html)
        self.assertIn('<span class="dd-filter-count">1</span>', html)

    def test_finding_groups_have_open_closed_and_all(self):
        response = self.get(reverse("closed_finding_groups"), {"name": "zzz"})
        self.assertEqual([(str(t["label"]), t["active"]) for t in response.context["status_tabs"]], [("Open", False), ("Closed", True), ("All", False)])
        self.assertEqual(response.context["status_tabs"][0]["url"], reverse("open_finding_groups") + "?name=zzz")
        self.assertIn("No finding groups match these filters", response.content.decode())

    def test_search_results_render_without_a_switch(self):
        html = self.get(reverse("simple_search"), {"query": "xss"}).content.decode()
        self.assertNotIn("dd-status-tabs", html)
