"""
Where the app had several near-identical pages, each now has a switch that moves between them.

The asset's engagements are one table (All, In Progress, Queued, Closed) instead of three
stacked cards that each repeated their filters and paging. The engagement lists switch
between one list and the list grouped by asset, and between Active and All. The eight
endpoint and host lists switch between Endpoints and Hosts and between All and Vulnerable,
keeping the asset. The new engagement form switches between Interactive and CI/CD.
"""

from django.test import RequestFactory
from django.urls import reverse
from django.utils import timezone

from dojo.models import Engagement, Product, Product_Type, User
from dojo.utils import endpoint_list_tabs
from unittests.dojo_test_case import DojoTestCase, versioned_fixtures


class EndpointListTabsTest(DojoTestCase):
    def test_each_combination_links_to_its_view_and_keeps_the_asset(self):
        request = RequestFactory().get("/endpoint/host", {"product": "4", "page": "2"})
        views, statuses = endpoint_list_tabs(request, host_view=True, vulnerable=False)
        self.assertEqual([(t["label"], t["active"]) for t in views], [("Endpoints", False), ("Hosts", True)])
        self.assertEqual([(t["label"], t["active"]) for t in statuses], [("All", True), ("Vulnerable", False)])
        self.assertEqual(views[0]["url"], reverse("endpoint") + "?product=4")
        self.assertEqual(statuses[1]["url"], reverse("vulnerable_endpoint_hosts") + "?product=4")
        self.assertIsNone(views[0]["count"])


@versioned_fixtures
class OnePageTest(DojoTestCase):
    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        self.client.force_login(User.objects.get(username="admin"))
        self.product = Product.objects.create(name="Switch asset", description="x", prod_type=Product_Type.objects.first())
        now = timezone.now()
        self.running = Engagement.objects.create(name="Running review", product=self.product, status="In Progress", active=True, target_start=now, target_end=now)
        self.done = Engagement.objects.create(name="Finished review", product=self.product, status="Completed", active=False, target_start=now, target_end=now)

    def html(self, url, data=None):
        response = self.client.get(url, data or {})
        self.assertEqual(response.status_code, 200, url)
        return response.content.decode()

    def test_asset_engagements_are_one_list_that_starts_with_all(self):
        url = reverse("view_engagements", args=(self.product.id,))
        html = self.html(url)
        self.assertIn("Running review", html)
        self.assertIn("Finished review", html)
        self.assertEqual(html.count('id="engagements"'), 1)
        self.assertNotIn("Paused Engagements", html)
        self.assertIn(f'href="{url}?state=closed" class="dd-status-tab">Closed <span class="dd-status-count">1</span>', html)

    def test_asset_engagements_narrow_by_state(self):
        url = reverse("view_engagements", args=(self.product.id,))
        html = self.html(url, {"state": "closed"})
        self.assertIn("Finished review", html)
        self.assertNotIn("Running review", html)
        html = self.html(url, {"state": "active"})
        self.assertIn("Running review", html)
        self.assertNotIn("Finished review", html)
        self.assertIn("No engagements waiting to start or paused.", self.html(url, {"state": "queued"}))
        self.assertIn("Finished review", self.html(url, {"state": "nonsense"}))

    def test_asset_engagements_say_when_filters_empty_the_list(self):
        url = reverse("view_engagements", args=(self.product.id,))
        html = self.html(url, {"state": "closed", "name": "no such engagement"})
        self.assertIn("No engagements match these filters.", html)
        self.assertIn(f'href="{url}?state=closed">Clear filters', html)

    def test_engagement_lists_switch_layout_and_status(self):
        html = self.html(reverse("active_engagements"))
        self.assertIn(f'href="{reverse("engagements_all")}" class="dd-status-tab">By ', html)
        self.assertIn(f'href="{reverse("all_engagements")}" class="dd-status-tab">All <span class="dd-status-count">', html)
        html = self.html(reverse("engagements_all"))
        self.assertIn(f'href="{reverse("all_engagements")}" class="dd-status-tab">List</a>', html)
        self.assertNotIn("dd-status-count", html)

    def test_endpoint_lists_switch_between_their_views(self):
        html = self.html(reverse("vulnerable_endpoints"), {"product": self.product.id})
        self.assertIn(f'href="{reverse("vulnerable_endpoint_hosts")}?product={self.product.id}" class="dd-status-tab">Hosts</a>', html)
        self.assertIn(f'href="{reverse("endpoint")}?product={self.product.id}" class="dd-status-tab">All</a>', html)

    def test_new_engagement_form_switches_between_interactive_and_cicd(self):
        cicd_url = reverse("new_eng_for_prod_cicd", args=(self.product.id,))
        html = self.html(reverse("new_eng_for_prod", args=(self.product.id,)))
        self.assertIn(f'href="{cicd_url}" class="dd-status-tab">CI/CD</a>', html)
        self.assertIn("Planned testing", html)
        html = self.html(cicd_url)
        self.assertIn('class="dd-status-tab active" aria-current="page">CI/CD</a>', html)
        self.assertIn("Results from a build pipeline", html)
        self.assertNotIn("dd-eng-type", self.html(reverse("edit_engagement", args=(self.running.id,))))
