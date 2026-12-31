"""
An empty list says why it is empty and offers the next step.

Findings lists explain each status (nothing closed yet, nothing accepted...) and offer an import
or the open findings. Endpoint and host lists say where endpoints come from, or that a filter
emptied them. Settings lists (note types, CI/CD infrastructure, engagement presets, tracked
files) explain what goes there with the add button. A metrics page whose charts are all empty
gets one notice from metrics.js instead of a server message on top of a column of empty boxes.
"""

from django import forms
from django.template.loader import render_to_string
from django.test import RequestFactory
from django.urls import reverse
from django.utils import timezone

from dojo.cicd_infrastructure.models import CICDInfrastructure
from dojo.finding.ui.views import ListFindings
from dojo.models import Engagement, Note_Type, Product, Product_Type, User
from dojo.templatetags.filter_tags import active_filters
from unittests.dojo_test_case import DojoTestCase, versioned_fixtures


class ScopedFilterForm(forms.Form):
    product = forms.CharField()
    host = forms.CharField()
    ordering = forms.CharField()


class EmptyStateSnippetTest(DojoTestCase):
    def test_two_next_steps_sit_together(self):
        html = render_to_string("dojo/snippets/empty_state.html", {
            "title": "Nothing", "action_url": "/a", "action_text": "First", "second_url": "/b", "second_text": "Second",
        })
        self.assertIn('<div class="empty-state-actions">', html)
        self.assertIn('href="/a" class="btn btn-primary btn-sm">First</a>', html)
        self.assertIn('href="/b" class="btn btn-default btn-sm">Second</a>', html)

    def test_no_next_step_renders_no_buttons(self):
        html = render_to_string("dojo/snippets/empty_state.html", {"title": "Nothing"})
        self.assertNotIn("empty-state-actions", html)

    def test_scope_parameters_are_not_chips_and_survive_clear(self):
        request = RequestFactory().get("/endpoint", {"product": "4", "host": "x", "ordering": "host"})
        result = active_filters(request, ScopedFilterForm(request.GET), "product")
        self.assertEqual([chip["label"] for chip in result["chips"]], ["Host"])
        self.assertEqual(result["chips"][0]["remove_url"], "/endpoint?product=4&ordering=host")
        self.assertEqual(result["clear_url"], "/endpoint?product=4")


class FindingsEmptyStateTest(DojoTestCase):
    def state(self, filter_name):
        request = RequestFactory().get("/")
        request.user = User(is_superuser=True)
        return ListFindings(filter_name=filter_name).get_empty_state(request, None)

    def test_each_status_says_why_it_is_empty(self):
        self.assertEqual(str(self.state("Closed")["title"]), "Nothing closed yet")
        self.assertEqual(str(self.state("Accepted")["title"]), "No accepted findings")
        self.assertEqual(str(self.state("Verified")["title"]), "No verified findings")
        self.assertEqual(str(self.state("False Positive")["title"]), "No false positives")
        # The Selenium suite waits for this exact text on the All list.
        self.assertEqual(str(self.state("All")["title"]), "No findings found.")
        for name in ("Open", "All", "Accepted", "Closed", "Verified", "Out of Scope", "False Positive", "Inactive"):
            self.assertTrue(str(self.state(name)["message"]), name)

    def test_other_statuses_point_back_to_open_findings(self):
        state = self.state("Closed")
        self.assertEqual((state["action_url"], str(state["action_text"])), (reverse("open_findings"), "View open findings"))

    def test_the_all_findings_list_points_to_the_assets(self):
        self.assertEqual(self.state("Open")["action_url"], reverse("product"))


@versioned_fixtures
class EmptyPagesTest(DojoTestCase):
    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        self.client.force_login(User.objects.get(username="admin"))
        self.product = Product.objects.create(name="Empty asset", description="nothing yet", prod_type=Product_Type.objects.first())

    def html(self, url, data=None):
        response = self.client.get(url, data or {})
        self.assertEqual(response.status_code, 200, url)
        return response.content.decode()

    def test_asset_findings_lists_offer_an_import_or_the_open_findings(self):
        html = self.html(reverse("product_open_findings", args=(self.product.id,)))
        self.assertIn("No open findings", html)
        self.assertIn(reverse("import_scan_results_prod", args=(self.product.id,)), html)
        html = self.html(reverse("product_closed_findings", args=(self.product.id,)))
        self.assertIn("Nothing closed yet", html)
        open_url = reverse("product_open_findings", args=(self.product.id,))
        self.assertIn(f'href="{open_url}" class="btn btn-primary btn-sm">View open findings', html)

    def test_engagement_findings_list_offers_the_engagement_import(self):
        engagement = Engagement.objects.create(name="Empty", product=self.product, target_start=timezone.now(), target_end=timezone.now())
        html = self.html(reverse("engagement_open_findings", args=(engagement.id,)))
        self.assertIn(reverse("import_scan_results", args=(engagement.id,)), html)

    def test_asset_endpoint_list_says_where_endpoints_come_from(self):
        html = self.html(reverse("endpoint"), {"product": self.product.id})
        self.assertIn("No endpoints yet", html)
        self.assertIn("Endpoints are added when imported scan results name a host or URL", html)
        self.assertIn(reverse("import_scan_results_prod", args=(self.product.id,)), html)
        self.assertNotIn("dd-filter-chip", html)
        self.assertIn("No hosts yet", self.html(reverse("endpoint_host"), {"product": self.product.id}))

    def test_vulnerable_endpoint_list_links_to_all_endpoints_of_the_asset(self):
        html = self.html(reverse("vulnerable_endpoints"), {"product": self.product.id})
        self.assertIn("No vulnerable endpoints", html)
        self.assertIn(f'href="{reverse("endpoint")}?product={self.product.id}"', html)

    def test_a_filtered_endpoint_list_shows_the_filter_and_clears_it(self):
        form = self.client.get(reverse("endpoint"), {"product": self.product.id}).context["filtered"].form
        field = next(name for name, f in form.fields.items()
                     if name not in {"product", "ordering", "o"} and isinstance(f, forms.CharField))
        html = self.html(reverse("endpoint"), {"product": self.product.id, field: "no such endpoint"})
        self.assertIn("No endpoints match these filters", html)
        self.assertIn('class="dd-filter-chip"', html)
        clear_url = f'{reverse("endpoint")}?product={self.product.id}'
        self.assertIn(f'href="{clear_url}" class="btn btn-primary btn-sm">Clear filters', html)

    def test_settings_lists_explain_what_goes_there(self):
        Note_Type.objects.all().delete()
        self.assertIn("No note types yet", self.html(reverse("note_type")))
        self.assertIn("No note types match these filters", self.html(reverse("note_type"), {"name": "zzz"}))
        CICDInfrastructure.objects.all().delete()
        html = self.html(reverse("cicd_infrastructure"))
        self.assertIn("No CI/CD infrastructure yet", html)
        self.assertIn(reverse("add_cicd_infrastructure"), html)
        self.assertIn("No engagement presets yet", self.html(reverse("engagement_presets", args=(self.product.id,))))

    def test_tracked_files_shows_no_empty_table(self):
        html = self.html(reverse("view_objects", args=(self.product.id,)))
        self.assertIn("No tracked files yet", html)
        self.assertIn(reverse("new_object", args=(self.product.id,)), html)
        self.assertNotIn("<th>Object Type</th>", html)

    def test_endpoint_report_shows_no_header_only_table(self):
        html = self.html(reverse("product_endpoint_report", args=(self.product.id,)))
        self.assertIn("No vulnerable endpoints", html)
        self.assertNotIn('id="open_findings"', html)

    def test_metrics_leave_the_empty_message_to_the_page(self):
        response = self.client.get(reverse("metrics_product_type"), {"date": "1"})
        self.assertEqual(response.status_code, 200)
        self.assertEqual([str(m) for m in response.context["messages"]], [])
        html = response.content.decode()
        self.assertIn('<meta name="dd-metrics-empty-title" content="Nothing to chart">', html)
        self.assertIn('<meta name="dd-metrics-empty-periods" content="Try another period:">', html)
