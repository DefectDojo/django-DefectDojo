"""
The findings tables and detail pages show the data that is there.

Findings lists carry what the page needs to hide columns that are empty on
every row (a Known Exploited column that says "No" counts as empty) and show
the reporter's username, with the full name as its tooltip. Search results get
the same table tools, without a second search box. Detail pages mark unset
values so they can be folded away, and an asset's contacts read "Not set"
rather than "Unknown".
"""

import re

from django.urls import reverse

from dojo.models import Finding, Product, System_Settings, User
from dojo.templatetags.display_tags import notspecified
from unittests.dojo_test_case import DojoTestCase, versioned_fixtures


@versioned_fixtures
class FindingsDensityTest(DojoTestCase):
    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        self.admin = User.objects.get(username="admin")
        self.client.force_login(self.admin)
        settings = System_Settings.objects.get(no_cache=True)
        settings.enable_ui_table_based_searching = True
        settings.save()

    def test_unset_values_are_marked_for_folding(self):
        self.assertEqual("Linux", notspecified("Linux"))
        marker = notspecified("")
        self.assertIn('class="text-muted dd-unset"', marker)
        self.assertIn("Not set", marker)

    def test_asset_contacts_read_not_set_instead_of_unknown(self):
        product = Product.objects.get(id=1)
        product.team_manager = None
        product.product_manager = None
        product.technical_contact = None
        product.save()

        response = self.client.get(reverse("view_product", args=(product.id,)))

        self.assertEqual(response.status_code, 200)
        contacts = response.content.decode().split("Contacts", 1)[1]
        self.assertNotIn("Unknown", contacts)
        self.assertGreaterEqual(contacts.count("dd-unset"), 3)
        # The fold's text comes from the page, so it is translated.
        self.assertContains(response, 'data-dd-unset-show="Show {count} fields that are not set"')

    def test_findings_list_marks_constant_columns_and_shows_the_username(self):
        finding = Finding.objects.filter(active=True, reporter__isnull=False).first()
        reporter = finding.reporter
        reporter.first_name, reporter.last_name = "Ada", "Lovelace"
        reporter.save()

        response = self.client.get(reverse("open_findings"))

        self.assertEqual(response.status_code, 200)
        page = response.content.decode()
        self.assertEqual(2, page.count('data-dd-blank="No"'))
        # The cell shows the username; the full name ("Ada Lovelace (admin)") is its tooltip.
        self.assertRegex(page, rf'title="Ada Lovelace \({re.escape(reporter.username)}\)">\s*{re.escape(reporter.username)}\s*</td>')
        self.assertNotRegex(page, r">\s*Ada Lovelace \(admin\)\s*</td>")

    def test_search_results_get_table_tools_without_a_second_search_box(self):
        response = self.client.get(reverse("simple_search") + "?query=finding")

        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.context["enable_table_filtering"])
        self.assertContains(response, "dom: 'Brtip'")
        self.assertNotContains(response, "dom: 'Bfrtip'")

    def test_findings_list_keeps_its_page_filter(self):
        response = self.client.get(reverse("open_findings"))

        self.assertContains(response, "dom: 'Bfrtip'")
