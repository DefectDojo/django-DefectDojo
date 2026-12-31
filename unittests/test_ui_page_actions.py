"""
A page's main action is a labelled button in its heading, not the only item in an "Actions" menu.

List pages show their Add action as a primary button. The test and engagement pages show Edit,
Re-Upload and Import as buttons, and keep the rest in a "More" menu with Delete last.
"""

import re

from django.urls import reverse

from dojo.models import Engagement, Test, User
from unittests.dojo_test_case import DojoTestCase, versioned_fixtures


def button_links(html, css_class):
    """Hrefs of the <a> elements whose class list is exactly "btn <css_class>"."""
    return re.findall(r'<a class="btn ' + css_class + r'"[^>]*href="([^"]+)"', html)


def dropdown_menus(html):
    return re.findall(r'<ul class="dropdown-menu[^"]*"[^>]*>(.*?)</ul>', html, re.DOTALL)


@versioned_fixtures
class PageMainActionTest(DojoTestCase):
    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        self.client.force_login(User.objects.get(username="admin"))

    def page(self, url):
        response = self.client.get(url)
        self.assertEqual(response.status_code, 200, url)
        return response.content.decode()

    def test_list_pages_show_add_as_a_primary_button(self):
        for list_name, add_name in [
            ("note_type", "add_note_type"),
            ("dev_env", "add_dev_env"),
            ("test_type", "add_test_type"),
            ("regulations", "new_regulation"),
            ("sla_config", "new_sla_config"),
            ("jira", "add_jira"),
            ("cicd_infrastructure", "add_cicd_infrastructure"),
            ("product", "new_product"),
            ("product_type", "add_product_type"),
            ("users", "add_user"),
        ]:
            with self.subTest(page=list_name):
                html = self.page(reverse(list_name))
                add_url = reverse(add_name)
                self.assertIn(add_url, button_links(html, "btn-primary"))
                for menu in dropdown_menus(html):
                    self.assertNotIn(f'href="{add_url}"', menu)

    def test_asset_list_shows_findings_report_beside_add(self):
        html = self.page(reverse("product"))
        self.assertIn(reverse("product_findings_report"), button_links(html, "btn-default"))

    def test_test_page_shows_edit_and_re_upload_buttons(self):
        test = Test.objects.get(id=3)
        html = self.page(reverse("view_test", args=(test.id,)))
        self.assertIn(reverse("edit_test", args=(test.id,)), button_links(html, "btn-default"))
        self.assertIn(reverse("re_import_scan_results", args=(test.id,)), button_links(html, "btn-primary"))
        more = html[html.index('id="test-pulldown"'):]
        menu = dropdown_menus(more)[0]
        self.assertNotIn(reverse("edit_test", args=(test.id,)), menu)
        # Delete is the last item, behind a divider.
        self.assertLess(menu.rindex('class="divider"'), menu.index(reverse("delete_test", args=(test.id,))))

    def test_engagement_page_shows_edit_close_and_import_buttons(self):
        eng = Engagement.objects.filter(active=True).first()
        html = self.page(reverse("view_engagement", args=(eng.id,)))
        self.assertIn(reverse("edit_engagement", args=(eng.id,)), button_links(html, "btn-default"))
        self.assertIn(reverse("import_scan_results", args=(eng.id,)), button_links(html, "btn-primary"))
        self.assertIn(f'action="{reverse("close_engagement", args=(eng.id,))}"', html)
        self.assertIn("Close Engagement", html)

    def test_user_page_shows_edit_as_a_button(self):
        user = User.objects.get(username="admin")
        html = self.page(reverse("view_user", args=(user.id,)))
        self.assertIn(reverse("edit_user", args=(user.id,)), button_links(html, "btn-default"))
