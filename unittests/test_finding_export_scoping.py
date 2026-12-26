import csv
import html
import io
import re

from django.test import override_settings
from django.test.utils import override_script_prefix
from django.urls import reverse
from openpyxl import load_workbook

from dojo.models import Dojo_User, Finding, Finding_Group, Test
from unittests.dojo_test_case import DojoTestCase, versioned_fixtures


# The export menu of a findings page sends the address of that page to the export view, which has to list the
# findings of the page and nothing else. The tests follow the links a page renders instead of building them.
@override_settings(SECURE_SSL_REDIRECT=False, WATSON_SEARCH_ENABLED=True)
@versioned_fixtures
class TestFindingExportScoping(DojoTestCase):

    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        super().setUp()
        self.admin = Dojo_User.objects.get(username="admin")
        self.client.force_login(self.admin)
        self.group = Finding_Group.objects.create(name="export group", test=Test.objects.get(id=3), creator=self.admin)
        self.group.findings.set([2, 3])

    def _export_links(self, page):
        response = self.client.get(page)
        self.assertEqual(response.status_code, 200)
        links = re.findall(r'href="(/reports/(?:quick|csv_export|excel_export)\?url=[^"]*)"', response.content.decode())
        return [html.unescape(link) for link in links]

    def _csv_ids(self, url):
        response = self.client.get(url)
        self.assertEqual(response.status_code, 200)
        return {int(row["id"]) for row in csv.DictReader(io.StringIO(response.content.decode()))}

    def test_finding_group_exports_only_its_findings(self):
        quick, csv_export, excel_export = self._export_links(reverse("view_finding_group", args=(self.group.id,)))

        self.assertEqual(self._csv_ids(csv_export), {2, 3})

        rows = load_workbook(io.BytesIO(self.client.get(excel_export).content)).active.iter_rows(values_only=True)
        id_column = next(rows).index("id")
        self.assertEqual({row[id_column] for row in rows}, {2, 3})

        report = self.client.get(quick)
        self.assertEqual({finding.id for finding in report.context["findings"]}, {2, 3})

    def test_finding_group_export_keeps_the_page_filter(self):
        page = reverse("view_finding_group", args=(self.group.id,)) + "?active=true&o=title"
        self.assertEqual(self._csv_ids(self._export_links(page)[1]), {2})

    def test_finding_group_export_requires_access_to_the_group(self):
        self.client.force_login(Dojo_User.objects.create(username="export-outsider", is_active=True))
        for view in ("quick_report", "csv_export", "excel_export"):
            with self.subTest(view=view):
                response = self.client.get(f"{reverse(view)}?url=/finding_group/{self.group.id}")
                # custom_unauthorized_view answers a denied permission with status 400
                self.assertEqual(response.status_code, 400)

    def test_pages_the_export_cannot_scope_are_refused(self):
        for view in ("quick_report", "csv_export", "excel_export"):
            for page in ("/simple_search?query=finding", "/simple_search", "/dashboard", "/finding_group/open", "/product/abc"):
                with self.subTest(view=view, page=page):
                    self.assertEqual(self.client.get(f"{reverse(view)}?url={page}").status_code, 404)

    def test_simple_search_does_not_offer_the_export(self):
        page = reverse("simple_search") + "?query=id:2"
        self.assertEqual(self._export_links(page), [])
        self.assertContains(self.client.get(page), 'id="show-filters"')

    def test_other_finding_pages_export_their_own_findings(self):
        findings = Finding.objects.all()
        for page, expected in (
            (reverse("all_findings"), findings),
            (reverse("product_all_findings", args=(1,)), findings.filter(test__engagement__product=1)),
            (reverse("engagement_all_findings", args=(1,)), findings.filter(test__engagement=1)),
            (reverse("view_test", args=(3,)), findings.filter(test=3)),
        ):
            with self.subTest(page=page):
                ids = set(expected.values_list("id", flat=True))
                self.assertTrue(ids)
                self.assertEqual(self._csv_ids(self._export_links(page)[1]), ids)

    def test_export_below_a_url_prefix(self):
        csv_export = reverse("csv_export")
        for page, expected in (
            ("/dojo/finding", Finding.objects.all()),
            ("/dojo/product/1/finding/all", Finding.objects.filter(test__engagement__product=1)),
            (f"/dojo/finding_group/{self.group.id}", self.group.findings.all()),
        ):
            with self.subTest(page=page), override_script_prefix("/dojo/"):
                self.assertEqual(self._csv_ids(f"{csv_export}?url={page}"), set(expected.values_list("id", flat=True)))
