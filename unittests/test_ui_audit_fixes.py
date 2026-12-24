"""
Fixes for bugs found by a page-by-page audit of the UI.

Each test covers one page that returned an error or showed something wrong:
the engagement exports, the asset Findings Report, the questions filter, the
breadcrumbs of Add Asset and System settings, and the asset metrics page when
the chosen period holds no findings.
"""

import csv
import io
from datetime import date

from django.urls import reverse
from openpyxl import load_workbook

from dojo.models import Engagement, Finding, Finding_Template, Test, User
from dojo.survey.ui.filters import QuestionFilter
from unittests.dojo_test_case import DojoTestCase, versioned_fixtures


@versioned_fixtures
class UiAuditFixesTest(DojoTestCase):
    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        self.admin = User.objects.get(username="admin")
        self.client.force_login(self.admin)

    def crumbs(self):
        return self.client.session["dojo_breadcrumbs"]

    def test_engagement_csv_export_skips_managers_and_missing_relations(self):
        # Engagement 1 has no Jira project: reading that relation raises, and the
        # model's managers raise when read through an instance.
        self.assertFalse(hasattr(Engagement.objects.get(id=1), "jira_project"))

        response = self.client.get(reverse("engagement_csv_export") + "?url=/engagement/all")

        self.assertEqual(response.status_code, 200)
        rows = list(csv.reader(io.StringIO(response.content.decode())))
        header = rows[0]
        self.assertIn("name", header)
        self.assertEqual("tests", header[-1])
        self.assertNotIn("objects", header)
        self.assertNotIn("unfiltered", header)
        self.assertGreater(len(rows), 1)
        self.assertTrue(all(len(row) == len(header) for row in rows[1:]))

    def test_engagement_excel_export_skips_managers_and_missing_relations(self):
        response = self.client.get(reverse("engagement_excel_export") + "?url=/engagement/all")

        self.assertEqual(response.status_code, 200)
        sheet = load_workbook(io.BytesIO(response.content)).active
        header = [cell.value for cell in sheet[1]]
        self.assertIn("name", header)
        self.assertEqual("tests", header[-1])
        self.assertNotIn("unfiltered", header)
        self.assertGreater(sheet.max_row, 1)

    def test_asset_findings_report_accepts_the_finding_queryset(self):
        # The findings queryset's class is TagulousCastTaggedBaseQuerySet, which the
        # report used to reject by class name.
        response = self.client.get(reverse("product_findings_report"))

        self.assertEqual(response.status_code, 200)

    def test_question_type_filter_is_labelled(self):
        form = QuestionFilter({}).form

        self.assertEqual("Type", str(form.fields["type"].label))

    def test_questions_list_names_the_question_type(self):
        response = self.client.get(reverse("questions"))

        self.assertEqual(response.status_code, 200)
        self.assertNotContains(response, "[invalid name]")
        self.assertNotContains(response, "Defect Dojo |")

    def test_add_asset_breadcrumb_follows_the_hierarchy_not_history(self):
        self.client.get(reverse("alerts"))
        self.client.get(reverse("notifications"))

        response = self.client.get(reverse("new_product"))

        self.assertEqual(response.status_code, 200)
        crumbs = self.crumbs()
        self.assertEqual(3, len(crumbs))
        self.assertEqual(reverse("product"), crumbs[1]["url"])

    def test_system_settings_breadcrumb_is_top_level(self):
        self.client.get(reverse("questions"))

        response = self.client.get(reverse("system_settings"))

        self.assertEqual(response.status_code, 200)
        self.assertEqual(2, len(self.crumbs()))

    def test_asset_metrics_reports_the_empty_period_not_today(self):
        # Every finding of product 2 lies outside the default period (past 30 days).
        Finding.objects.filter(test__engagement__product_id=2).update(date=date(2020, 1, 1))

        response = self.client.get(reverse("view_product_metrics", args=(2,)))

        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.context["period_empty"])
        self.assertLess(response.context["start_date"].date(), date.today())
        self.assertContains(response, "dd-period-empty")

    def test_template_titles_stay_escaped_in_the_popover_title(self):
        # index.js reads this title back to build the popover heading. It parses it inertly,
        # and the attribute itself must stay escaped so the markup is never live in the page.
        payload = "<img src=x onerror=alert(1)>"
        Finding_Template.objects.create(title=payload, severity="Low", description="desc")
        test = Test.objects.first()

        response = self.client.get(reverse("search", args=(test.id,)))

        self.assertEqual(response.status_code, 200)
        html = response.content.decode()
        self.assertIn('title="&lt;img src=x onerror=alert(1)&gt;"', html)
        self.assertNotIn(payload, html)
