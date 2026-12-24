"""
One date format, one name for each thing, one list layout (UI audit theme 8).

Asset and organization events take their name from the relabel, alert sentences no longer name
the entity type, the questionnaire lists use the card toolbar every other list uses, and the
templates no longer pick their own date formats.
"""
import re
from pathlib import Path

from django.conf import settings
from django.urls import reverse

from dojo.labels import get_labels
from dojo.models import Engagement, User
from dojo.notifications.helper import AlertNotificationManger
from dojo.notifications.models import Alerts
from dojo.notifications.ui.forms import NotificationsForm
from unittests.dojo_test_case import DojoTestCase, versioned_fixtures

labels = get_labels()


@versioned_fixtures
class OneNameTest(DojoTestCase):
    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        self.admin = User.objects.get(username="admin")
        self.client.force_login(self.admin)

    def alert(self, event, **kwargs):
        Alerts.objects.all().delete()
        AlertNotificationManger().send_alert_notification(event, user=self.admin, url="/", **kwargs)
        return Alerts.objects.get()

    def test_asset_and_organization_events_take_their_name_from_the_relabel(self):
        added = self.alert("product_added", title="Demo")
        self.assertEqual(str(labels.ASSET_ADDED_EVENT_LABEL).title(), added.source)
        self.assertEqual(labels.ASSET_NOTIFICATION_WITH_NAME_CREATED_MESSAGE % {"name": "Demo"}, added.description)
        self.assertEqual(str(labels.ASSET_DELETED_EVENT_LABEL).title(), self.alert("product_deleted", title="Demo").source)
        org = self.alert("product_type_added", title="Unit")
        self.assertEqual(str(labels.ORG_ADDED_EVENT_LABEL).title(), org.source)
        self.assertEqual(labels.ORG_NOTIFICATION_WITH_NAME_CREATED_MESSAGE % {"name": "Unit"}, org.description)
        self.assertEqual(str(labels.ORG_DELETED_EVENT_LABEL).title(), self.alert("product_type_deleted", title="Unit").source)
        # Other events keep their field's name.
        self.assertEqual("Engagement Added", self.alert("engagement_added", title="E", engagement=Engagement.objects.first()).source)

    def test_alert_sentences_do_not_name_the_entity_type(self):
        eng = Engagement.objects.first()
        for event in ("engagement_added", "engagement_closed"):
            description = self.alert(event, title="E", engagement=eng).description
            self.assertIn(str(eng.product), description)
            self.assertNotIn("product", description.lower().replace(str(eng.product).lower(), ""))

    def test_notification_settings_name_events_like_the_rest_of_the_ui(self):
        form = NotificationsForm()
        self.assertEqual(labels.ASSET_ADDED_EVENT_LABEL, form.fields["product_added"].label)
        self.assertEqual(labels.ORG_ADDED_EVENT_LABEL, form.fields["product_type_added"].label)
        page = self.client.get(reverse("notifications")).content.decode()
        self.assertIn(str(labels.ASSET_ADDED_EVENT_LABEL), page)

    def test_endpoint_report_names_the_asset_from_the_relabel(self):
        page = self.client.get(reverse("product_endpoint_report", args=(2,))).content.decode()
        self.assertIn("Endpoint report", page)
        self.assertNotIn("Product Endpoint Report", page)
        # The column only renders with endpoint rows, which the fixture has none of: read the template.
        template = (Path(settings.DOJO_ROOT) / "templates/dojo/request_endpoint_report.html").read_text(encoding="utf-8")
        self.assertIn("{{ labels.ASSET_WITH_OPEN_FINDINGS_LABEL }}", template)
        self.assertNotIn("Open Products", template)

    def check_toolbar_list(self, url, new_url, new_label, field, empty_text):
        page = self.client.get(url).content.decode()
        self.assertIn('id="show-filters"', page)
        self.assertIn(f'href="{new_url}"', page)
        self.assertIn(new_label, page)
        self.assertNotIn("panel panel-default filters", page)
        self.assertNotIn("[Clear Filters]", page)
        filtered = self.client.get(url, {field: "zzz-no-match"}).content.decode()
        self.assertIn(empty_text, filtered)
        self.assertIn('class="dd-filter-count"', filtered)

    def test_questionnaire_lists_use_the_card_toolbar(self):
        self.check_toolbar_list(reverse("questionnaire"), reverse("create_questionnaire"), "New Questionnaire", "name", "No questionnaires match these filters.")
        self.check_toolbar_list(reverse("questions"), reverse("create_question"), "New Question", "text", "No questions match these filters.")


class OneDateFormatTest(DojoTestCase):

    def test_templates_do_not_pick_their_own_display_date_formats(self):
        # These rendered the same date four ways ("12-18-2026", "Dec. 18, 2026", "Fri., Dec. 18, 2026", "12-2026").
        retired = re.compile(r'\|date:"(D\., M\. d, Y|M\. d, Y|F d, Y|m-d-Y|m-Y|M-Y)"')
        root = Path(settings.DOJO_ROOT) / "templates"
        offenders = [str(p.relative_to(root)) for p in root.rglob("*.html") if retired.search(p.read_text(encoding="utf-8"))]
        self.assertEqual([], offenders)
