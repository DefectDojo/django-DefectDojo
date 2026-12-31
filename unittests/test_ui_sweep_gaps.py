"""Gaps a page-by-page sweep found after the UI audit themes: timestamps in history and empty states."""
import datetime

from django.test import override_settings
from django.urls import reverse
from django.utils import timezone

from dojo.github.models import GITHUB_Conf
from dojo.jira.models import JIRA_Instance, JIRA_Project
from dojo.models import User
from dojo.templatetags.display_tags import history_value
from unittests.dojo_test_case import DojoTestCase, versioned_fixtures


class HistoryValueTest(DojoTestCase):

    @override_settings(TIME_ZONE="UTC", USE_TZ=True)
    def test_timestamps_read_as_dates(self):
        with timezone.override(datetime.UTC):
            self.assertEqual("Dec. 18, 2026, 9:24 p.m.", history_value("2026-12-18T21:24:49.03985+00:00"))
            self.assertEqual("Dec. 18, 2026, 9:24 p.m.", history_value("2026-12-18 21:24:49+00:00"))
        self.assertEqual("Dec. 18, 2026", history_value("2026-12-18"))

    def test_other_values_are_left_alone(self):
        for value in ("Critical", "2026", "12-18-2026", "2026-12-18 and more", "", None, 7):
            self.assertEqual(value, history_value(value))


@versioned_fixtures
class EmptyStateTest(DojoTestCase):
    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        self.client.force_login(User.objects.get(username="admin"))

    def test_integration_lists_say_what_to_do_when_empty(self):
        JIRA_Project.objects.all().delete()
        JIRA_Instance.objects.all().delete()
        GITHUB_Conf.objects.all().delete()
        jira = self.client.get(reverse("jira")).content.decode()
        self.assertIn("No Jira instances yet.", jira)
        self.assertIn('class="empty-state"', jira)
        self.assertIn(f'href="{reverse("add_jira")}"', jira)
        github = self.client.get(reverse("github")).content.decode()
        self.assertIn("No GitHub configurations yet.", github)
        self.assertIn('class="empty-state"', github)
