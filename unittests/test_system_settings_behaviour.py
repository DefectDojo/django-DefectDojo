from contextlib import contextmanager
from types import SimpleNamespace
from unittest import mock

from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import DatabaseError
from django.template import Context, Template
from django.test import override_settings
from django.utils import timezone

from dojo.engagement.ui.filters import EngagementTestFilterWithoutObjectLookups
from dojo.models import Engagement, Product, Product_Type, System_Settings, Test
from dojo.system_settings import behaviour
from dojo.system_settings.behaviour import SETTING_FIELDS, get_setting, team_name
from dojo.utils import get_setting as utils_get_setting

from .dojo_test_case import DojoTestCase, refresh_system_settings_cache


class TestBehaviourSettings(DojoTestCase):

    """A behaviour setting starts empty, takes the DD_* setting on its first read, then reads only the field."""

    def _save(self, **fields):
        row = System_Settings.objects.get(no_cache=True)
        for name, value in fields.items():
            setattr(row, name, value)
        row.save()

    def _empty(self):
        System_Settings.objects.update(**dict.fromkeys(SETTING_FIELDS.values(), None))
        refresh_system_settings_cache()

    @contextmanager
    def _deployment(self, **values):
        """Change deployment settings without the setting_changed signal, the way a restart with new DD_* values does."""
        missing = object()
        before = {name: getattr(settings, name, missing) for name in values}
        for name, value in values.items():
            setattr(settings, name, value)
        try:
            yield
        finally:
            for name, value in before.items():
                if value is missing:
                    delattr(settings, name)
                else:
                    setattr(settings, name, value)

    def test_every_field_starts_empty(self):
        row = System_Settings.objects.create()
        for field in SETTING_FIELDS.values():
            self.assertIsNone(getattr(row, field), field)

    def test_the_first_read_stores_the_setting_and_later_reads_ignore_it(self):
        self._empty()
        with self._deployment(DELETE_PREVIEW=True, MAX_ALERTS_PER_USER=999, JIRA_MAX_RETRIES=7):
            self.assertTrue(get_setting("DELETE_PREVIEW"))
            self.assertEqual(utils_get_setting("MAX_ALERTS_PER_USER"), 999)
        row = System_Settings.objects.get(no_cache=True)
        # One read stored every empty field, not only the one asked for.
        self.assertTrue(row.delete_preview)
        self.assertEqual(row.max_alerts_per_user, 999)
        self.assertEqual(row.jira_max_retries, 7)
        with self._deployment(DELETE_PREVIEW=False, MAX_ALERTS_PER_USER=1):
            self.assertTrue(get_setting("DELETE_PREVIEW"))
            self.assertEqual(get_setting("MAX_ALERTS_PER_USER"), 999)

    def test_emptying_a_field_takes_the_setting_again(self):
        with self._deployment(MAX_ALERTS_PER_USER=999):
            self._save(max_alerts_per_user=None)
            self.assertEqual(get_setting("MAX_ALERTS_PER_USER"), 999)
        self._save(max_alerts_per_user=None)
        with self._deployment(MAX_ALERTS_PER_USER=12):
            self.assertEqual(get_setting("MAX_ALERTS_PER_USER"), 12)

    def test_overriding_a_setting_in_process_stores_it(self):
        self._save(max_alerts_per_user=5)
        with override_settings(MAX_ALERTS_PER_USER=12):
            self.assertEqual(System_Settings.objects.get(no_cache=True).max_alerts_per_user, 12)
            self.assertEqual(get_setting("MAX_ALERTS_PER_USER"), 12)
        # Leaving the override changes the setting back, and that is stored too.
        self.assertEqual(System_Settings.objects.get(no_cache=True).max_alerts_per_user, settings.MAX_ALERTS_PER_USER)
        with override_settings(JIRA_EXTRA_ISSUE_TYPES="Incident"):
            self.assertEqual(System_Settings.objects.get(no_cache=True).jira_extra_issue_types, "Incident")
        self._save(max_alerts_per_user=5)
        with override_settings(SOME_OTHER_SETTING="x"):
            self.assertEqual(System_Settings.objects.get(no_cache=True).max_alerts_per_user, 5)

    def test_an_override_without_database_access_is_ignored(self):
        with mock.patch.object(System_Settings.objects, "update", side_effect=RuntimeError("no database")):
            behaviour._take_a_changed_setting_again(setting="MAX_ALERTS_PER_USER")

    def test_the_first_read_never_overwrites_a_saved_value(self):
        self._empty()
        row = System_Settings.objects.get(no_cache=True)
        self.assertIsNone(row.max_alerts_per_user)
        # Saved after this reader loaded the row, before its first read writes.
        self._save(max_alerts_per_user=5)
        with self._deployment(MAX_ALERTS_PER_USER=999):
            behaviour.seed_from_environment(row)
        self.assertEqual(System_Settings.objects.get(no_cache=True).max_alerts_per_user, 5)

    def test_an_unsaved_row_gets_the_setting_without_a_write(self):
        with self._deployment(MAX_ALERTS_PER_USER=999):
            self.assertEqual(behaviour.seed_from_environment(System_Settings())["max_alerts_per_user"], 999)
            stand_in = SimpleNamespace(max_alerts_per_user=None)
            self.assertEqual(behaviour.seed_from_environment(stand_in)["max_alerts_per_user"], 999)

    def test_a_refused_write_still_reads_the_setting(self):
        self._empty()
        with (
            self._deployment(MAX_ALERTS_PER_USER=999),
            mock.patch("dojo.models.System_Settings.objects.filter", side_effect=DatabaseError("read only")),
        ):
            self.assertEqual(behaviour.seed_from_environment(System_Settings.objects.get(no_cache=True))["max_alerts_per_user"], 999)
        self.assertIsNone(System_Settings.objects.get(no_cache=True).max_alerts_per_user)

    @override_settings(JIRA_EXTRA_ISSUE_TYPES="Incident,Task", JIRA_CONNECT_TIMEOUT=4, JIRA_READ_TIMEOUT=9)
    def test_jira_extra_types_and_timeouts_are_taken_once(self):
        self.assertIn(("Incident", "Incident"), behaviour.jira_issue_type_choices())
        self.assertEqual([value for value, _label in behaviour.jira_issue_type_choices()].count("Task"), 1)
        self.assertEqual(behaviour.jira_timeout(), (4, 9))
        self.assertEqual(System_Settings.objects.get(no_cache=True).jira_extra_issue_types, "Incident,Task")
        self._save(jira_extra_issue_types="")
        self.assertNotIn(("Incident", "Incident"), behaviour.jira_issue_type_choices())

    @override_settings(DELETE_PREVIEW=True, MAX_ALERTS_PER_USER=999)
    def test_a_saved_field_wins_over_the_setting(self):
        self._save(delete_preview=False, max_alerts_per_user=5)
        self.assertFalse(get_setting("DELETE_PREVIEW"))
        self.assertEqual(get_setting("MAX_ALERTS_PER_USER"), 5)
        self.assertFalse(utils_get_setting("DELETE_PREVIEW"))

    def test_a_setting_outside_the_family_is_the_django_setting(self):
        with override_settings(SOME_OTHER_SETTING="x"):
            self.assertEqual(get_setting("SOME_OTHER_SETTING"), "x")

    def test_finding_groups_reads_only_the_field(self):
        self._save(enable_finding_groups=False)
        with override_settings(FEATURE_FINDING_GROUPS=True):
            self.assertFalse(get_setting("FEATURE_FINDING_GROUPS"))

    @override_settings(TEAM_NAME="Env Team")
    def test_team_name_prefers_the_field(self):
        self._save(team_name="")
        self.assertEqual(team_name(), "Env Team")
        self._save(team_name="Saved Team")
        self.assertEqual(team_name(), "Saved Team")

    @override_settings(DISABLE_FINDING_MERGE=False)
    def test_setting_enabled_filter_reads_the_field(self):
        template = Template("{% load display_tags %}{% if 'DISABLE_FINDING_MERGE'|setting_enabled %}off{% else %}on{% endif %}")
        self.assertEqual(template.render(Context({})), "on")
        self._save(disable_finding_merge=True)
        self.assertEqual(template.render(Context({})), "off")

    def test_validators_refuse_malformed_values(self):
        cases = [
            (behaviour.validate_notifications_system_level_trump, "scan_added"),
            (behaviour.validate_retention_period, 0),
        ]
        for validator, value in cases:
            with self.subTest(validator=validator.__name__, value=value), self.assertRaises(ValidationError):
                validator(value)

    def test_validators_accept_well_formed_and_empty_values(self):
        behaviour.validate_notifications_system_level_trump(["scan_added"])
        behaviour.validate_retention_period(-1)
        behaviour.validate_retention_period(3)
        for validator in (behaviour.validate_notifications_system_level_trump, behaviour.validate_retention_period):
            validator(None)

    @override_settings(MAX_ALERTS_PER_USER=999)
    def test_pinned_settings_resolve_each_name_once(self):
        with behaviour.pinned_settings():
            self.assertEqual(get_setting("MAX_ALERTS_PER_USER"), 999)
            self._save(max_alerts_per_user=5)
            # Pinned for the batch: the value read first holds until the block ends.
            self.assertEqual(get_setting("MAX_ALERTS_PER_USER"), 999)
            with behaviour.pinned_settings():
                self.assertEqual(get_setting("MAX_ALERTS_PER_USER"), 999)
        self.assertEqual(get_setting("MAX_ALERTS_PER_USER"), 5)


class TestEngagementTestFilterFollowsImportHistory(DojoTestCase):

    """The Reimported Version filter is offered only where the instance tracks import history, per request."""

    def setUp(self):
        product = Product.objects.create(name="Filter Product", description="x", prod_type=Product_Type.objects.create(name="Filter Type"))
        self.engagement = Engagement.objects.create(name="Filter Engagement", product=product, target_start=timezone.now(), target_end=timezone.now())

    def _filters(self):
        return EngagementTestFilterWithoutObjectLookups(
            {}, queryset=Test.objects.filter(engagement=self.engagement), engagement=self.engagement,
        ).filters

    def test_the_filter_follows_the_saved_setting(self):
        row = System_Settings.objects.get(no_cache=True)
        row.track_import_history = True
        row.save()
        self.assertIn("test_import__version", self._filters())
        row.track_import_history = False
        row.save()
        self.assertNotIn("test_import__version", self._filters())
        # The class keeps its declaration: the next instance that tracks history gets the filter back.
        row.track_import_history = True
        row.save()
        self.assertIn("test_import__version", self._filters())
