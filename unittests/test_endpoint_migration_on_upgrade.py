import importlib
import io
import os
from unittest.mock import patch

from django.apps import apps
from django.conf import settings
from django.contrib.auth.models import AnonymousUser
from django.core.management import call_command
from django.test import RequestFactory, SimpleTestCase, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from dojo.context_processors import globalize_vars
from dojo.location import endpoint_migration
from dojo.location.models import EndpointMigrationState
from dojo.management.commands.complete_initialization import Command as InitializeCommand
from dojo.models import Dojo_User, Endpoint, Engagement, Product, Product_Type
from dojo.url.models import URL

# The checks behind the notice, with no plugin's check registered in their place.
DEFAULT_CHECK = {"fn": None}


class LocationsSettingTest(SimpleTestCase):

    def test_locations_is_always_on(self):
        self.assertTrue(settings.V3_FEATURE_LOCATIONS)

    def test_an_ignored_false_is_warned_about_once(self):
        stderr = io.StringIO()
        with override_settings(V3_FEATURE_LOCATIONS_IGNORED_OFF=True):
            self.assertTrue(endpoint_migration.warn_if_locations_setting_ignored(stderr))
        warning = stderr.getvalue()
        self.assertEqual(warning.count("WARNING"), 1)
        self.assertIn("DD_V3_FEATURE_LOCATIONS=False is ignored", warning)
        self.assertIn("migrate_endpoints_to_locations", warning)

    def test_no_warning_without_the_setting(self):
        stderr = io.StringIO()
        with override_settings(V3_FEATURE_LOCATIONS_IGNORED_OFF=False):
            self.assertFalse(endpoint_migration.warn_if_locations_setting_ignored(stderr))
        self.assertEqual(stderr.getvalue(), "")


class InitializerRunsTheUpgradeStepsTest(SimpleTestCase):

    def _handle(self, *, initialize="true", admin_exists=True):
        order = []
        command = InitializeCommand(stdout=io.StringIO(), stderr=io.StringIO())
        with (
            patch.dict(os.environ, {"DD_INITIALIZE": initialize}),
            patch.object(InitializeCommand, "warn_on_ignored_locations_setting", side_effect=lambda: order.append("warn")),
            patch.object(InitializeCommand, "check_enable_auditlog_consistency"),
            patch.object(InitializeCommand, "warn_on_missing_migrations"),
            patch.object(InitializeCommand, "load_schema_snapshot"),
            patch(
                "dojo.management.commands.complete_initialization.call_command",
                side_effect=lambda name, *_args, **_kwargs: order.append(name),
            ),
            patch("dojo.management.commands.complete_initialization.configure_pghistory_triggers"),
            patch.object(InitializeCommand, "admin_user_exists", return_value=admin_exists),
            patch.object(InitializeCommand, "ensure_admin_secrets"),
            patch.object(InitializeCommand, "first_boot_setup", side_effect=lambda: order.append("first_boot")),
            patch.object(InitializeCommand, "migrate_endpoints_on_upgrade", side_effect=lambda: order.append("endpoints")),
        ):
            command.handle()
        return order

    def test_an_upgrade_migrates_the_endpoints_last(self):
        order = self._handle()
        self.assertEqual(order[0], "warn")
        self.assertEqual(order[-1], "endpoints")
        self.assertLess(order.index("migrate"), order.index("endpoints"))
        self.assertEqual(order.count("endpoints"), 1)

    def test_a_first_boot_migrates_the_endpoints_too(self):
        order = self._handle(admin_exists=False)
        self.assertLess(order.index("first_boot"), order.index("endpoints"))
        self.assertEqual(order[-1], "endpoints")

    def test_without_initializing_it_only_warns(self):
        self.assertEqual(self._handle(initialize="false"), ["warn"])

    def test_the_steps_call_the_upgrade_functions(self):
        command = InitializeCommand(stdout=io.StringIO(), stderr=io.StringIO())
        with (
            patch("dojo.management.commands.complete_initialization.warn_if_locations_setting_ignored") as warn,
            patch("dojo.management.commands.complete_initialization.migrate_endpoints_on_upgrade") as migrate,
        ):
            command.warn_on_ignored_locations_setting()
            command.migrate_endpoints_on_upgrade()
        warn.assert_called_once_with(command.stderr)
        migrate.assert_called_once_with(command.stdout)


@patch.dict(endpoint_migration._PENDING_CHECK, DEFAULT_CHECK)
class EndpointMigrationOnUpgradeTest(TestCase):

    def setUp(self):
        product_type = Product_Type.objects.create(name="Upgrade product type")
        self.product = Product.objects.create(name="Upgrade product", description="Test", prod_type=product_type)

    def _endpoint(self, host):
        with Endpoint.allow_endpoint_init():
            return Endpoint.objects.create(protocol="https", host=host, product=self.product)

    def _upgrade(self):
        stdout = io.StringIO()
        outcome = endpoint_migration.migrate_endpoints_on_upgrade(stdout)
        return outcome, stdout.getvalue()

    def _migrated_hosts(self):
        return set(URL.objects.values_list("host", flat=True))

    def test_an_instance_without_endpoints_does_nothing(self):
        with patch("dojo.location.endpoint_migration.call_command") as command:
            outcome, out = self._upgrade()
        self.assertEqual(outcome, endpoint_migration.NOTHING_TO_DO)
        command.assert_not_called()
        self.assertIn("already migrated", out)
        self.assertFalse(endpoint_migration.endpoints_pending_migration())

    def test_endpoints_are_migrated_once(self):
        first = self._endpoint("one.example.com")
        last = self._endpoint("two.example.com")
        self.assertTrue(endpoint_migration.endpoints_pending_migration())

        outcome, out = self._upgrade()

        self.assertEqual(outcome, endpoint_migration.COMPLETED)
        self.assertIn("Migrating Endpoints to Locations", out)
        self.assertNotIn("resuming", out)
        self.assertEqual(self._migrated_hosts(), {"one.example.com", "two.example.com"})
        state = EndpointMigrationState.load()
        self.assertIsNotNone(state.completed_at)
        self.assertEqual(state.last_endpoint_id, last.id)
        self.assertGreater(last.id, first.id)
        self.assertFalse(endpoint_migration.endpoints_pending_migration())

        # A second start does not migrate again.
        with patch("dojo.location.endpoint_migration.call_command") as command:
            outcome, _ = self._upgrade()
        self.assertEqual(outcome, endpoint_migration.NOTHING_TO_DO)
        command.assert_not_called()

    def test_an_interrupted_pass_resumes_after_its_last_chunk(self):
        first = self._endpoint("first.example.com")
        self._endpoint("second.example.com")
        # One endpoint per chunk, stopped after the first: what a killed process leaves, minus the summary.
        call_command(
            "migrate_endpoints_to_locations", batch_size=1, cancel_callback=lambda: True, stdout=io.StringIO(),
        )
        state = EndpointMigrationState.load()
        self.assertIsNone(state.completed_at)
        self.assertEqual(state.last_endpoint_id, first.id)
        self.assertTrue(endpoint_migration.endpoints_pending_migration())

        outcome, out = self._upgrade()

        self.assertEqual(outcome, endpoint_migration.COMPLETED)
        self.assertIn(f"resuming after Endpoint id {first.id}", out)
        self.assertIn("Starting migration of 1 endpoints", out)
        self.assertEqual(self._migrated_hosts(), {"first.example.com", "second.example.com"})
        self.assertIsNotNone(EndpointMigrationState.load().completed_at)

    def test_a_pass_killed_mid_run_resumes(self):
        first = self._endpoint("killed.example.com")
        EndpointMigrationState.objects.create(
            pk=EndpointMigrationState.SINGLETON_ID, started_at=timezone.now(), last_endpoint_id=first.id,
        )
        self._endpoint("after.example.com")

        outcome, out = self._upgrade()

        self.assertEqual(outcome, endpoint_migration.COMPLETED)
        self.assertIn(f"resuming after Endpoint id {first.id}", out)
        self.assertEqual(self._migrated_hosts(), {"after.example.com"})

    def test_endpoints_written_after_a_finished_pass_are_migrated_alone(self):
        self._endpoint("old.example.com")
        self._upgrade()
        cursor = EndpointMigrationState.load().last_endpoint_id
        self._endpoint("new.example.com")
        self.assertTrue(endpoint_migration.endpoints_pending_migration())

        outcome, out = self._upgrade()

        self.assertEqual(outcome, endpoint_migration.COMPLETED)
        self.assertIn(f"resuming after Endpoint id {cursor}", out)
        self.assertIn("Starting migration of 1 endpoints", out)
        self.assertIn("new.example.com", self._migrated_hosts())

    def test_failed_endpoints_are_reported_and_keep_the_notice_without_a_rerun(self):
        self._endpoint("broken.example.com")

        def fail_one(command, endpoints):
            for endpoint in endpoints:
                command._record_endpoint_failure(endpoint.id, ValueError("bad endpoint"))

        with patch(
            "dojo.management.commands.migrate_endpoints_to_locations.Command._process_chunk",
            autospec=True,
            side_effect=fail_one,
        ):
            outcome, out = self._upgrade()

        self.assertEqual(outcome, endpoint_migration.COMPLETED)
        self.assertIn("WARNING: 1 Endpoint(s) could not be migrated", out)
        self.assertEqual(EndpointMigrationState.load().failed_endpoints, 1)
        self.assertTrue(endpoint_migration.endpoints_pending_migration())
        with patch("dojo.location.endpoint_migration.call_command") as command:
            outcome, _ = self._upgrade()
        self.assertEqual(outcome, endpoint_migration.NOTHING_TO_DO)
        command.assert_not_called()

        # A full pass (the Migrate Endpoints page) clears the count once nothing fails.
        call_command("migrate_endpoints_to_locations", stdout=io.StringIO())
        self.assertEqual(EndpointMigrationState.load().failed_endpoints, 0)
        self.assertFalse(endpoint_migration.endpoints_pending_migration())

    def test_a_failure_never_reaches_the_initializer(self):
        self._endpoint("error.example.com")
        with patch("dojo.location.endpoint_migration.call_command", side_effect=RuntimeError("database gone")):
            outcome, out = self._upgrade()
        self.assertEqual(outcome, endpoint_migration.FAILED)
        self.assertIn("ERROR: the Endpoints to Locations migration failed: database gone", out)
        self.assertIn("the next start resumes it", out)

    def test_a_pass_that_ends_early_is_reported(self):
        self._endpoint("early.example.com")
        with patch("dojo.location.endpoint_migration.call_command"):
            outcome, out = self._upgrade()
        self.assertEqual(outcome, endpoint_migration.STOPPED)
        self.assertIn("stopped before the last Endpoint", out)

    def test_the_notice_check_can_be_replaced(self):
        self._endpoint("plugin.example.com")
        endpoint_migration.register_endpoint_migration_pending(lambda: False)
        self.assertFalse(endpoint_migration.endpoints_pending_migration())
        # A default never replaces the registered check; an override does.
        endpoint_migration.register_endpoint_migration_pending(lambda: True)
        self.assertFalse(endpoint_migration.endpoints_pending_migration())
        endpoint_migration.register_endpoint_migration_pending(lambda: True, override=True)
        self.assertTrue(endpoint_migration.endpoints_pending_migration())

    def test_a_check_that_fails_shows_no_notice(self):
        def broken():
            raise RuntimeError

        endpoint_migration.register_endpoint_migration_pending(broken, override=True)
        self.assertFalse(endpoint_migration.endpoints_pending_migration())


@patch.dict(endpoint_migration._PENDING_CHECK, DEFAULT_CHECK)
class EndpointMigrationNoticeTest(TestCase):

    def _banners(self, user):
        request = RequestFactory().get("/")
        request.user = user
        return [banner for banner in globalize_vars(request).get("additional_banners", []) if banner["source"] == "endpoint_migration"]

    def test_superusers_see_the_notice_while_endpoints_are_left(self):
        superuser = Dojo_User.objects.create(username="notice-admin", is_superuser=True)
        user = Dojo_User.objects.create(username="notice-user")
        with patch("dojo.context_processors.endpoints_pending_migration", return_value=True):
            banners = self._banners(superuser)
            self.assertEqual(self._banners(user), [])
            self.assertEqual(self._banners(AnonymousUser()), [])
        self.assertEqual(len(banners), 1)
        self.assertEqual(banners[0]["url"], reverse("endpoint_migrate"))
        self.assertEqual(banners[0]["link_text"], "Migrate Endpoints")
        with patch("dojo.context_processors.endpoints_pending_migration", return_value=False):
            self.assertEqual(self._banners(superuser), [])


class FullCleanFillsTest(TestCase):

    def test_values_full_clean_refuses_are_filled(self):
        product_type = Product_Type.objects.create(name="Fill product type")
        product = Product.objects.create(name="Fill product", description="Set", prod_type=product_type)
        Product.objects.filter(pk=product.pk).update(description="")
        today = timezone.now().date()
        closed = Engagement.objects.create(name="Closed", product=product, target_start=today, target_end=today, active=False)
        open_ = Engagement.objects.create(name="Open", product=product, target_start=today, target_end=today)
        Engagement.objects.filter(pk__in=[closed.pk, open_.pk]).update(status=None, engagement_type=None)

        migration = importlib.import_module("dojo.db_migrations.0319_locations_always_on")
        migration.fill_values_full_clean_refuses(apps, None)

        product.refresh_from_db()
        closed.refresh_from_db()
        open_.refresh_from_db()
        self.assertEqual(product.description, "No description provided.")
        self.assertEqual((closed.status, closed.engagement_type), ("Completed", "Interactive"))
        self.assertEqual((open_.status, open_.engagement_type), ("Not Started", "Interactive"))
        # Each is saveable again with full_clean() on.
        product.save()
        open_.save()
