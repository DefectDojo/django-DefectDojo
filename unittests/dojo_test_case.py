import copy
import json
import logging
from functools import wraps
from itertools import chain
from pathlib import Path
from pprint import pformat
from unittest import skipIf
from unittest.mock import patch

from django.conf import settings
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone
from django.utils.http import urlencode
from requests.adapters import HTTPAdapter
from rest_framework.authtoken.models import Token
from rest_framework.test import APIClient, APITestCase
from vcr_unittest import VCRTestCase

from dojo.caching import invalidate_dojo_settings_cache
from dojo.importers.location_manager import LocationManager
from dojo.jira import helper as jira_helper
from dojo.jira.views import get_custom_field
from dojo.location.models import Location, LocationFindingReference
from dojo.location.status import FindingLocationStatus
from dojo.middleware import SYSTEM_SETTINGS_CACHE_KEY, get_cached_system_settings
from dojo.models import (
    SEVERITIES,
    DojoMeta,
    Endpoint,
    Endpoint_Status,
    Engagement,
    Finding,
    JIRA_Issue,
    JIRA_Project,
    Notes,
    Product,
    Product_Type,
    SLA_Configuration,
    System_Settings,
    Test,
    Test_Type,
    User,
)

logger = logging.getLogger(__name__)


def refresh_system_settings_cache():
    """
    Make the next ``System_Settings.objects.get()`` reflect DB changes made in a
    test. Tests mutate settings via ``.update()`` (which fires no post_save) so
    the L1/L2 cache isn't auto-busted; drop it and re-warm so a subsequent cached
    read is served in-process. Replaces the old middleware ``load()``.
    """
    invalidate_dojo_settings_cache(SYSTEM_SETTINGS_CACHE_KEY)
    get_cached_system_settings()


def store_settings_from_environment():
    """
    Store the settings in force now in the System Settings fields that take the environment on their first read.

    Each test then starts as a running instance does, with its settings already stored, so a query count
    measures the steady state rather than the one first read that stores them, and a value stored by an
    earlier test on a committed connection (a thread in a race test) does not outlive it. A test that
    overrides one of these settings empties its field (dojo.system_settings.behaviour), so its next read
    takes the override. Runs inside the test's transaction, so the rollback restores the row.
    """
    from dojo.system_settings.behaviour import SEEDED_FIELDS, SETTING_FIELDS, seed_from_environment  # noqa: PLC0415

    System_Settings.objects.update(**dict.fromkeys([*SETTING_FIELDS.values(), *SEEDED_FIELDS], None))
    seed_from_environment(System_Settings.objects.get(no_cache=True))


def get_unit_tests_path():
    return Path(__file__).parent


def get_unit_tests_scans_path(parser):
    return Path(__file__).parent / "scans" / parser


def toggle_system_setting_boolean(flag_name, value):
    """Decorator to temporarily set a boolean flag in System Settings."""

    def decorator(test_func):
        @wraps(test_func)
        def wrapper(*args, **kwargs):
            # Set the flag to the specified value
            System_Settings.objects.update(**{flag_name: value})
            # Reinitialize middleware with updated settings as this doesn't happen automatically during django tests
            refresh_system_settings_cache()
            try:
                return test_func(*args, **kwargs)
            finally:
                # Reset the flag to its original state after the test
                System_Settings.objects.update(**{flag_name: not value})
                # Reinitialize middleware with updated settings as this doesn't happen automatically during django tests
                refresh_system_settings_cache()
        return wrapper

    return decorator


def with_system_setting(field, value):
    """Decorator to temporarily set a value in System Settings."""

    def decorator(test_func):
        @wraps(test_func)
        def wrapper(*args, **kwargs):
            old_value = getattr(System_Settings.objects.get(), field)
            # Set the flag to the specified value
            System_Settings.objects.update(**{field: value})
            # Reinitialize middleware with updated settings as this doesn't happen automatically during django tests
            refresh_system_settings_cache()
            try:
                return test_func(*args, **kwargs)
            finally:
                # Reset the flag to its original state after the test
                System_Settings.objects.update(**{field: old_value})
                # Reinitialize middleware with updated settings as this doesn't happen automatically during django tests
                refresh_system_settings_cache()

        return wrapper

    return decorator


skip_unless_v3 = skipIf(
    not settings.V3_FEATURE_LOCATIONS,
    "Skipping because V3_FEATURE_LOCATIONS is disabled.",
)


skip_unless_v2 = skipIf(
    settings.V3_FEATURE_LOCATIONS,
    "Skipping because V3_FEATURE_LOCATIONS is enabled.",
)


def versioned_fixtures(test_class):
    if settings.V3_FEATURE_LOCATIONS:
        if hasattr(test_class, "fixtures"):
            test_class.fixtures = [
                "dojo_testdata_locations.json" if fixture_name == "dojo_testdata.json" else fixture_name
                for fixture_name in test_class.fixtures
            ]
    return test_class


class DojoTestUtilsMixin:

    def get_test_admin(self, *args, **kwargs):
        return User.objects.get(username="admin")

    def system_settings(self, **kwargs):
        ss = System_Settings.objects.get(no_cache=True)
        for key, value in kwargs.items():
            setattr(ss, key, value)
        ss.save()
        # Refresh the cache with the new settings
        refresh_system_settings_cache()

    def create_product_type(self, name, *args, description="dummy description", **kwargs):
        product_type = Product_Type(name=name, description=description)
        product_type.save()
        return product_type

    def create_sla_configuration(self, name, *args, description="dummy description", critical=7, high=30, medium=60, low=120, **kwargs):
        sla_configuration = SLA_Configuration(name=name, description=description, critical=critical, high=high, medium=medium, low=low)
        sla_configuration.save()
        return sla_configuration

    def create_product(self, name, *args, description="dummy description", prod_type=None, tags=None, **kwargs):
        if tags is None:
            tags = []
        if not prod_type:
            prod_type = Product_Type.objects.first()
        product = Product(name=name, description=description, prod_type=prod_type, tags=tags)
        product.save()
        return product

    def patch_product_api(self, product_id, product_details: dict, expected_status_code: int = 200):
        payload = copy.deepcopy(product_details)
        response = self.client.patch(reverse("product-list") + f"{product_id}/", payload, format="json")
        self.assertEqual(expected_status_code, response.status_code, response.content[:1000])
        return response.data

    def patch_endpoint_api(self, endpoint_id, endpoint_details):
        payload = copy.deepcopy(endpoint_details)
        response = self.client.patch(reverse("endpoint-list") + f"{endpoint_id}/", payload, format="json")
        self.assertEqual(200, response.status_code, response.content[:1000])
        return response.data

    def create_engagement(self, name, product, *args, description=None, **kwargs):
        engagement = Engagement(name=name, description=description, product=product, target_start=timezone.now(), target_end=timezone.now())
        engagement.save()
        return engagement

    def create_test(self, engagement=None, scan_type=None, title=None, *args, description=None, **kwargs):
        test = Test(title=title, scan_type=scan_type, engagement=engagement, test_type=Test_Type.objects.get(name=scan_type), target_start=timezone.now(), target_end=timezone.now())
        test.save()
        return test

    def get_test(self, test_id):
        return Test.objects.get(id=test_id)

    def get_test_api(self, test_id):
        response = self.client.patch(reverse("engagement-list") + f"{test_id}/")
        self.assertEqual(200, response.status_code, response.content[:1000])
        return response.data

    def get_engagement(self, eng_id):
        return Engagement.objects.get(id=eng_id)

    def get_engagement_api(self, engagement_id):
        response = self.client.patch(reverse("engagement-list") + f"{engagement_id}/")
        self.assertEqual(200, response.status_code, response.content[:1000])
        return response.data

    def assert_jira_issue_count_in_test(self, test_id, count):
        test = self.get_test(test_id)
        jira_issues = JIRA_Issue.objects.filter(finding__in=test.finding_set.all())
        self.assertEqual(count, len(jira_issues))

    def assert_jira_group_issue_count_in_test(self, test_id, count):
        test = self.get_test(test_id)
        jira_issues = JIRA_Issue.objects.filter(finding_group__test=test)
        self.assertEqual(count, len(jira_issues))

    def model_to_dict(self, instance):
        opts = instance._meta
        data = {}
        for f in chain(opts.concrete_fields, opts.private_fields):
            data[f.name] = f.value_from_object(instance)
        for f in opts.many_to_many:
            data[f.name] = [i.id for i in f.value_from_object(instance)]
        return data

    def log_model_instance(self, instance):
        logger.debug("model instance: %s", pformat(self.model_to_dict(instance)))

    def log_model_instances(self, instances):
        for instance in instances:
            self.log_model_instance(instance)

    def db_finding_count(self):
        return Finding.objects.all().count()

    def db_endpoint_count(self):
        if settings.V3_FEATURE_LOCATIONS:
            error_message = "endpoints are disabled when v3 locations is enabled"
            raise Exception(error_message)
        return Endpoint.objects.all().count()

    def db_endpoint_status_count(self, mitigated=None):
        if settings.V3_FEATURE_LOCATIONS:
            error_message = "endpoint statuses are disabled when v3 locations is enabled"
            raise Exception(error_message)
        eps = Endpoint_Status.objects.all()
        if mitigated is not None:
            eps = eps.filter(mitigated=mitigated)
        return eps.count()

    def db_endpoint_tag_count(self):
        if settings.V3_FEATURE_LOCATIONS:
            error_message = "endpoints are disabled when v3 locations is enabled"
            raise Exception(error_message)
        return Endpoint.tags.tag_model.objects.all().count()

    def db_location_count(self):
        return Location.objects.all().count()

    def db_location_status_count(self, mitigated=None):
        refs = LocationFindingReference.objects.all()
        if mitigated is not None:
            if mitigated:
                refs = refs.filter(status=FindingLocationStatus.Mitigated)
            else:
                refs = refs.exclude(status=FindingLocationStatus.Mitigated)
        return refs.count()

    def db_location_tag_count(self):
        return Location.tags.tag_model.objects.all().count()

    def db_notes_count(self):
        return Notes.objects.all().count()

    def db_dojo_meta_count(self):
        return DojoMeta.objects.all().count()

    def get_new_product_with_jira_project_data(self):
        return {
            "name": "new product",
            "description": "new description",
            "prod_type": 1,
            "jira-project-form-project_key": "IFFFNEW",
            "jira-project-form-jira_instance": 2,
            "jira-project-form-enable_engagement_epic_mapping": "on",
            "jira-project-form-epic_issue_type_name": "Epic",
            "jira-project-form-enabled": "True",
            "jira-project-form-push_notes": "on",
            "jira-project-form-sla_notification_comments": "always",
            "jira-project-form-custom_fields": "null",
            "sla_configuration": 1,

        }

    def get_new_product_without_jira_project_data(self):
        return {
            "name": "new product",
            "description": "new description",
            "prod_type": 1,
            "sla_configuration": 1,
            # A value is set by default by the model, so we need to add it here as well
            "jira-project-form-epic_issue_type_name": "Epic",
            "jira-project-form-enabled": "True",
            # 'project_key': 'IFFF',
            # 'jira_instance': 2,
            # 'enable_engagement_epic_mapping': 'on',
            # 'push_notes': 'on',
            # 'jira-project-form-product_jira_sla_notification': 'on'
        }

    def get_product_with_jira_project_data(self, product):
        return {
            "name": product.name,
            "description": product.description,
            "prod_type": product.prod_type.id,
            "jira-project-form-project_key": "IFFF",
            "jira-project-form-jira_instance": 2,
            "jira-project-form-enable_engagement_epic_mapping": "on",
            "jira-project-form-epic_issue_type_name": "Epic",
            "jira-project-form-enabled": "True",
            "jira-project-form-push_notes": "on",
            "jira-project-form-sla_notification_comments": "always",
            "jira-project-form-custom_fields": "null",
            "sla_configuration": 1,

        }

    def get_product_with_jira_project_data2(self, product):
        return {
            "name": product.name,
            "description": product.description,
            "prod_type": product.prod_type.id,
            "jira-project-form-project_key": "IFFF2",
            "jira-project-form-jira_instance": 2,
            "jira-project-form-enable_engagement_epic_mapping": "on",
            "jira-project-form-epic_issue_type_name": "Epic",
            "jira-project-form-enabled": "True",
            "jira-project-form-push_notes": "on",
            "jira-project-form-sla_notification_comments": "always",
            "jira-project-form-custom_fields": "null",
            "sla_configuration": 1,

        }

    def get_product_with_empty_jira_project_data(self, product):
        return {
            "name": product.name,
            "description": product.description,
            "prod_type": product.prod_type.id,
            "sla_configuration": 1,
            # A value is set by default by the model, so we need to add it here as well
            "jira-project-form-epic_issue_type_name": "Epic",
            "jira-project-form-enabled": "True",
            "jira-project-form-custom_fields": "null",
            # 'project_key': 'IFFF',
            # 'jira_instance': 2,
            # 'enable_engagement_epic_mapping': 'on',
            # 'push_notes': 'on',
            # 'jira-project-form-product_jira_sla_notification': 'on'
        }

    def get_expected_redirect_product(self, product):
        return f"/asset/{product.id}"

    def add_product_jira(self, data, expect_redirect_to=None, *, expect_200=False):
        response = self.client.get(reverse("new_product"))

        # logger.debug('before: JIRA_Project last')
        # self.log_model_instance(JIRA_Project.objects.last())

        if not expect_redirect_to and not expect_200:
            expect_redirect_to = "/asset/%i"

        response = self.client.post(reverse("new_product"), urlencode(data), content_type="application/x-www-form-urlencoded")

        # logger.debug('after: JIRA_Project last')
        # self.log_model_instance(JIRA_Project.objects.last())

        product = None
        if expect_200:
            self.assertEqual(response.status_code, 200)
        elif expect_redirect_to:
            self.assertEqual(response.status_code, 302)
            try:
                product = Product.objects.get(id=response.url.split("/")[-1])
            except:
                try:
                    product = Product.objects.get(id=response.url.split("/")[-2])
                except:
                    raise ValueError("error parsing id from redirect uri: " + response.url)
            self.assertEqual(response.url, (expect_redirect_to % product.id))
        else:
            self.assertEqual(response.status_code, 200)

        return product

    def db_jira_project_count(self):
        return JIRA_Project.objects.all().count()

    def set_jira_push_all_issues(self, engagement_or_product):
        jira_project = jira_helper.get_jira_project(engagement_or_product)
        jira_project.push_all_issues = True
        jira_project.save()

    def add_product_jira_with_data(self, data, expected_delta_jira_project_db, expect_redirect_to=None, *, expect_200=False):
        jira_project_count_before = self.db_jira_project_count()

        response = self.add_product_jira(data, expect_redirect_to=expect_redirect_to, expect_200=expect_200)

        self.assertEqual(self.db_jira_project_count(), jira_project_count_before + expected_delta_jira_project_db)

        return response

    def add_product_with_jira_project(self, expected_delta_jira_project_db=0, expect_redirect_to=None, *, expect_200=False):
        return self.add_product_jira_with_data(self.get_new_product_with_jira_project_data(), expected_delta_jira_project_db, expect_redirect_to=expect_redirect_to, expect_200=expect_200)

    def add_product_without_jira_project(self, expected_delta_jira_project_db=0, expect_redirect_to=None, *, expect_200=False):
        logger.debug("adding product without jira project")
        return self.add_product_jira_with_data(self.get_new_product_without_jira_project_data(), expected_delta_jira_project_db, expect_redirect_to=expect_redirect_to, expect_200=expect_200)

    def edit_product_jira(self, product, data, expect_redirect_to=None, *, expect_200=False):
        response = self.client.get(reverse("edit_product", args=(product.id, )))

        # logger.debug('before: JIRA_Project last')
        # self.log_model_instance(JIRA_Project.objects.last())

        response = self.client.post(reverse("edit_product", args=(product.id, )), urlencode(data), content_type="application/x-www-form-urlencoded")
        # self.log_model_instance(product)
        # logger.debug('after: JIRA_Project last')
        # self.log_model_instance(JIRA_Project.objects.last())

        if expect_200:
            self.assertEqual(response.status_code, 200)
        elif expect_redirect_to:
            self.assertRedirects(response, expect_redirect_to)
        else:
            self.assertEqual(response.status_code, 200)
        return response

    def edit_jira_project_for_product_with_data(self, product, data, expected_delta_jira_project_db=0, expect_redirect_to=None, expect_200=None):
        jira_project_count_before = self.db_jira_project_count()

        if not expect_redirect_to and not expect_200:
            expect_redirect_to = self.get_expected_redirect_product(product)

        response = self.edit_product_jira(product, data, expect_redirect_to=expect_redirect_to, expect_200=expect_200)

        self.assertEqual(self.db_jira_project_count(), jira_project_count_before + expected_delta_jira_project_db)
        return response

    def edit_jira_project_for_product(self, product, expected_delta_jira_project_db=0, expect_redirect_to=None, *, expect_200=False):
        return self.edit_jira_project_for_product_with_data(product, self.get_product_with_jira_project_data(product), expected_delta_jira_project_db, expect_redirect_to=expect_redirect_to, expect_200=expect_200)

    def edit_jira_project_for_product2(self, product, expected_delta_jira_project_db=0, expect_redirect_to=None, *, expect_200=False):
        return self.edit_jira_project_for_product_with_data(product, self.get_product_with_jira_project_data2(product), expected_delta_jira_project_db, expect_redirect_to=expect_redirect_to, expect_200=expect_200)

    def empty_jira_project_for_product(self, product, expected_delta_jira_project_db=0, expect_redirect_to=None, *, expect_200=False):
        logger.debug("empty jira project for product")
        jira_project_count_before = self.db_jira_project_count()

        if not expect_redirect_to and not expect_200:
            expect_redirect_to = self.get_expected_redirect_product(product)

        response = self.edit_product_jira(product, self.get_product_with_empty_jira_project_data(product), expect_redirect_to=expect_redirect_to, expect_200=expect_200)

        self.assertEqual(self.db_jira_project_count(), jira_project_count_before + expected_delta_jira_project_db)
        return response

    def get_jira_issue_status(self, finding_id):
        finding = Finding.objects.get(id=finding_id)
        return jira_helper.get_jira_status(finding)

    def get_jira_issue_priority(self, finding_id):
        finding = Finding.objects.get(id=finding_id)
        return jira_helper.get_jira_priortiy(finding)

    def get_jira_issue_updated(self, finding_id):
        finding = Finding.objects.get(id=finding_id)
        return jira_helper.get_jira_updated(finding)

    def get_jira_comments(self, finding_id):
        finding = Finding.objects.get(id=finding_id)
        return jira_helper.get_jira_comments(finding)

    def get_jira_issue_updated_map(self, test_id):
        findings = Test.objects.get(id=test_id).finding_set.all()
        updated_map = {}
        for finding in findings:
            logger.debug("finding!!!")
            updated = jira_helper.get_jira_updated(finding)
            updated_map[finding.id] = updated
        return updated_map

    def assert_jira_updated_map_unchanged(self, test_id, updated_map):
        findings = Test.objects.get(id=test_id).finding_set.all()
        for finding in findings:
            logger.debug("finding!")
            self.assertEqual(jira_helper.get_jira_updated(finding), updated_map[finding.id])

    def assert_jira_updated_map_changed(self, test_id, updated_map):
        findings = Test.objects.get(id=test_id).finding_set.all()
        for finding in findings:
            logger.debug("finding!")
            self.assertNotEqual(jira_helper.get_jira_updated(finding), updated_map[finding.id])

    def assert_jira_status_changed(self, finding_id: int, payload: dict, current_status_name: str, expected_status_name: str, push_to_jira: bool = True):  # noqa: FBT001, FBT002
        pre_jira_status = self.get_jira_issue_status(finding_id)
        self.assertEqual(current_status_name, pre_jira_status.name)
        self.patch_finding_api(finding_id, {"push_to_jira": push_to_jira, **payload})
        post_jira_status = self.get_jira_issue_status(finding_id)
        self.assertEqual(expected_status_name, post_jira_status.name)

    # Toggle epic mapping on jira product
    def toggle_jira_project_epic_mapping(self, obj, value):
        project = jira_helper.get_jira_project(obj)
        project.enable_engagement_epic_mapping = value
        project.save()

    def toggle_jira_finding_sync(self, obj, value):
        instance = jira_helper.get_jira_instance(obj)
        instance.finding_jira_sync = value
        instance.save()

    # Return a list of jira issue in json format.
    def get_epic_issues(self, engagement):
        instance = jira_helper.get_jira_instance(engagement)
        jira = jira_helper.get_jira_connection(instance)
        epic_id = jira_helper.get_jira_issue_key(engagement)
        response = {}
        if epic_id:
            url = instance.url.strip("/") + "/rest/agile/1.0/epic/" + epic_id + "/issue"
            response = jira._session.get(url).json()
        return response.get("issues", [])

    # Determine whether an issue is in an epic
    def assert_jira_issue_in_epic(self, finding, engagement, *, issue_in_epic=True):
        instance = jira_helper.get_jira_instance(engagement)
        jira = jira_helper.get_jira_connection(instance)
        epic_id = jira_helper.get_jira_issue_key(engagement)
        issue_id = jira_helper.get_jira_issue_key(finding)
        epic_link_field = "customfield_" + str(get_custom_field(jira, "Epic Link"))
        url = instance.url.strip("/") + "/rest/api/latest/issue/" + issue_id
        response = jira._session.get(url).json().get("fields", {})
        epic_link = response.get(epic_link_field, None)
        if (epic_id is None and epic_link is None) or issue_in_epic:
            self.assertEqual(epic_id, epic_link)
        else:
            self.assertNotEqual(epic_id, epic_link)

    def assert_jira_updated_change(self, old, new):
        self.assertNotEqual(old, new)

    def get_latest_model(self, model):
        return model.objects.order_by("id").last()

    def get_unsaved_locations(self, finding):
        if not hasattr(finding, "_cached_unsaved_locations"):
            if settings.V3_FEATURE_LOCATIONS:
                locations = LocationManager.make_abstract_locations(finding.unsaved_locations)
            else:
                # TODO: Delete this after the move to Locations
                locations = finding.unsaved_endpoints
            for loc in locations:
                loc.clean()
            finding._cached_unsaved_locations = locations
        return finding._cached_unsaved_locations

    def validate_locations(self, findings):
        for finding in findings:
            self.assertIn(finding.severity, Finding.SEVERITIES)
            # get_unsaved_locations handles conversion + cleaning + caching
            self.get_unsaved_locations(finding)


class DojoTestCase(TestCase, DojoTestUtilsMixin):

    def __init__(self, *args, **kwargs):
        TestCase.__init__(self, *args, **kwargs)

    def setUp(self):
        super().setUp()
        store_settings_from_environment()
        # Initialize middleware with fresh settings from db
        refresh_system_settings_cache()

    def common_check_finding(self, finding):
        self.assertIn(finding.severity, SEVERITIES)
        finding.clean()


class DojoAPITestCase(APITestCase, DojoTestUtilsMixin):

    def __init__(self, *args, **kwargs):
        APITestCase.__init__(self, *args, **kwargs)

    def setUp(self):
        super().setUp()
        store_settings_from_environment()
        refresh_system_settings_cache()

    def login_as_admin(self):
        testuser = self.get_test_admin()
        token, _ = Token.objects.get_or_create(user=testuser)
        self.client = APIClient()
        self.client.credentials(HTTP_AUTHORIZATION="Token " + token.key)

    def import_scan(self, payload, expected_http_status_code):
        logger.debug("import_scan payload %s", payload)
        response = self.client.post(reverse("importscan-list"), payload)
        self.assertEqual(expected_http_status_code, response.status_code, response.content[:1000])
        return json.loads(response.content)

    def reimport_scan(self, payload, expected_http_status_code):
        logger.debug("reimport_scan payload %s", payload)
        response = self.client.post(reverse("reimportscan-list"), payload)
        self.assertEqual(expected_http_status_code, response.status_code, response.content[:1000])
        return json.loads(response.content)

    def endpoint_meta_import_scan(self, payload, expected_http_status_code):
        logger.debug("endpoint_meta_import_scan payload %s", payload)
        response = self.client.post(reverse("endpointmetaimport-list"), payload)
        # logger.debug(response.content)
        self.assertEqual(expected_http_status_code, response.status_code, response.content[:1000])
        return json.loads(response.content)

    def get_test_api(self, test_id):
        response = self.client.get(reverse("test-list") + f"{test_id}/", format="json")
        self.assertEqual(200, response.status_code, response.content[:1000])
        return json.loads(response.content)

    def get_results_by_id(self, results: list, object_id: int) -> dict | None:
        for item in results:
            if item.get("id") == object_id:
                return item
        return None

    def import_scan_with_params(self, filename, scan_type="ZAP Scan", engagement=1, minimum_severity="Low", *, active=True, verified=False,
                                push_to_jira=None, endpoint_to_add=None, tags=None, close_old_findings=None, group_by=None, engagement_name=None,
                                product_name=None, product_type_name=None, auto_create_context=None, expected_http_status_code=201, test_title=None,
                                scan_date=None, service=None, force_active=True, force_verified=True):

        with (get_unit_tests_path() / filename).open(encoding="utf-8") as testfile:
            payload = {
                    "minimum_severity": minimum_severity,
                    "scan_type": scan_type,
                    "file": testfile,
                    "version": "1.0.1",
            }

            if close_old_findings is not None:
                payload["close_old_findings"] = close_old_findings

            if active is not None:
                payload["active"] = active

            if verified is not None:
                payload["verified"] = verified

            if engagement:
                payload["engagement"] = engagement

            if engagement_name:
                payload["engagement_name"] = engagement_name

            if product_name:
                payload["product_name"] = product_name

            if product_type_name:
                payload["product_type_name"] = product_type_name

            if auto_create_context:
                payload["auto_create_context"] = auto_create_context

            if push_to_jira is not None:
                payload["push_to_jira"] = push_to_jira

            if endpoint_to_add is not None:
                payload["endpoint_to_add"] = endpoint_to_add

            if tags is not None:
                payload["tags"] = tags

            if group_by is not None:
                payload["group_by"] = group_by

            if test_title is not None:
                payload["test_title"] = test_title

            if scan_date is not None:
                payload["scan_date"] = scan_date

            if service is not None:
                payload["service"] = service

            return self.import_scan(payload, expected_http_status_code)

    def reimport_scan_with_params(self, test_id, filename, scan_type="ZAP Scan", engagement=1, minimum_severity="Low", *, active=True, verified=False, push_to_jira=None,
                                  tags=None, close_old_findings=None, group_by=None, engagement_name=None, scan_date=None, service=None,
                                  product_name=None, product_type_name=None, auto_create_context=None, expected_http_status_code=201, test_title=None):
        with Path(filename).open(encoding="utf-8") as testfile:
            payload = {
                    "minimum_severity": minimum_severity,
                    "active": active,
                    "verified": verified,
                    "scan_type": scan_type,
                    "file": testfile,
                    "version": "1.0.1",
            }

            if close_old_findings is not None:
                payload["close_old_findings"] = close_old_findings

            if test_id is not None:
                payload["test"] = test_id

            if engagement:
                payload["engagement"] = engagement

            if engagement_name:
                payload["engagement_name"] = engagement_name

            if product_name:
                payload["product_name"] = product_name

            if product_type_name:
                payload["product_type_name"] = product_type_name

            if auto_create_context:
                payload["auto_create_context"] = auto_create_context

            if push_to_jira is not None:
                payload["push_to_jira"] = push_to_jira

            if tags is not None:
                payload["tags"] = tags

            if group_by is not None:
                payload["group_by"] = group_by

            if test_title is not None:
                payload["test_title"] = test_title

            if scan_date is not None:
                payload["scan_date"] = scan_date

            if service is not None:
                payload["service"] = service

            return self.reimport_scan(payload, expected_http_status_code=expected_http_status_code)

    def endpoint_meta_import_scan_with_params(self, filename, product=1, product_name=None, *,
                                              create_endpoints=True, create_tags=True, create_dojo_meta=True,
                                              expected_http_status_code=201):
        with Path(filename).open(encoding="utf-8") as testfile:
            payload = {
                "create_endpoints": create_endpoints,
                "create_tags": create_tags,
                "create_dojo_meta": create_dojo_meta,
                "file": testfile,
            }

            if product:
                payload["product"] = product

            if product_name:
                payload["product_name"] = product_name

            return self.endpoint_meta_import_scan(payload, expected_http_status_code)

    def get_finding_api(self, finding_id):
        response = self.client.get(reverse("finding-list") + f"{finding_id}/", format="json")
        self.assertEqual(200, response.status_code, response.content[:1000])
        return response.data

    def post_new_finding_api(self, finding_details: dict, push_to_jira=None, expected_status_code: int = 201):
        payload = copy.deepcopy(finding_details)
        if push_to_jira is not None:
            payload["push_to_jira"] = push_to_jira

        # logger.debug('posting new finding push_to_jira: %s', payload.get('push_to_jira', None))

        response = self.client.post(reverse("finding-list"), payload, format="json")
        self.assertEqual(expected_status_code, response.status_code, response.content[:1000])
        return response.data

    def put_finding_api(self, finding_id, finding_details, push_to_jira=None):
        payload = copy.deepcopy(finding_details)
        if push_to_jira is not None:
            payload["push_to_jira"] = push_to_jira

        response = self.client.put(reverse("finding-list") + f"{finding_id}/", payload, format="json")
        self.assertEqual(200, response.status_code, response.content[:1000])
        return response.data

    def delete_finding_api(self, finding_id, push_to_jira=None):
        url = reverse("finding-list") + f"{finding_id}/"
        if push_to_jira is not None:
            url = f"{url}?push_to_jira={str(push_to_jira).lower()}"
        response = self.client.delete(url)
        self.assertEqual(204, response.status_code, response.content[:1000])
        return response.data

    def patch_finding_api(self, finding_id, finding_details, push_to_jira=None):
        payload = copy.deepcopy(finding_details)
        if push_to_jira is not None:
            payload["push_to_jira"] = push_to_jira

        response = self.client.patch(reverse("finding-list") + f"{finding_id}/", payload, format="json")
        self.assertEqual(200, response.status_code, response.content[:1000])
        return response.data

    def assert_finding_count_json(self, count, findings_content_json):
        self.assertEqual(findings_content_json["count"], count)

    def get_test_findings_api(self, test_id, active=None, verified=None, is_mitigated=None, false_p=None, component_name=None, component_version=None, severity=None):
        payload = {"test": test_id}
        if active is not None:
            payload["active"] = active
        if verified is not None:
            payload["verified"] = verified
        if is_mitigated is not None:
            payload["is_mitigated"] = is_mitigated
        if false_p is not None:
            payload["false_p"] = false_p
        if component_name is not None:
            payload["component_name"] = component_name
        if severity is not None:
            payload["severity"] = severity
        if component_version is not None:
            payload["component_version"] = component_version

        response = self.client.get(reverse("finding-list"), payload, format="json")
        self.assertEqual(200, response.status_code, response.content[:1000])
        return json.loads(response.content)

    def get_product_endpoints_api(self, product_id, host=None):
        payload = {"product": product_id}
        if host is not None:
            payload["host"] = host

        response = self.client.get(reverse("endpoint-list"), payload, format="json")
        self.assertEqual(200, response.status_code, response.content[:1000])
        return json.loads(response.content)

    def get_endpoints_meta_api(self, endpoint_id, name=None):
        payload = {"endpoint": endpoint_id}
        if name is not None:
            payload["name"] = name

        response = self.client.get(reverse("metadata-list"), payload, format="json")
        self.assertEqual(200, response.status_code, response.content[:1000])
        return json.loads(response.content)

    def do_finding_tags_api(self, http_method, finding_id, tags=None):
        data = None
        if tags:
            data = {"tags": tags}

        response = http_method(reverse("finding-tags", args=(finding_id,)), data, format="json")
        self.assertEqual(200, response.status_code, response.content[:1000])
        return response

    def get_finding_tags_api(self, finding_id):
        response = self.do_finding_tags_api(self.client.get, finding_id)
        return response.data

    def get_finding_api_filter_tags(self, tags, parameter="tags"):
        response = self.client.get(reverse("finding-list") + f"?{parameter}={tags}", format="json")
        self.assertEqual(200, response.status_code, response.content[:1000])
        return response.data

    def post_finding_tags_api(self, finding_id, tags):
        response = self.do_finding_tags_api(self.client.post, finding_id, tags)
        return response.data

    def do_finding_remove_tags_api(self, http_method, finding_id, tags=None, expected_response_status_code=204):
        data = None
        if tags:
            data = {"tags": tags}

        response = http_method(reverse("finding-remove-tags", args=(finding_id,)), data, format="json")
        # print(response)
        self.assertEqual(expected_response_status_code, response.status_code, response.content[:1000])
        return response.data

    def put_finding_remove_tags_api(self, finding_id, tags, *args, **kwargs):
        return self.do_finding_remove_tags_api(self.client.put, finding_id, tags, *args, **kwargs)

    def patch_finding_remove_tags_api(self, finding_id, tags, *args, **kwargs):
        return self.do_finding_remove_tags_api(self.client.patch, finding_id, tags, *args, **kwargs)

    def do_finding_notes_api(self, http_method, finding_id, note=None):
        data = None
        if note:
            data = {"entry": note}

        response = http_method(reverse("finding-notes", args=(finding_id,)), data, format="json")
        self.assertEqual(201, response.status_code, response.content[:1000])
        return response

    def post_finding_notes_api(self, finding_id, note):
        response = self.do_finding_notes_api(self.client.post, finding_id, note)
        return response.data

    def log_finding_summary_json_api(self, findings_content_json=None):
        logger.debug("summary")
        logger.debug(findings_content_json)
        logger.debug(findings_content_json["count"])

        if not findings_content_json or findings_content_json["count"] == 0:
            logger.debug("no findings")
        else:
            for finding in findings_content_json["results"]:
                logger.debug(str(finding["id"]) + ": " + finding["title"][:5] + ":" + finding["severity"] + ": active: " + str(finding["active"]) + ": verified: " + str(finding["verified"])
                        + ": is_mitigated: " + str(finding["is_mitigated"]) + ": notes: " + str([n["id"] for n in finding["notes"]])
                        + ": endpoints: " + str(finding["endpoints"]))

        if settings.V3_FEATURE_LOCATIONS:
            logger.debug("locations")
            for loc in Location.objects.order_by("id"):
                logger.debug(str(loc.id) + ": " + str(loc))

            logger.debug("location finding refs")
            for ref in LocationFindingReference.objects.order_by("id"):
                logger.debug(str(ref.id) + ": " + str(ref.location) + ": " + str(ref.location.id) + ": " + str(ref.status == FindingLocationStatus.Mitigated))
        else:
            # TODO: Delete this after the move to Locations
            logger.debug("endpoints")
            for ep in Endpoint.objects.all():
                logger.debug(str(ep.id) + ": " + str(ep))

            logger.debug("endpoint statuses")
            for eps in Endpoint_Status.objects.all():
                logger.debug(str(eps.id) + ": " + str(eps.endpoint) + ": " + str(eps.endpoint.id) + ": " + str(eps.mitigated))

    def get_product_api(self, product_id):
        response = self.client.get(reverse("product-list") + f"{product_id}/", format="json")
        self.assertEqual(200, response.status_code, response.content[:1000])
        return response.data

    def post_new_product_api(self, product_details: dict, expected_status_code: int = 201):
        payload = copy.deepcopy(product_details)
        response = self.client.post(reverse("product-list"), payload, format="json")
        self.assertEqual(expected_status_code, response.status_code, response.content[:1000])
        return response.data

    def put_product_api(self, product_id, product_details: dict, expected_status_code: int = 201):
        payload = copy.deepcopy(product_details)
        response = self.client.put(reverse("product-list") + f"{product_id}/", payload, format="json")
        self.assertEqual(expected_status_code, response.status_code, response.content[:1000])
        return response.data


class DojoVCRTestCase(DojoTestCase, VCRTestCase):
    def __init__(self, *args, **kwargs):
        DojoTestCase.__init__(self, *args, **kwargs)
        VCRTestCase.__init__(self, *args, **kwargs)

    def setUp(self):
        # vcrpy replays a recording by replacing the connections of the plain adapter, so configured URLs use that one.
        self.enterContext(patch("dojo.utils_ssrf._ConfiguredUrlAdapter", HTTPAdapter))
        super().setUp()

    # filters headers doesn't seem to work for cookies, so use callbacks to filter cookies from being recorded
    # https://github.com/kevin1024/vcrpy/issues/569
    def before_record_request(self, request):
        if "Cookie" in request.headers:
            del request.headers["Cookie"]
        if "cookie" in request.headers:
            del request.headers["cookie"]
        return request

    def before_record_response(self, response):
        if "Set-Cookie" in response["headers"]:
            del response["headers"]["Set-Cookie"]
        if "set-cookie" in response["headers"]:
            del response["headers"]["set-cookie"]
        return response


class DojoVCRAPITestCase(DojoAPITestCase, DojoVCRTestCase):
    def __init__(self, *args, **kwargs):
        DojoAPITestCase.__init__(self, *args, **kwargs)
        DojoVCRTestCase.__init__(self, *args, **kwargs)
