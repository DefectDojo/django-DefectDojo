import csv
import functools
import io
import json
import logging
import pathlib
import re
from collections import OrderedDict
from datetime import timedelta
from enum import Enum
from json import dumps
from pathlib import Path
from unittest import skip
from unittest.mock import ANY, MagicMock, PropertyMock, call, patch

import requests
from django.conf import settings
from django.contrib.auth.models import Permission
from django.core.files.uploadedfile import SimpleUploadedFile
from django.db.models import Value
from django.test import tag as test_tag
from django.test.utils import override_settings
from django.urls import reverse
from django.utils import timezone
from drf_spectacular.drainage import GENERATOR_STATS
from drf_spectacular.settings import spectacular_settings
from drf_spectacular.validation import validate_schema
from openpyxl import load_workbook
from parameterized import parameterized
from rest_framework import status
from rest_framework.authtoken.models import Token
from rest_framework.mixins import (
    CreateModelMixin,
    DestroyModelMixin,
    ListModelMixin,
    RetrieveModelMixin,
    UpdateModelMixin,
)
from rest_framework.test import APIClient

from dojo.announcement.api.views import AnnouncementViewSet
from dojo.api_v2.mixins import DeletePreviewModelMixin
from dojo.api_v2.prefetch import PrefetchListMixin, PrefetchRetrieveMixin
from dojo.api_v2.prefetch.utils import get_prefetchable_fields
from dojo.api_v2.views import (
    AppAnalysisViewSet,
    ConfigurationPermissionViewSet,
    ImportLanguagesView,
    ImportScanView,
    JiraInstanceViewSet,
    JiraIssuesViewSet,
    JiraProjectViewSet,
    LanguageTypeViewSet,
    LanguageViewSet,
    NotesViewSet,
    NoteTypeViewSet,
    SonarqubeIssueViewSet,
)
from dojo.asset.api.views import (
    AssetViewSet,
)
from dojo.authorization.roles_permissions import Permissions, permission_to_action
from dojo.development_environment.api.views import DevelopmentEnvironmentViewSet
from dojo.endpoint.api.views import EndpointStatusViewSet, EndPointViewSet
from dojo.engagement.api.views import EngagementViewSet
from dojo.finding.api.views import (
    BurpRawRequestResponseViewSet,
    FindingTemplatesViewSet,
    FindingViewSet,
)
from dojo.jira.forms import JIRAFindingForm
from dojo.location.api.endpoint_compat import V3EndpointCompatibleViewSet, V3EndpointStatusCompatibleViewSet
from dojo.location.api.views import LocationFindingReferenceViewSet, LocationProductReferenceViewSet, LocationViewSet
from dojo.location.models import Location, LocationFindingReference, LocationProductReference
from dojo.models import (
    Announcement,
    App_Analysis,
    BurpRawRequestResponse,
    Development_Environment,
    Dojo_User,
    DojoMeta,
    Endpoint,
    Endpoint_Status,
    Engagement,
    FileUpload,
    Finding,
    Finding_Group,
    Finding_Template,
    JIRA_Instance,
    JIRA_Issue,
    JIRA_Project,
    Language_Type,
    Languages,
    Note_Type,
    NoteHistory,
    Notes,
    Notification_Webhooks,
    Notifications,
    Product,
    Product_Type,
    Risk_Acceptance,
    Sonarqube_Issue,
    Sonarqube_Issue_Transition,
    Test,
    Test_Type,
    User,
    UserContactInfo,
)
from dojo.notes.api.serializer import NoteSerializer
from dojo.notifications.api.views import NotificationsViewSet, NotificationWebhooksViewSet
from dojo.organization.api.views import (
    OrganizationViewSet,
)
from dojo.product.api.views import ProductViewSet
from dojo.product_type.api.views import ProductTypeViewSet
from dojo.query_hooks import _DEFAULT_QUERYSET_FILTERS, register_default_queryset_filter  # noqa: PLC2701
from dojo.reports.ui.views import CSVExportView, ExcelExportView
from dojo.risk_acceptance.api.views import RiskAcceptanceViewSet
from dojo.test.api.views import TestsViewSet, TestTypesViewSet
from dojo.url.api.views import URLViewSet
from dojo.url.models import URL
from dojo.user.api.views import UserContactInfoViewSet, UsersViewSet

from .dojo_test_case import (
    DojoAPITestCase,
    get_unit_tests_scans_path,
    skip_unless_v2,
    skip_unless_v3,
    versioned_fixtures,
)

logger = logging.getLogger(__name__)

BASE_API_URL = "/api/v2"

TYPE_OBJECT = "object"  #:
TYPE_STRING = "string"  #:
TYPE_NUMBER = "number"  #:
TYPE_INTEGER = "integer"  #:
TYPE_BOOLEAN = "boolean"  #:
TYPE_ARRAY = "array"  #:
TYPE_FILE = "file"  #:

IMPORTER_MOCK_RETURN_VALUE = None, 0, 0, 0, 0, 0, MagicMock()
REIMPORTER_MOCK_RETURN_VALUE = None, 0, 0, 0, 0, 0, MagicMock()


@functools.cache
def get_open_api3_json_schema():
    generator_class = spectacular_settings.DEFAULT_GENERATOR_CLASS
    generator = generator_class()
    schema = generator.get_schema(request=None, public=True)
    GENERATOR_STATS.emit_summary()

    validate_schema(schema)

    return schema


def skipIfNotSubclass(baseclass):
    def decorate(f):
        def wrapper(self, *args, **kwargs):
            if not issubclass(self.viewset, baseclass):
                self.skipTest(f"This view does not inherit from {baseclass}")
            else:
                f(self, *args, **kwargs)
        return wrapper
    return decorate


def format_url(path):
    return f"{BASE_API_URL}{path}"


def refresh_open_api3_json_schema():
    get_open_api3_json_schema.cache_clear()


class SchemaChecker:
    def __init__(self, components):
        self._prefix = []
        self._has_failed = False
        self._components = components
        self._errors = []

    def _register_error(self, error):
        self._errors += [error]

    def _check_or_fail(self, condition, message):
        if not condition:
            self._has_failed = True
            self._register_error(message)
            # print(message)

    def _get_prefix(self):
        return "#".join(self._prefix)

    def _push_prefix(self, prefix):
        self._prefix += [prefix]

    def _pop_prefix(self):
        self._prefix = self._prefix if len(self._prefix) == 0 else self._prefix[:-1]

    def _resolve_if_ref(self, schema):
        if "$ref" not in schema:
            return schema

        ref_name = schema["$ref"]
        ref_name = ref_name[ref_name.rfind("/") + 1:]
        return self._components["schemas"][ref_name]

    def _check_has_required_fields(self, required_fields, obj):
        # if not required_fields:
        #     print('no required fields')

        for required_field in required_fields:
            # passwords are writeOnly, but this is not supported by Swagger / OpenAPIv2
            # TODO: check this for OpenAPI3
            if required_field != "password":
                # print('checking field: ', required_field)
                field = f"{self._get_prefix()}#{required_field}"
                self._check_or_fail(obj is not None and required_field in obj, f"{field} is required but was not returned")

    def _check_type(self, schema, obj):
        if "type" not in schema:
            # TODO: implement OneOf / AllOff  (enums)
            # Engagement
            # "status": {
            #     "nullable": true,
            #     "oneOf": [
            #         {
            #             "$ref": "#/components/schemas/StatusEnum"
            #         },
            #         {
            #             "$ref": "#/components/schemas/NullEnum"
            #         }
            #     ]
            # },

            # "StatusEnum": {
            #     "enum": [
            #         "Not Started",
            #         "Blocked",
            #         "Cancelled",
            #         "Completed",
            #         "In Progress",
            #         "On Hold",
            #         "Waiting for Resource"
            #     ],
            #     "type": "string"
            # },
            return schema
        schema_type = schema["type"]
        is_nullable = schema.get("x-nullable", False) or schema.get("readOnly", False)

        def _check_helper(check):
            self._check_or_fail(check, f"{self._get_prefix()} should be of type {schema_type} but value was of type {type(obj)}")

        if obj is None:
            self._check_or_fail(is_nullable, f"{self._get_prefix()} is not nullable yet the value returned was null")
            return None
        if schema_type == TYPE_BOOLEAN:
            _check_helper(isinstance(obj, bool))
            return None
        if schema_type == TYPE_INTEGER:
            _check_helper(isinstance(obj, int))
            return None
        if schema_type == TYPE_NUMBER:
            _check_helper(obj.isdecimal())
            return None
        if schema_type == TYPE_ARRAY:
            _check_helper(isinstance(obj, list))
            return None
        if schema_type == TYPE_OBJECT:
            _check_helper(isinstance(obj, OrderedDict | dict))
            return None
        if schema_type == TYPE_STRING:
            _check_helper(isinstance(obj, str))
            return None
        # Default case
        _check_helper(check=False)
        return None

        # print('_check_type ok for: %s: %s' % (schema, obj))

    def _with_prefix(self, prefix, callable_function, *args):
        self._push_prefix(prefix)
        callable_function(*args)
        self._pop_prefix()

    def check(self, schema, obj):
        def _check(schema, obj):
            # Convert sets to lists to streamline checks
            if "type" in schema and schema["type"] is TYPE_ARRAY and isinstance(obj, set):
                obj = list(obj)

            schema = self._resolve_if_ref(schema)
            self._check_type(schema, obj)

            required_fields = schema.get("required", [])
            self._check_has_required_fields(required_fields, obj)

            if obj is None:
                return

            properties = schema.get("properties", None)

            if properties is not None:
                for name, prop in properties.items():
                    obj_child = obj.get(name, None)
                    if obj_child is not None:
                        # print('checking child: ', name, obj_child)
                        # self._with_prefix(name, _check, prop, obj_child)
                        _check(prop, obj_child)

                for child_name in obj:
                    # TODO: prefetch mixins not picked up by spectcular?
                    if child_name != "prefetch":
                        if not properties or child_name not in properties:
                            self._has_failed = True
                            self._register_error(f'unexpected property "{child_name}" found')

            additional_properties = schema.get("additionalProperties", None)
            if additional_properties is not None:
                for name, obj_child in obj.items():
                    self._with_prefix(f"additionalProp<{name}>", _check, additional_properties, obj_child)

            # TODO: implement support for enum / OneOff / AllOff
            if "type" in schema and schema["type"] is TYPE_ARRAY:
                items_schema = schema["items"]
                for index in range(len(obj)):
                    self._with_prefix(f"item{index}", _check, items_schema, obj[index])

        self._has_failed = False
        self._errors = []
        self._prefix = []
        _check(schema, obj)
        if self._has_failed:
            raise AssertionError("\n" + "\n".join(self._errors) + "\nFailed with " + str(len(self._errors)) + " errors")


class TestType(Enum):
    STANDARD = 1
    OBJECT_PERMISSIONS = 2
    CONFIGURATION_PERMISSIONS = 3


class BaseClass:
    class RESTEndpointTest(DojoAPITestCase):
        NOT_AUTHORIZED_USER_ID = 3
        GLOBAL_READER_USER_ID = 5
        GLOBAL_WRITER_USER_ID = 7
        GLOBAL_OWNER_USER_ID = 6

        def __init__(self, *args, **kwargs):
            DojoAPITestCase.__init__(self, *args, **kwargs)

        def _get_client(self, user_criteria: dict) -> None:
            testuser = User.objects.get(**user_criteria)
            token = Token.objects.get(user=testuser)
            self.client = APIClient()
            self.client.credentials(HTTP_AUTHORIZATION="Token " + token.key)

        def setUp(self):
            self._get_client({"username": "admin"})
            self.url = reverse(self.viewname + "-list")
            self.schema = get_open_api3_json_schema()

        def setUp_not_authorized(self):
            self._get_client({"id": self.NOT_AUTHORIZED_USER_ID})

        def setUp_global_reader(self):
            self._get_client({"id": self.GLOBAL_READER_USER_ID})

        def setUp_global_writer(self):
            self._get_client({"id": self.GLOBAL_WRITER_USER_ID})

        def setUp_global_owner(self):
            self._get_client({"id": self.GLOBAL_OWNER_USER_ID})

        def check_schema(self, schema, obj):
            schema_checker = SchemaChecker(self.schema["components"])
            # print(vars(schema_checker))
            schema_checker.check(self.schema, obj)

        def check_schema_response(self, method, status_code, response, *, detail=False):
            detail_path = "{id}/" if detail else ""
            endpoints_schema = self.schema["paths"][format_url(f"/{self.endpoint_path}/{detail_path}")]
            schema = endpoints_schema[method]["responses"][status_code]["content"]["application/json"]["schema"]
            obj = response.data
            self.check_schema(schema, obj)

    class RetrieveRequestTest(RESTEndpointTest):
        @skipIfNotSubclass(RetrieveModelMixin)
        def test_detail(self):
            current_objects = self.client.get(self.url, format="json").data
            relative_url = self.url + "{}/".format(current_objects["results"][0]["id"])
            response = self.client.get(relative_url)
            self.assertEqual(200, response.status_code, response.content[:1000])
            # sensitive data must be set to write_only so those are not returned in the response
            # https://github.com/DefectDojo/django-DefectDojo/security/advisories/GHSA-8q8j-7wc4-vjg5
            self.assertNotIn("password", response.data)
            self.assertNotIn("ssh", response.data)
            self.assertNotIn("api_key", response.data)

            self.check_schema_response("get", "200", response, detail=True)

        @skipIfNotSubclass(PrefetchRetrieveMixin)
        def test_detail_prefetch(self):
            # print("=======================================================")
            prefetchable_fields = [x[0] for x in get_prefetchable_fields(self.viewset.serializer_class)]

            current_objects = self.client.get(self.url, format="json").data
            relative_url = self.url + "{}/".format(current_objects["results"][0]["id"])
            response = self.client.get(relative_url, data={
                "prefetch": ",".join(prefetchable_fields),
            })

            self.assertEqual(200, response.status_code)
            obj = response.data
            self.assertIn("prefetch", obj)

            for field in prefetchable_fields:
                field_value = obj.get(field, None)
                if field_value is None:
                    continue

                self.assertIn(field, obj["prefetch"])
                values = field_value if isinstance(field_value, list) else [field_value]

                for value in values:
                    self.assertIn(value, obj["prefetch"][field])

            # TODO: add schema check

        @skipIfNotSubclass(RetrieveModelMixin)
        def test_detail_object_not_authorized(self):
            if self.test_type != TestType.OBJECT_PERMISSIONS:
                self.skipTest("Authorization is not object based")

            self.setUp_not_authorized()

            current_objects = self.endpoint_model.objects.all()
            relative_url = self.url + f"{current_objects[0].id}/"
            response = self.client.get(relative_url)
            self.assertEqual(404, response.status_code, response.content[:1000])

        @skipIfNotSubclass(RetrieveModelMixin)
        def test_detail_configuration_not_authorized(self):
            if self.test_type != TestType.CONFIGURATION_PERMISSIONS:
                self.skipTest("Authorization is not configuration based")

            self.setUp_not_authorized()

            current_objects = self.endpoint_model.objects.all()
            relative_url = self.url + f"{current_objects[0].id}/"
            response = self.client.get(relative_url)
            self.assertEqual(403, response.status_code, response.content[:1000])

    class ListRequestTest(RESTEndpointTest):
        @skipIfNotSubclass(ListModelMixin)
        def test_list(self):
            # print(get_open_api3_json_schema())
            # validator = ResponseValidator(spec)

            check_for_tags = False
            if hasattr(self.endpoint_model, "tags") and self.payload and self.payload.get("tags", None):
                # create a new instance first to make sure there's at least 1 instance with tags set by payload to trigger tag handling code
                logger.debug("creating model with endpoints: %s", self.payload)
                response = self.client.post(self.url, self.payload)
                self.assertEqual(201, response.status_code, response.content[:1000])

                # print('response:', response.content[:1000])
                check_for_id = response.data["id"]
                # print('id: ', check_for_id)
                check_for_tags = self.payload.get("tags", None)

            response = self.client.get(self.url, format="json")
            # print('response')
            # print(vars(response))

            # print('response.data')
            # print(response.data)
            # tags must be present in last entry, the one we created
            if check_for_tags:
                tags_found = False
                for result in response.data["results"]:
                    if result["id"] == check_for_id:
                        # logger.debug('result.tags: %s', result.get('tags', ''))
                        self.assertEqual(len(check_for_tags), len(result.get("tags", None)))
                        for tag in check_for_tags:
                            # logger.debug('looking for tag %s in tag list %s', tag, result['tags'])
                            self.assertIn(tag, result["tags"])
                        tags_found = True
                self.assertTrue(tags_found)

            self.assertEqual(200, response.status_code, response.content[:1000])

            self.check_schema_response("get", "200", response)

        @skipIfNotSubclass(PrefetchListMixin)
        def test_list_prefetch(self):
            prefetchable_fields = [x[0] for x in get_prefetchable_fields(self.viewset.serializer_class)]

            response = self.client.get(self.url, data={
                "prefetch": ",".join(prefetchable_fields),
            })

            self.assertEqual(200, response.status_code)
            objs = response.data
            self.assertIn("results", objs)
            self.assertIn("prefetch", objs)

            for obj in objs["results"]:
                for field in prefetchable_fields:
                    field_value = obj.get(field, None)
                    if field_value is None:
                        continue

                    self.assertIn(field, objs["prefetch"])
                    values = field_value if isinstance(field_value, list) else [field_value]

                    for value in values:
                        clean_value = value["id"] if not isinstance(value, int) else value
                        self.assertIn(clean_value, objs["prefetch"][field])

            # TODO: add schema check

        @skipIfNotSubclass(ListModelMixin)
        def test_list_object_not_authorized(self):
            if self.test_type != TestType.OBJECT_PERMISSIONS:
                self.skipTest("Authorization is not object based")

            self.setUp_not_authorized()

            response = self.client.get(self.url, format="json")
            self.assertFalse(response.data["results"])
            self.assertEqual(200, response.status_code, response.content[:1000])

        @skipIfNotSubclass(ListModelMixin)
        def test_list_configuration_not_authorized(self):
            if self.test_type != TestType.CONFIGURATION_PERMISSIONS:
                self.skipTest("Authorization is not configuration based")

            self.setUp_not_authorized()

            response = self.client.get(self.url, format="json")
            self.assertEqual(403, response.status_code, response.content[:1000])

    class CreateRequestTest(RESTEndpointTest):
        @skipIfNotSubclass(CreateModelMixin)
        def test_create(self):
            length = self.endpoint_model.objects.count()
            response = self.client.post(self.url, self.payload)
            logger.debug("test_create_response:")
            logger.debug(response)
            logger.debug(response.data)
            self.assertEqual(201, response.status_code, response.content[:1000])
            self.assertEqual(self.endpoint_model.objects.count(), length + 1)

            if hasattr(self.endpoint_model, "tags") and self.payload and self.payload.get("tags", None):
                self.assertEqual(len(self.payload.get("tags")), len(response.data.get("tags", None)))
                for tag in self.payload.get("tags"):
                    # logger.debug('looking for tag %s in tag list %s', tag, response.data['tags'])
                    self.assertIn(tag, response.data["tags"])

            self.check_schema_response("post", "201", response)

        @skipIfNotSubclass(CreateModelMixin)
        @patch("dojo.authorization.api_permissions.user_has_permission")
        def test_create_object_not_authorized(self, mock):
            if self.test_type != TestType.OBJECT_PERMISSIONS:
                self.skipTest("Authorization is not object based")

            mock.return_value = False

            response = self.client.post(self.url, self.payload)
            self.assertEqual(403, response.status_code, response.content[:1000])
            mock.assert_called_with(User.objects.get(username="admin"),
                ANY,
                permission_to_action(self.permission_create))

        @skipIfNotSubclass(CreateModelMixin)
        def test_create_configuration_not_authorized(self):
            if self.test_type != TestType.CONFIGURATION_PERMISSIONS:
                self.skipTest("Authorization is not configuration based")

            self.setUp_not_authorized()

            response = self.client.post(self.url, self.payload)
            self.assertEqual(403, response.status_code, response.content[:1000])

    class UpdateRequestTest(RESTEndpointTest):
        @skipIfNotSubclass(UpdateModelMixin)
        def test_update(self):
            current_objects = self.client.get(self.url, format="json").data
            relative_url = self.url + "{}/".format(current_objects["results"][0]["id"])
            response = self.client.patch(relative_url, self.update_fields)
            self.assertEqual(200, response.status_code, response.content[:1000])

            self.check_schema_response("patch", "200", response, detail=True)

            for key, value in self.update_fields.items():
                # some exception as push_to_jira has been implemented strangely in the update methods in the api
                if key not in {"push_to_jira", "ssh", "password", "api_key"}:
                    # Convert data to sets to avoid problems with lists
                    clean_value = set(value) if isinstance(value, list) else value
                    if isinstance(response.data[key], list):
                        response_data = set(response.data[key])
                    else:
                        response_data = response.data[key]
                    self.assertEqual(clean_value, response_data)

            self.assertNotIn("push_to_jira", response.data)
            self.assertNotIn("ssh", response.data)
            self.assertNotIn("password", response.data)
            self.assertNotIn("api_key", response.data)

            if hasattr(self.endpoint_model, "tags") and self.update_fields and self.update_fields.get("tags", None):
                self.assertEqual(len(self.update_fields.get("tags")), len(response.data.get("tags", None)))
                for tag in self.update_fields.get("tags"):
                    logger.debug("looking for tag %s in tag list %s", tag, response.data["tags"])
                    self.assertIn(tag, response.data["tags"])

            response = self.client.put(
                relative_url, self.payload)
            self.assertEqual(200, response.status_code, response.content[:1000])

            self.check_schema_response("put", "200", response, detail=True)

        @skipIfNotSubclass(UpdateModelMixin)
        @patch("dojo.authorization.api_permissions.user_has_permission")
        def test_update_object_not_authorized(self, mock):
            if self.test_type != TestType.OBJECT_PERMISSIONS:
                self.skipTest("Authorization is not object based")

            mock.return_value = False

            current_objects = self.client.get(self.url, format="json").data
            relative_url = self.url + "{}/".format(current_objects["results"][0]["id"])

            if self.endpoint_model == Endpoint_Status:
                permission_object = Endpoint.objects.get(id=current_objects["results"][0]["endpoint"])
            elif self.endpoint_model in {JIRA_Issue, LocationFindingReference}:
                permission_object = Finding.objects.get(id=current_objects["results"][0]["finding"])
            elif self.endpoint_model == LocationProductReference:
                permission_object = Product.objects.get(id=current_objects["results"][0]["product"])
            else:
                permission_object = self.permission_check_class.objects.get(id=current_objects["results"][0]["id"])

            response = self.client.patch(relative_url, self.update_fields)
            self.assertEqual(403, response.status_code, response.content[:1000])
            mock.assert_called_with(User.objects.get(username="admin"),
                permission_object,
                permission_to_action(self.permission_update))

            response = self.client.put(relative_url, self.payload)
            self.assertEqual(403, response.status_code, response.content[:1000])
            mock.assert_called_with(User.objects.get(username="admin"),
                permission_object,
                permission_to_action(self.permission_update))

        @skipIfNotSubclass(UpdateModelMixin)
        def test_update_configuration_not_authorized(self):
            if self.test_type != TestType.CONFIGURATION_PERMISSIONS:
                self.skipTest("Authorization is not configuration based")

            self.setUp_not_authorized()

            current_objects = self.endpoint_model.objects.all()
            relative_url = self.url + f"{current_objects[0].id}/"

            response = self.client.patch(relative_url, self.update_fields)
            self.assertEqual(403, response.status_code, response.content[:1000])

            response = self.client.put(relative_url, self.payload)
            self.assertEqual(403, response.status_code, response.content[:1000])

    class DeleteRequestTest(RESTEndpointTest):
        @skipIfNotSubclass(DestroyModelMixin)
        def test_delete(self):
            if delete_id := getattr(self, "delete_id", None):
                relative_url = f"{self.url}{delete_id}/"
            else:
                current_objects = self.client.get(self.url, format="json").data
                relative_url = f"{self.url}{current_objects['results'][-1]['id']}/"
            response = self.client.delete(relative_url)
            self.assertEqual(204, response.status_code, response.content[:1000])

        @skipIfNotSubclass(DeletePreviewModelMixin)
        def test_delete_preview(self):
            if delete_id := getattr(self, "delete_id", None):
                relative_url = f"{self.url}{delete_id}/delete_preview/"
            else:
                current_objects = self.client.get(self.url, format="json").data
                relative_url = f"{self.url}{current_objects['results'][0]['id']}/delete_preview/"

            response = self.client.get(relative_url)
            # print('delete_preview response.data')
            self.assertEqual(200, response.status_code, response.content[:1000])

            self.check_schema_response("get", "200", response, detail=True)

            self.assertNotIn("push_to_jira", response.data)
            self.assertNotIn("password", response.data)
            self.assertNotIn("ssh", response.data)
            self.assertNotIn("api_key", response.data)

            self.assertIsInstance(response.data["results"], list)
            self.assertGreater(len(response.data["results"]), 0, "Length: {}".format(len(response.data["results"])))

            for obj in response.data["results"]:
                self.assertIsInstance(obj, dict)
                self.assertEqual(len(obj), 3)
                self.assertIsInstance(obj["model"], str)
                if obj["id"]:  # It needs to be None or int
                    self.assertIsInstance(obj["id"], int)
                self.assertIsInstance(obj["name"], str)

            self.assertEqual(self.deleted_objects, len(response.data["results"]), response.content)

        @skipIfNotSubclass(DestroyModelMixin)
        @patch("dojo.authorization.api_permissions.user_has_permission")
        def test_delete_object_not_authorized(self, mock):
            if self.test_type != TestType.OBJECT_PERMISSIONS:
                self.skipTest("Authorization is not object based")

            mock.return_value = False

            current_objects = self.client.get(self.url, format="json").data
            relative_url = self.url + "{}/".format(current_objects["results"][0]["id"])
            self.client.delete(relative_url)

            if self.endpoint_model == Endpoint_Status:
                permission_object = Endpoint.objects.get(id=current_objects["results"][0]["endpoint"])
            elif self.endpoint_model in {JIRA_Issue, LocationFindingReference}:
                permission_object = Finding.objects.get(id=current_objects["results"][0]["finding"])
            elif self.endpoint_model == LocationProductReference:
                permission_object = Product.objects.get(id=current_objects["results"][0]["product"])
            else:
                permission_object = self.permission_check_class.objects.get(id=current_objects["results"][0]["id"])

            mock.assert_called_with(User.objects.get(username="admin"),
                permission_object,
                permission_to_action(self.permission_delete))

        @skipIfNotSubclass(DestroyModelMixin)
        def test_delete_configuration_not_authorized(self):
            if self.test_type != TestType.CONFIGURATION_PERMISSIONS:
                self.skipTest("Authorization is not configuration based")

            self.setUp_not_authorized()

            if delete_id := getattr(self, "delete_id", None):
                relative_url = self.url + f"{delete_id}/"
            else:
                current_objects = self.endpoint_model.objects.all()
                relative_url = self.url + f"{current_objects[0].id}/"
            response = self.client.delete(relative_url)
            self.assertEqual(403, response.status_code, response.content[:1000])

    class BaseClassTest(
        RetrieveRequestTest,
        ListRequestTest,
        CreateRequestTest,
        UpdateRequestTest,
        DeleteRequestTest,
    ):
        pass

    class MemberEndpointTest(BaseClassTest):
        def test_update(self):
            current_objects = self.client.get(self.url, format="json").data
            relative_url = self.url + "{}/".format(current_objects["results"][0]["id"])
            response = self.client.patch(relative_url, self.update_fields)
            self.assertEqual(405, response.status_code, response.content[:1000])

            response = self.client.put(
                relative_url, self.payload)
            self.assertEqual(200, response.status_code, response.content[:1000])
            self.check_schema_response("put", "200", response, detail=True)

        @skipIfNotSubclass(UpdateModelMixin)
        @patch("dojo.authorization.api_permissions.user_has_permission")
        def test_update_object_not_authorized(self, mock):
            if self.test_type != TestType.OBJECT_PERMISSIONS:
                self.skipTest("Authorization is not object based")

            mock.return_value = False

            current_objects = self.client.get(self.url, format="json").data
            relative_url = self.url + "{}/".format(current_objects["results"][0]["id"])

            response = self.client.put(relative_url, self.payload)
            self.assertEqual(403, response.status_code, response.content[:1000])
            mock.assert_called_with(User.objects.get(username="admin"),
                self.permission_check_class.objects.get(id=current_objects["results"][0]["id"]),
                permission_to_action(self.permission_update))

    class AuthenticatedViewTest(BaseClassTest):
        @skipIfNotSubclass(ListModelMixin)
        def test_list_configuration_not_authorized(self):
            if self.test_type != TestType.CONFIGURATION_PERMISSIONS:
                self.skipTest("Authorization is not configuration based")

            self.setUp_not_authorized()

            response = self.client.get(self.url, format="json")
            self.assertEqual(200, response.status_code, response.content[:1000])

        @skipIfNotSubclass(RetrieveModelMixin)
        def test_detail_configuration_not_authorized(self):
            if self.test_type != TestType.CONFIGURATION_PERMISSIONS:
                self.skipTest("Authorization is not configuration based")

            self.setUp_not_authorized()

            current_objects = self.endpoint_model.objects.all()
            relative_url = self.url + f"{current_objects[0].id}/"
            response = self.client.get(relative_url)
            self.assertEqual(200, response.status_code, response.content[:1000])

    class RelatedObjectsTest(BaseClassTest):
        @skip(
            "Legacy authorization: Global_Role(Reader) is inert and the test "
            "user has no Product_Member / authorized_users entry, so the "
            "list endpoint returns no objects. The test asserts the RBAC-era "
            "claim that 'Reader can view + add notes' which doesn't translate "
            "to legacy semantics (membership is single-bit; non-members are "
            "hidden via 404).",
        )
        def test_notes_can_be_added_by_users_with_read_only_permissions(self):
            self.setUp_global_reader()
            response = self.client.get(self.url, format="json")
            self.assertEqual(200, response.status_code, response.content[:1000])
            engagement_id = response.data["results"][0]["id"]
            # Attempt to add a note with reader permissions
            relative_url = f"{self.url}{engagement_id}/notes/"
            response = self.client.post(relative_url, {"entry": "string"})
            self.assertEqual(201, response.status_code, response.content[:1000])

        @parameterized.expand(
            [
                ("files", {"title": "test"}),
                ("tags", {"tags": ["apple", "banana", "cherry"]}),
            ],
        )
        def test_related_objects(self, related_object_path, payload):
            """
            Tests that BaseRelatedObjectPermission enforces the permissions not associated
            with the base object. For example, even though a request to add a tag to an
            engagement is a POST, we do not need engagement add permissions, but rather
            engagement edit permissions since that is what is defined in the
            UserHasEngagementRelatedObjectPermission class
            """
            # Legacy authorization collapses Reader/Writer per-product, so
            # the RBAC distinction this test asserts (Reader 403 / Writer 200)
            # doesn't exist. Cross-product IDOR is still covered by
            # test_permissions_audit.
            self.skipTest("Obsolete under legacy: Reader/Writer collapse to single-bit membership.")
            self.setUp_global_reader()
            # Skip tags for engagement and tests
            if related_object_path == "tags" and self.endpoint_model in {Engagement, Test}:
                return
            # Get an object
            response = self.client.get(self.url, format="json")
            self.assertEqual(200, response.status_code, response.content[:1000])
            object_id = response.data["results"][0]["id"]
            # Attempt to add a related object
            relative_url = f"{self.url}{object_id}/{related_object_path}/"
            response = self.client.post(relative_url, payload)
            self.assertEqual(403, response.status_code, response.content[:1000])
            # Now switch to a user with edit permissions (but not create)
            self.setUp_global_writer()
            # Retry adding the related object
            if related_object_path == "files":
                # Convert bytes to a mock uploaded file
                response = self.client.post(
                    relative_url,
                    {
                        "file": SimpleUploadedFile(
                            name="test_file.txt",
                            content=b"empty",
                            content_type="text/plain",
                        ),
                        **payload,
                    },
                )
            else:
                response = self.client.post(relative_url, payload)
            self.assertIn(response.status_code, [200, 201], response.content[:1000])


@versioned_fixtures
class AppAnalysisTest(BaseClass.BaseClassTest):
    fixtures = ["dojo_testdata.json"]

    def __init__(self, *args, **kwargs):
        self.endpoint_model = App_Analysis
        self.endpoint_path = "technologies"
        self.viewname = "app_analysis"
        self.viewset = AppAnalysisViewSet
        self.payload = {
            "product": 1,
            "name": "Tomcat",
            "user": 1,
            "confidence": 100,
            "version": "8.5.1",
            "icon": "",
            "website": "",
            "website_found": "",
            "created": "2018-08-16T16:58:23.908Z",
        }
        self.update_fields = {"version": "9.0"}
        self.test_type = TestType.OBJECT_PERMISSIONS
        self.permission_check_class = Product
        self.permission_create = Permissions.Technology_Add
        self.permission_update = Permissions.Technology_Edit
        self.permission_delete = Permissions.Technology_Delete
        self.deleted_objects = 1
        BaseClass.RESTEndpointTest.__init__(self, *args, **kwargs)


@versioned_fixtures
class FindingCloseAPITest(DojoAPITestCase):
    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        testuser = User.objects.get(username="admin")
        token = Token.objects.get(user=testuser)
        self.client = APIClient()
        self.client.credentials(HTTP_AUTHORIZATION=f"Token {token.key}")
        self.admin = testuser

    def _close_url(self, finding_id: int) -> str:
        return f"/api/v2/findings/{finding_id}/close/"

    def test_close_finding_basic(self):
        finding = Finding.objects.get(id=7)
        response = self.client.post(self._close_url(finding.id), {"is_mitigated": True}, format="json")
        self.assertEqual(200, response.status_code, response.content[:1000])

        finding.refresh_from_db()
        self.assertTrue(finding.is_mitigated)
        self.assertFalse(finding.active)
        self.assertIsNotNone(finding.mitigated)
        self.assertEqual(finding.mitigated_by, self.admin)
        self.assertFalse(finding.under_review)
        self.assertEqual(finding.last_reviewed, finding.mitigated)

    def test_close_finding_without_is_mitigated_closes_as_mitigated(self):
        finding = Finding.objects.get(id=7)
        response = self.client.post(self._close_url(finding.id), {}, format="json")
        self.assertEqual(200, response.status_code, response.content[:1000])

        finding.refresh_from_db()
        self.assertTrue(finding.is_mitigated)
        self.assertFalse(finding.active)
        self.assertIsNotNone(finding.mitigated)
        self.assertEqual(finding.mitigated_by, self.admin)

    def test_close_finding_without_is_mitigated_form_data_closes_as_mitigated(self):
        finding = Finding.objects.get(id=7)
        response = self.client.post(self._close_url(finding.id), {"note": "Closed by API"}, format="multipart")
        self.assertEqual(200, response.status_code, response.content[:1000])

        finding.refresh_from_db()
        self.assertTrue(finding.is_mitigated)
        self.assertFalse(finding.active)

    def test_close_finding_with_is_mitigated_false_is_kept(self):
        finding = Finding.objects.get(id=7)
        response = self.client.post(self._close_url(finding.id), {"is_mitigated": False}, format="json")
        self.assertEqual(200, response.status_code, response.content[:1000])

        finding.refresh_from_db()
        self.assertFalse(finding.is_mitigated)
        self.assertFalse(finding.active)

    def test_close_finding_with_note_and_mitigated_by_admin(self):
        finding = Finding.objects.get(id=7)
        note_type = Note_Type.objects.first()
        with patch("dojo.finding.helper.can_edit_mitigated_data", return_value=True):
            payload = {
                "is_mitigated": True,
                "note": "Closed by API",
                "note_type": note_type.id if note_type else None,
                "mitigated_by": self.admin.id,
            }
            response = self.client.post(self._close_url(finding.id), payload, format="json")
            self.assertEqual(200, response.status_code, response.content[:1000])

        finding.refresh_from_db()
        self.assertTrue(finding.notes.exists())
        latest_note = finding.notes.order_by("-date").first()
        self.assertIsNotNone(latest_note)
        self.assertIn("Closed by API", latest_note.entry)
        self.assertEqual(latest_note.author, self.admin)
        self.assertEqual(finding.mitigated.date(), latest_note.date.date())

    def test_close_finding_rejects_unauthorized_mitigated_by(self):
        finding = Finding.objects.get(id=7)
        payload = {"is_mitigated": True, "mitigated_by": self.admin.id}
        # With default settings, admin cannot edit mitigated_by unless EDITABLE_MITIGATED_DATA is enabled
        response = self.client.post(self._close_url(finding.id), payload, format="json")
        self.assertEqual(400, response.status_code, response.content[:1000])
        self.assertIn("mitigated_by", response.data)

    def test_close_finding_pushes_note_to_jira_when_configured(self):
        finding = Finding.objects.get(id=7)
        with patch("dojo.jira.helper.add_comment") as add_comment_mock, \
             patch("dojo.jira.helper.is_push_all_issues", return_value=True), \
             patch.object(Finding, "has_jira_issue", new_callable=PropertyMock, return_value=True):
            payload = {
                "is_mitigated": True,
                "note": "Closed by API and pushed to Jira",
            }
            response = self.client.post(self._close_url(finding.id), payload, format="json")
            self.assertEqual(200, response.status_code, response.content[:1000])
        self.assertTrue(add_comment_mock.called)


@versioned_fixtures
class FindingVerifyAPITest(DojoAPITestCase):
    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        testuser = User.objects.get(username="admin")
        token = Token.objects.get(user=testuser)
        self.client = APIClient()
        self.client.credentials(HTTP_AUTHORIZATION=f"Token {token.key}")
        self.admin = testuser

    def _verify_url(self, finding_id: int) -> str:
        return f"/api/v2/findings/{finding_id}/verify/"

    def test_verify_finding_basic(self):
        finding = Finding.objects.get(id=7)
        response = self.client.post(self._verify_url(finding.id), {"note": "Marked verified"}, format="json")
        self.assertEqual(200, response.status_code, response.content[:1000])

        finding.refresh_from_db()
        self.assertTrue(finding.verified)
        self.assertEqual(finding.last_reviewed_by, self.admin)
        self.assertTrue(finding.notes.filter(entry__icontains="Marked verified").exists())

    def test_verify_finding_invalid_payload(self):
        finding = Finding.objects.get(id=7)
        # note_type specified but invalid id
        response = self.client.post(self._verify_url(finding.id), {"note_type": 9999}, format="json")
        self.assertEqual(400, response.status_code, response.content[:1000])


@versioned_fixtures
class ReportGenerateFormatAPITest(DojoAPITestCase):
    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        testuser = User.objects.get(username="admin")
        token = Token.objects.get(user=testuser)
        self.client = APIClient()
        self.client.credentials(HTTP_AUTHORIZATION=f"Token {token.key}")

    def _product_report_url(self):
        return "/api/v2/products/1/generate_report/"

    def test_generate_report_defaults_to_json(self):
        response = self.client.post(self._product_report_url(), {}, format="json")

        self.assertEqual(status.HTTP_200_OK, response.status_code, response.content[:1000])
        self.assertIn("findings", response.data)

    def test_generate_report_returns_html(self):
        response = self.client.post(
            self._product_report_url(),
            {"report_type": "HTML"},
            format="json",
        )

        self.assertEqual(status.HTTP_200_OK, response.status_code, response.content[:1000])
        self.assertIn("text/html", response["Content-Type"])

    def test_generate_report_returns_csv(self):
        response = self.client.post(
            self._product_report_url(),
            {"report_type": "CSV"},
            format="json",
        )

        self.assertEqual(status.HTTP_200_OK, response.status_code, response.content[:1000])
        self.assertIn("text/csv", response["Content-Type"])
        self.assertIn(
            "attachment; filename=product_1_findings.csv",
            response["Content-Disposition"],
        )
        lines = response.content.decode("utf-8").splitlines()
        self.assertTrue(len(lines) > 0)
        self.assertNotIn("DEDUPLICATION_FIELDS", lines[0])
        self.assertNotIn("DEDUPLICATION_DEFERRED_FIELDS", lines[0])

    def test_generate_report_csv_empty_result_has_header_row(self):
        # Product 3 has no findings in dojo_testdata, so the export has no rows.
        response = self.client.post(
            "/api/v2/products/3/generate_report/",
            {"report_type": "CSV"},
            format="json",
        )

        self.assertEqual(status.HTTP_200_OK, response.status_code, response.content[:1000])
        self.assertIn("text/csv", response["Content-Type"])
        lines = [line for line in response.content.decode("utf-8").splitlines() if line.strip()]
        self.assertEqual(len(lines), 1)
        self.assertNotIn("DEDUPLICATION_FIELDS", lines[0])
        self.assertNotIn("DEDUPLICATION_DEFERRED_FIELDS", lines[0])

    # An annotation on the export queryset (a subclass's add_findings_data adds computed values this way) is a
    # column of its own: the column list comes from the class and the query, and dir(Finding) alone cannot see it.
    def _annotated_findings(self):
        return Finding.objects.filter(id__in=[2, 3]).order_by("id").annotate(export_extra=Value("annotated"))

    def test_csv_export_includes_queryset_annotations(self):
        view = CSVExportView()
        response = view.build_response(self._annotated_findings())

        rows = list(csv.reader(io.StringIO(response.content.decode())))
        header = rows[0]
        self.assertEqual(header.count("export_extra"), 1)
        self.assertEqual(len(rows), 3)
        column = header.index("export_extra")
        self.assertEqual([row[column] for row in rows[1:]], ["annotated", "annotated"])

    def test_csv_export_of_annotated_empty_queryset_keeps_annotation_header(self):
        view = CSVExportView()
        response = view.build_response(self._annotated_findings().none())

        rows = [row for row in csv.reader(io.StringIO(response.content.decode())) if row]
        self.assertEqual(len(rows), 1)
        self.assertIn("export_extra", rows[0])

    def test_excel_export_includes_queryset_annotations(self):
        view = ExcelExportView()
        response = view.build_response(self._annotated_findings())

        rows = list(load_workbook(io.BytesIO(response.content)).active.iter_rows(values_only=True))
        header = list(rows[0])
        self.assertEqual(header.count("export_extra"), 1)
        column = header.index("export_extra")
        self.assertEqual([row[column] for row in rows[1:]], ["annotated", "annotated"])

    def test_generate_report_returns_excel(self):
        response = self.client.post(
            self._product_report_url(),
            {"report_type": "Excel"},
            format="json",
        )

        self.assertEqual(status.HTTP_200_OK, response.status_code, response.content[:1000])
        self.assertIn(
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            response["Content-Type"],
        )
        self.assertIn(
            "attachment; filename=product_1_findings.xlsx",
            response["Content-Disposition"],
        )

    def test_generate_report_rejects_unknown_report_type(self):
        response = self.client.post(
            self._product_report_url(),
            {"report_type": "PDF"},
            format="json",
        )

        self.assertEqual(status.HTTP_400_BAD_REQUEST, response.status_code, response.content[:1000])
        self.assertIn("report_type", response.data)

    # Every generate_report route honours report_type, not just the product one.
    # (url, filename stem) pairs; the stem is the model the route reports on.
    OTHER_REPORT_ROUTES = (
        ("/api/v2/assets/1/generate_report/", "product_1"),
        ("/api/v2/organizations/1/generate_report/", "product_type_1"),
        ("/api/v2/product_types/1/generate_report/", "product_type_1"),
    )

    def _assert_report_formats(self, url, stem):
        response = self.client.post(url, {}, format="json")
        self.assertEqual(status.HTTP_200_OK, response.status_code, response.content[:1000])
        self.assertIn("application/json", response["Content-Type"])
        self.assertIn("findings", response.data)

        response = self.client.post(url, {"report_type": "HTML"}, format="json")
        self.assertEqual(status.HTTP_200_OK, response.status_code, response.content[:1000])
        self.assertIn("text/html", response["Content-Type"])

        response = self.client.post(url, {"report_type": "CSV"}, format="json")
        self.assertEqual(status.HTTP_200_OK, response.status_code, response.content[:1000])
        self.assertIn("text/csv", response["Content-Type"])
        self.assertIn(f"attachment; filename={stem}_findings.csv", response["Content-Disposition"])

        response = self.client.post(url, {"report_type": "Excel"}, format="json")
        self.assertEqual(status.HTTP_200_OK, response.status_code, response.content[:1000])
        self.assertIn(
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            response["Content-Type"],
        )
        self.assertIn(f"attachment; filename={stem}_findings.xlsx", response["Content-Disposition"])

        response = self.client.post(url, {"report_type": "PDF"}, format="json")
        self.assertEqual(status.HTTP_400_BAD_REQUEST, response.status_code, response.content[:1000])
        self.assertIn("report_type", response.data)

    def test_generate_report_formats_on_every_route(self):
        for url, stem in self.OTHER_REPORT_ROUTES:
            with self.subTest(url=url):
                self._assert_report_formats(url, stem)

    @skip_unless_v2
    def test_generate_report_formats_on_endpoint_route(self):
        self._assert_report_formats("/api/v2/endpoints/1/generate_report/", "endpoint_1")


@versioned_fixtures
class EngagementCloseReopenAPITest(DojoAPITestCase):
    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        testuser = User.objects.get(username="admin")
        token = Token.objects.get(user=testuser)
        self.client = APIClient()
        self.client.credentials(HTTP_AUTHORIZATION=f"Token {token.key}")

    def _close_url(self, engagement_id: int) -> str:
        return reverse("engagement-close", args=[engagement_id])

    def _reopen_url(self, engagement_id: int) -> str:
        return reverse("engagement-reopen", args=[engagement_id])

    def test_close_engagement_basic(self):
        eng = Engagement.objects.filter(active=True).first()
        self.assertIsNotNone(eng, "Need an active engagement in test data")
        response = self.client.post(self._close_url(eng.id))
        self.assertEqual(200, response.status_code, response.content[:1000])
        eng.refresh_from_db()
        self.assertFalse(eng.active)
        self.assertEqual(eng.status, "Completed")

    def test_close_engagement_empty_json_body(self):
        """The exact failure case from Anduril: POST with empty JSON body."""
        eng = Engagement.objects.filter(active=True).first()
        self.assertIsNotNone(eng, "Need an active engagement in test data")
        response = self.client.post(self._close_url(eng.id), {}, format="json")
        self.assertEqual(200, response.status_code, response.content[:1000])
        eng.refresh_from_db()
        self.assertFalse(eng.active)
        self.assertEqual(eng.status, "Completed")

    def test_reopen_engagement_basic(self):
        eng = Engagement.objects.filter(active=True).first()
        self.assertIsNotNone(eng, "Need an active engagement in test data")
        # Close first
        self.client.post(self._close_url(eng.id))
        eng.refresh_from_db()
        self.assertFalse(eng.active)
        # Reopen
        response = self.client.post(self._reopen_url(eng.id))
        self.assertEqual(200, response.status_code, response.content[:1000])
        eng.refresh_from_db()
        self.assertTrue(eng.active)
        self.assertEqual(eng.status, "In Progress")

    def test_reopen_engagement_empty_json_body(self):
        eng = Engagement.objects.filter(active=True).first()
        self.assertIsNotNone(eng, "Need an active engagement in test data")
        self.client.post(self._close_url(eng.id))
        response = self.client.post(self._reopen_url(eng.id), {}, format="json")
        self.assertEqual(200, response.status_code, response.content[:1000])
        eng.refresh_from_db()
        self.assertTrue(eng.active)

    def test_close_nonexistent_engagement_returns_404(self):
        response = self.client.post(self._close_url(999999))
        self.assertEqual(404, response.status_code)

    def test_close_engagement_unauthenticated(self):
        eng = Engagement.objects.filter(active=True).first()
        self.assertIsNotNone(eng, "Need an active engagement in test data")
        unauthenticated_client = APIClient()
        response = unauthenticated_client.post(self._close_url(eng.id))
        self.assertEqual(403, response.status_code)


@versioned_fixtures
class FindingCreateUpdateMitigatedFieldsAPITest(DojoAPITestCase):
    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        testuser = User.objects.get(username="admin")
        token = Token.objects.get(user=testuser)
        self.client = APIClient()
        self.client.credentials(HTTP_AUTHORIZATION=f"Token {token.key}")
        self.admin = testuser
        self.base_url = "/api/v2/findings/"

    def _minimal_create_payload(self, title: str):
        return {
            "test": 3,
            "found_by": [],
            "title": title,
            "date": "2020-05-20",
            "cwe": 1,
            "severity": "High",
            "description": "TEST finding",
            "mitigation": "MITIGATION",
            "impact": "HIGH",
            "references": "",
            "active": False,
            "verified": False,
            "false_p": False,
            "duplicate": False,
            "out_of_scope": False,
            "under_review": False,
            "under_defect_review": False,
            "numerical_severity": "S0",
        }

    def test_create_rejects_mitigated_fields_by_default(self):
        payload = self._minimal_create_payload("API create with mitigated disallowed")
        past = (timezone.now() - timedelta(days=7)).replace(microsecond=0)
        payload.update({
            "is_mitigated": True,
            "mitigated": past.isoformat(),
            "mitigated_by": self.admin.id,
        })

        response = self.client.post(self.base_url, payload, format="json")
        self.assertEqual(400, response.status_code, response.content[:1000])
        self.assertIn("mitigated", response.data)
        self.assertIn("mitigated_by", response.data)

    def test_update_rejects_mitigated_fields_by_default(self):
        finding_id = 7
        past = (timezone.now() - timedelta(days=7)).replace(microsecond=0)
        payload = {
            "is_mitigated": True,
            "mitigated": past.isoformat(),
            "mitigated_by": self.admin.id,
        }
        response = self.client.patch(f"{self.base_url}{finding_id}/", payload, format="json")
        self.assertEqual(400, response.status_code, response.content[:1000])
        self.assertIn("mitigated", response.data)
        self.assertIn("mitigated_by", response.data)

    def test_create_sets_mitigated_fields_when_permitted(self):
        with patch("dojo.finding.helper.can_edit_mitigated_data", return_value=True):
            payload = self._minimal_create_payload("API create with mitigated allowed")
            past = (timezone.now() - timedelta(days=7)).replace(microsecond=0)
            payload.update({
                "is_mitigated": True,
                "mitigated": past.isoformat(),
                "mitigated_by": self.admin.id,
            })

            response = self.client.post(self.base_url, payload, format="json")
            self.assertEqual(201, response.status_code, response.content[:1000])

            created_id = response.data.get("id")
            self.assertIsNotNone(created_id)
            created = Finding.objects.get(id=created_id)
            self.assertEqual(created.mitigated.replace(microsecond=0, tzinfo=created.mitigated.tzinfo), past)
            self.assertEqual(created.mitigated_by, self.admin)

    def test_update_sets_mitigated_fields_when_permitted(self):
        finding_id = 7
        with patch("dojo.finding.helper.can_edit_mitigated_data", return_value=True):
            past = (timezone.now() - timedelta(days=7)).replace(microsecond=0)
            payload = {
                "is_mitigated": True,
                "mitigated": past.isoformat(),
                "mitigated_by": self.admin.id,
            }
            response = self.client.patch(f"{self.base_url}{finding_id}/", payload, format="json")
            self.assertEqual(200, response.status_code, response.content[:1000])

            updated = Finding.objects.get(id=finding_id)
            self.assertEqual(updated.mitigated.replace(microsecond=0, tzinfo=updated.mitigated.tzinfo), past)
            self.assertEqual(updated.mitigated_by, self.admin)


# TODO: Delete this after the move to Locations
@skip_unless_v2
class EndpointStatusTest(BaseClass.BaseClassTest):
    fixtures = ["dojo_testdata.json"]

    def __init__(self, *args, **kwargs):
        self.endpoint_model = Endpoint_Status
        self.endpoint_path = "endpoint_status"
        self.viewname = "endpoint_status"
        self.viewset = EndpointStatusViewSet
        self.payload = {
            "endpoint": 2,
            "finding": 3,
            "mitigated": False,
            "false_positive": False,
            "risk_accepted": False,
            "out_of_scope": False,
            "date": "2017-01-12",
        }
        self.update_fields = {"mitigated": True}
        self.test_type = TestType.OBJECT_PERMISSIONS
        self.permission_check_class = Endpoint
        self.permission_create = Permissions.Location_Edit
        self.permission_update = Permissions.Location_Edit
        self.permission_delete = Permissions.Location_Edit
        self.deleted_objects = 1
        BaseClass.RESTEndpointTest.__init__(self, *args, **kwargs)

    def test_create_unsuccessful(self):
        unsucessful_payload = self.payload.copy()
        unsucessful_payload["finding"] = 2
        response = self.client.post(self.url, unsucessful_payload)
        logger.debug("test_create_response:")
        logger.debug(response)
        logger.debug(response.data)
        self.assertEqual(400, response.status_code, response.content[:1000])
        self.assertIn("This endpoint-finding relation already exists", response.content.decode("utf-8"))

    def test_update(self):
        # Override the base-class PATCH+PUT cycle: PUT must preserve the row's
        # endpoint/finding because the serializer freezes them after creation.
        current_objects = self.client.get(self.url, format="json").data
        first = current_objects["results"][0]
        relative_url = self.url + "{}/".format(first["id"])

        response = self.client.patch(relative_url, self.update_fields)
        self.assertEqual(200, response.status_code, response.content[:1000])
        self.check_schema_response("patch", "200", response, detail=True)

        put_payload = self.payload.copy()
        put_payload["endpoint"] = first["endpoint"]
        put_payload["finding"] = first["finding"]
        response = self.client.put(relative_url, put_payload)
        self.assertEqual(200, response.status_code, response.content[:1000])
        self.check_schema_response("put", "200", response, detail=True)

    def test_patch_endpoint_change_rejected(self):
        # Pick the first existing row, find a different endpoint in the same
        # product, and confirm PATCH refuses to re-point the row.
        current_objects = self.client.get(self.url, format="json").data
        first = current_objects["results"][0]
        row = Endpoint_Status.objects.get(pk=first["id"])
        other_endpoint = Endpoint.objects.filter(
            product_id=row.endpoint.product_id,
        ).exclude(pk=row.endpoint_id).first()
        self.assertIsNotNone(other_endpoint, "fixture needs >1 endpoint per product")

        response = self.client.patch(
            self.url + f"{first['id']}/",
            {"endpoint": other_endpoint.id},
            format="json",
        )
        self.assertEqual(400, response.status_code, response.content[:1000])
        self.assertIn("endpoint cannot be changed after creation", response.content.decode("utf-8"))

    def test_patch_finding_change_rejected(self):
        current_objects = self.client.get(self.url, format="json").data
        first = current_objects["results"][0]
        row = Endpoint_Status.objects.get(pk=first["id"])
        other_finding = Finding.objects.filter(
            test__engagement__product_id=row.endpoint.product_id,
        ).exclude(pk=row.finding_id).first()
        self.assertIsNotNone(other_finding, "fixture needs >1 finding per product")

        response = self.client.patch(
            self.url + f"{first['id']}/",
            {"finding": other_finding.id},
            format="json",
        )
        self.assertEqual(400, response.status_code, response.content[:1000])
        self.assertIn("finding cannot be changed after creation", response.content.decode("utf-8"))

    def test_patch_same_endpoint_and_finding_succeeds(self):
        # PATCH that re-sends the existing FK values (no change) must still pass.
        current_objects = self.client.get(self.url, format="json").data
        first = current_objects["results"][0]
        response = self.client.patch(
            self.url + f"{first['id']}/",
            {
                "endpoint": first["endpoint"],
                "finding": first["finding"],
                "false_positive": not first.get("false_positive", False),
            },
            format="json",
        )
        self.assertEqual(200, response.status_code, response.content[:1000])

    def test_create_minimal(self):
        # This call should not fail even if there is not date defined
        minimal_payload = {
            "endpoint": 1,
            "finding": 3,
        }
        response = self.client.post(self.url, minimal_payload)
        logger.debug("test_create_response:")
        logger.debug(response)
        logger.debug(response.data)
        self.assertEqual(201, response.status_code, response.content[:1000])

    def test_update_patch_unsuccessful(self):
        anoher_finding_payload = self.payload.copy()
        anoher_finding_payload["finding"] = 3
        response = self.client.post(self.url, anoher_finding_payload)

        current_objects = self.client.get(self.url, format="json").data

        object1 = current_objects["results"][0]
        object2 = current_objects["results"][1]

        unsucessful_payload = {
            "endpoint": object2["endpoint"],
            "finding": object2["finding"],
        }

        relative_url = self.url + "{}/".format(object1["id"])

        response = self.client.patch(relative_url, unsucessful_payload)
        self.assertEqual(400, response.status_code, response.content[:1000])
        self.assertIn("This endpoint-finding relation already exists", response.content.decode("utf-8"))

    def test_update_put_unsuccessful(self):
        anoher_finding_payload = self.payload.copy()
        anoher_finding_payload["finding"] = 3
        response = self.client.post(self.url, anoher_finding_payload)

        current_objects = self.client.get(self.url, format="json").data

        object1 = current_objects["results"][0]
        object2 = current_objects["results"][1]

        unsucessful_payload = {
            "endpoint": object2["endpoint"],
            "finding": object2["finding"],
        }

        relative_url = self.url + "{}/".format(object1["id"])

        response = self.client.put(relative_url, unsucessful_payload)
        self.assertEqual(400, response.status_code, response.content[:1000])
        self.assertIn("This endpoint-finding relation already exists", response.content.decode("utf-8"))


# TODO: Delete this after the move to Locations
@skip_unless_v2
class EndpointTest(BaseClass.BaseClassTest):
    fixtures = ["dojo_testdata.json"]

    def __init__(self, *args, **kwargs):
        self.endpoint_model = Endpoint
        self.endpoint_path = "endpoints"
        self.viewname = "endpoint"
        self.viewset = EndPointViewSet
        self.payload = {
            "protocol": "http",
            "host": "127.0.0.1",
            "path": "/",
            "query": "test=true",
            "fragment": "test-1",
            "product": 1,
            "tags": ["mytag", "yourtag"],
        }
        self.update_fields = {"protocol": "ftp", "tags": ["one_new_tag"]}
        self.test_type = TestType.OBJECT_PERMISSIONS
        self.permission_check_class = Endpoint
        self.permission_create = Permissions.Location_Add
        self.permission_update = Permissions.Location_Edit
        self.permission_delete = Permissions.Location_Delete
        self.deleted_objects = 2
        self.delete_id = 6
        BaseClass.RESTEndpointTest.__init__(self, *args, **kwargs)


@skip_unless_v3
class V3EndpointStatusTest(BaseClass.BaseClassTest):
    fixtures = ["dojo_testdata_locations.json"]

    def __init__(self, *args, **kwargs):
        self.endpoint_model = LocationFindingReference
        self.endpoint_path = "endpoint_status"
        self.viewname = "endpoint_status"
        self.viewset = V3EndpointStatusCompatibleViewSet
        self.payload = {
            "endpoint": 1,
            "finding": 3,
            "mitigated": False,
            "false_positive": False,
            "risk_accepted": False,
            "out_of_scope": False,
            "date": "2017-01-12",
        }
        self.update_fields = {"mitigated": True}
        self.test_type = TestType.OBJECT_PERMISSIONS
        self.permission_check_class = Endpoint
        self.permission_create = Permissions.Location_Edit
        self.permission_update = Permissions.Location_Edit
        self.permission_delete = Permissions.Location_Edit
        self.deleted_objects = 1
        BaseClass.RESTEndpointTest.__init__(self, *args, **kwargs)

    def test_create(self):
        length = self.endpoint_model.objects.count()
        response = self.client.post(self.url, self.payload)
        self.assertEqual(403, response.status_code, response.content[:1000])
        self.assertEqual(self.endpoint_model.objects.count(), length)

    @patch("dojo.authorization.api_permissions.user_has_permission")
    def test_create_object_not_authorized(self, mock):
        length = self.endpoint_model.objects.count()
        response = self.client.post(self.url, self.payload)
        self.assertEqual(403, response.status_code, response.content[:1000])
        self.assertEqual(self.endpoint_model.objects.count(), length)

    def test_delete(self):
        length = self.endpoint_model.objects.count()
        if delete_id := getattr(self, "delete_id", None):
            relative_url = f"{self.url}{delete_id}/"
        else:
            current_objects = self.client.get(self.url, format="json").data
            relative_url = f"{self.url}{current_objects['results'][-1]['id']}/"
        response = self.client.delete(relative_url)
        self.assertEqual(403, response.status_code, response.content[:1000])
        self.assertEqual(self.endpoint_model.objects.count(), length)

    @patch("dojo.authorization.api_permissions.user_has_permission")
    def test_delete_object_not_authorized(self, mock):
        length = self.endpoint_model.objects.count()
        current_objects = self.client.get(self.url, format="json").data
        relative_url = self.url + "{}/".format(current_objects["results"][0]["id"])
        response = self.client.delete(relative_url)
        self.assertEqual(403, response.status_code, response.content[:1000])
        self.assertEqual(self.endpoint_model.objects.count(), length)

    def test_update(self):
        current_objects = self.client.get(self.url, format="json").data
        relative_url = self.url + "{}/".format(current_objects["results"][0]["id"])

        response = self.client.patch(relative_url, self.update_fields)
        self.assertEqual(403, response.status_code, response.content[:1000])

        response = self.client.put(relative_url, self.payload)
        self.assertEqual(403, response.status_code, response.content[:1000])

    @patch("dojo.authorization.api_permissions.user_has_permission")
    def test_update_object_not_authorized(self, mock):
        current_objects = self.client.get(self.url, format="json").data
        relative_url = self.url + "{}/".format(current_objects["results"][0]["id"])

        response = self.client.patch(relative_url, self.update_fields)
        self.assertEqual(403, response.status_code, response.content[:1000])

        response = self.client.put(relative_url, self.payload)
        self.assertEqual(403, response.status_code, response.content[:1000])


@skip_unless_v3
class V3EndpointTest(BaseClass.BaseClassTest):
    fixtures = ["dojo_testdata_locations.json"]

    def __init__(self, *args, **kwargs):
        self.endpoint_model = LocationProductReference
        self.endpoint_path = "endpoints"
        self.viewname = "endpoint"
        self.viewset = V3EndpointCompatibleViewSet
        self.payload = {
            "protocol": "http",
            "host": "127.0.0.1",
            "path": "/",
            "query": "test=true",
            "fragment": "test-1",
            "product": 1,
            "tags": ["mytag", "yourtag"],
        }
        self.update_fields = {"protocol": "ftp", "tags": ["one_new_tag"]}
        self.test_type = TestType.OBJECT_PERMISSIONS
        self.permission_check_class = LocationProductReference
        self.permission_create = Permissions.Location_Add
        self.permission_update = Permissions.Location_Edit
        self.permission_delete = Permissions.Location_Delete
        self.deleted_objects = 1
        self.delete_id = 1
        BaseClass.RESTEndpointTest.__init__(self, *args, **kwargs)

    def test_create(self):
        length = self.endpoint_model.objects.count()
        response = self.client.post(self.url, self.payload)
        self.assertEqual(403, response.status_code, response.content[:1000])
        self.assertEqual(self.endpoint_model.objects.count(), length)

    def test_create_object_not_authorized(self):
        length = self.endpoint_model.objects.count()
        response = self.client.post(self.url, self.payload)
        self.assertEqual(403, response.status_code, response.content[:1000])
        self.assertEqual(self.endpoint_model.objects.count(), length)

    def test_delete(self):
        length = self.endpoint_model.objects.count()
        if delete_id := getattr(self, "delete_id", None):
            relative_url = f"{self.url}{delete_id}/"
        else:
            current_objects = self.client.get(self.url, format="json").data
            relative_url = f"{self.url}{current_objects['results'][-1]['id']}/"
        response = self.client.delete(relative_url)
        self.assertEqual(403, response.status_code, response.content[:1000])
        self.assertEqual(self.endpoint_model.objects.count(), length)

    def test_delete_object_not_authorized(self):
        length = self.endpoint_model.objects.count()
        current_objects = self.client.get(self.url, format="json").data
        relative_url = self.url + "{}/".format(current_objects["results"][0]["id"])
        response = self.client.delete(relative_url)
        self.assertEqual(403, response.status_code, response.content[:1000])
        self.assertEqual(self.endpoint_model.objects.count(), length)

    def test_update(self):
        current_objects = self.client.get(self.url, format="json").data
        relative_url = self.url + "{}/".format(current_objects["results"][0]["id"])

        response = self.client.patch(relative_url, self.update_fields)
        self.assertEqual(403, response.status_code, response.content[:1000])

        response = self.client.put(relative_url, self.payload)
        self.assertEqual(403, response.status_code, response.content[:1000])

    def test_update_object_not_authorized(self):
        current_objects = self.client.get(self.url, format="json").data
        relative_url = self.url + "{}/".format(current_objects["results"][0]["id"])

        response = self.client.patch(relative_url, self.update_fields)
        self.assertEqual(403, response.status_code, response.content[:1000])

        response = self.client.put(relative_url, self.payload)
        self.assertEqual(403, response.status_code, response.content[:1000])


@skip_unless_v3
class LocationTest(BaseClass.ListRequestTest, BaseClass.RetrieveRequestTest):
    fixtures = ["dojo_testdata_locations.json"]

    def __init__(self, *args, **kwargs):
        self.endpoint_model = Location
        self.endpoint_path = "location"
        self.viewname = "location"
        self.viewset = LocationViewSet
        self.payload = {}
        self.test_type = TestType.OBJECT_PERMISSIONS
        self.permission_check_class = Location
        BaseClass.RESTEndpointTest.__init__(self, *args, **kwargs)


@skip_unless_v3
class LocationFindingReferenceTest(BaseClass.BaseClassTest):
    fixtures = ["dojo_testdata_locations.json"]

    def __init__(self, *args, **kwargs):
        self.endpoint_model = LocationFindingReference
        self.endpoint_path = "location_findings"
        self.viewname = "location_findings"
        self.viewset = LocationFindingReferenceViewSet
        self.payload = {
            "location": 1,
            "finding": 3,
        }
        self.update_fields = {"finding": 2, "location": 2}
        self.test_type = TestType.OBJECT_PERMISSIONS
        self.permission_check_class = Finding
        self.permission_create = Permissions.Finding_Edit
        self.permission_update = Permissions.Finding_Edit
        self.permission_delete = Permissions.Finding_Edit
        self.deleted_objects = 1
        self.delete_id = 1
        BaseClass.RESTEndpointTest.__init__(self, *args, **kwargs)

    def test_create_object_not_authorized(self):
        self.setUp_not_authorized()
        response = self.client.post(self.url, self.payload)
        self.assertEqual(403, response.status_code, response.content[:1000])


@skip_unless_v3
class LocationProductReferenceTest(BaseClass.BaseClassTest):
    fixtures = ["dojo_testdata_locations.json"]

    def __init__(self, *args, **kwargs):
        self.endpoint_model = LocationProductReference
        self.endpoint_path = "location_products"
        self.viewname = "location_products"
        self.viewset = LocationProductReferenceViewSet
        self.payload = {
            "location": 1,
            "product": 2,
        }
        self.update_fields = {"product": 3, "location": 2}
        self.test_type = TestType.OBJECT_PERMISSIONS
        self.permission_check_class = Product
        self.permission_create = Permissions.Product_Edit
        self.permission_update = Permissions.Product_Edit
        self.permission_delete = Permissions.Product_Edit
        self.deleted_objects = 1
        self.delete_id = 1
        BaseClass.RESTEndpointTest.__init__(self, *args, **kwargs)

    def test_create_object_not_authorized(self):
        self.setUp_not_authorized()
        response = self.client.post(self.url, self.payload)
        self.assertEqual(403, response.status_code, response.content[:1000])


@skip_unless_v3
class URLTest(BaseClass.BaseClassTest):
    fixtures = ["dojo_testdata_locations.json"]

    def __init__(self, *args, **kwargs):
        self.endpoint_model = URL
        self.endpoint_path = "url"
        self.viewname = "url"
        self.viewset = URLViewSet
        self.payload = {
            "protocol": "http",
            "host": "127.0.0.1",
            "path": "/",
            "query": "test=true",
            "fragment": "test-1",
            "product": 1,
            "tags": ["mytag", "yourtag"],
        }
        self.update_fields = {"protocol": "ftp", "tags": ["one_new_tag"]}
        self.test_type = TestType.OBJECT_PERMISSIONS
        self.permission_check_class = Location
        self.permission_create = Permissions.Location_Add
        self.permission_update = Permissions.Location_Edit
        self.permission_delete = Permissions.Location_Delete
        self.deleted_objects = 1
        self.delete_id = 6
        BaseClass.RESTEndpointTest.__init__(self, *args, **kwargs)

    def test_list_object_not_authorized(self):
        self.setUp_not_authorized()
        response = self.client.get(self.url, format="json")
        self.assertEqual(403, response.status_code, response.content[:1000])

    def test_detail_object_not_authorized(self):
        self.setUp_not_authorized()
        current_objects = self.endpoint_model.objects.all()
        relative_url = self.url + f"{current_objects[0].id}/"
        response = self.client.get(relative_url)
        self.assertEqual(403, response.status_code, response.content[:1000])

    def test_create_object_not_authorized(self):
        self.setUp_not_authorized()
        response = self.client.post(self.url, self.payload)
        self.assertEqual(403, response.status_code, response.content[:1000])

    def test_delete_object_not_authorized(self):
        self.setUp_not_authorized()
        current_objects = self.endpoint_model.objects.all()
        relative_url = self.url + f"{current_objects[0].id}/"
        response = self.client.delete(relative_url)
        self.assertEqual(403, response.status_code, response.content[:1000])

    def test_update_object_not_authorized(self):
        self.setUp_not_authorized()
        current_objects = self.endpoint_model.objects.all()
        relative_url = self.url + f"{current_objects[0].id}/"
        response = self.client.patch(relative_url, self.update_fields)
        self.assertEqual(403, response.status_code, response.content[:1000])
        response = self.client.put(relative_url, self.payload)
        self.assertEqual(403, response.status_code, response.content[:1000])

    def test_delete_removes_location(self):
        """Verify that deleting a URL via the API also deletes the associated Location."""
        url_obj = URL.objects.get(pk=self.delete_id)
        location_id = url_obj.location_id
        self.assertTrue(Location.objects.filter(pk=location_id).exists())

        relative_url = f"{self.url}{location_id}/"
        response = self.client.delete(relative_url)
        self.assertEqual(204, response.status_code, response.content[:1000])

        self.assertFalse(Location.objects.filter(pk=location_id).exists())
        self.assertFalse(URL.objects.filter(pk=self.delete_id).exists())


@versioned_fixtures
class EngagementTest(BaseClass.RelatedObjectsTest, BaseClass.BaseClassTest):
    fixtures = ["dojo_testdata.json"]

    def __init__(self, *args, **kwargs):
        self.endpoint_model = Engagement
        self.endpoint_path = "engagements"
        self.viewname = "engagement"
        self.viewset = EngagementViewSet
        self.payload = {
            "engagement_type": "Interactive",
            "report_type": 1,
            "name": "",
            "description": "",
            "version": "",
            "target_start": "1937-01-01",
            "target_end": "1937-01-01",
            "reason": "",
            "test_strategy": "",
            "product": "1",
            "tags": ["mytag"],
        }
        self.update_fields = {"version": "latest"}
        self.test_type = TestType.OBJECT_PERMISSIONS
        self.permission_check_class = Engagement
        self.permission_create = Permissions.Engagement_Add
        self.permission_update = Permissions.Engagement_Edit
        self.permission_delete = Permissions.Engagement_Delete
        # 23 -> 21: cascading delete no longer pulls 2 Stub_Finding rows now
        # that the model has been removed.
        self.deleted_objects = 21
        BaseClass.RESTEndpointTest.__init__(self, *args, **kwargs)


@versioned_fixtures
class RiskAcceptanceTest(BaseClass.BaseClassTest):
    fixtures = ["dojo_testdata.json"]

    def __init__(self, *args, **kwargs):
        self.endpoint_model = Risk_Acceptance
        self.endpoint_path = "risk_acceptance"
        self.viewname = "risk_acceptance"
        self.viewset = RiskAcceptanceViewSet
        self.payload = {
            "id": 2,
            "recommendation": "F",
            "decision": "A",
            "path": "No proof has been supplied",
            "name": "string",
            "recommendation_details": "string",
            "decision_details": "string",
            "accepted_by": "string",
            "expiration_date": "2023-09-15T17:16:52.989000Z",
            "expiration_date_warned": "2023-09-15T17:16:52.989000Z",
            "expiration_date_handled": "2023-09-15T17:16:52.989000Z",
            "reactivate_expired": True,
            "restart_sla_expired": True,
            "created": "2020-11-09T23:13:08.520000Z",
            "updated": "2023-09-15T17:17:39.462854Z",
            "owner": 1,
            # 226 is already in the fixture's risk acceptance 1, and a finding belongs to one acceptance at a
            # time, so the new acceptance takes 227: the same test, not yet risk accepted.
            "accepted_findings": [
                227,
            ],
            "notes": [],
        }
        self.update_fields = {"name": "newName"}
        self.test_type = TestType.OBJECT_PERMISSIONS
        self.permission_check_class = Risk_Acceptance
        self.permission_create = Permissions.Risk_Acceptance
        self.permission_update = Permissions.Risk_Acceptance
        self.permission_delete = Permissions.Risk_Acceptance
        self.deleted_objects = 3
        BaseClass.RESTEndpointTest.__init__(self, *args, **kwargs)

    def test_create_object_not_authorized(self):
        self.setUp_not_authorized()
        response = self.client.post(self.url, self.payload)
        self.assertEqual(403, response.status_code, response.content[:1000])

    def test_update_forbidden_engagement(self):
        self.payload = {
            "id": 1,
            "recommendation": "F",
            "decision": "A",
            "path": "No proof has been supplied",
            "name": "string",
            "recommendation_details": "string",
            "decision_details": "string",
            "accepted_by": "string",
            "expiration_date": "2023-09-15T17:16:52.989000Z",
            "expiration_date_warned": "2023-09-15T17:16:52.989000Z",
            "expiration_date_handled": "2023-09-15T17:16:52.989000Z",
            "reactivate_expired": True,
            "restart_sla_expired": True,
            "created": "2020-11-09T23:13:08.520000Z",
            "updated": "2023-09-15T17:17:39.462854Z",
            "owner": 1,
            "accepted_findings": [
                4,
            ],
            "notes": [],
        }
        current_objects = self.client.get(self.url, format="json").data
        relative_url = self.url + "{}/".format(current_objects["results"][0]["id"])
        response = self.client.put(relative_url, self.payload)
        self.assertEqual(403, response.status_code, response.content[:1000])


@versioned_fixtures
class FindingRequestResponseTest(DojoAPITestCase):
    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        testuser = User.objects.get(username="admin")
        token = Token.objects.get(user=testuser)
        self.client = APIClient()
        self.client.credentials(HTTP_AUTHORIZATION="Token " + token.key)

    def test_request_response_post(self):
        length = BurpRawRequestResponse.objects.count()
        payload = {
            "req_resp": [{"request": "POST", "response": "200"}],
        }
        response = self.client.post("/api/v2/findings/7/request_response/", dumps(payload), content_type="application/json")
        self.assertEqual(200, response.status_code, response.content[:1000])
        self.assertEqual(BurpRawRequestResponse.objects.count(), length + 1)

    # Regression: an empty req_resp string answered a 500
    def test_request_response_post_empty_string_matches_empty_list(self):
        url = "/api/v2/findings/7/request_response/"
        empty_list = self.client.post(url, dumps({"req_resp": []}), content_type="application/json")
        empty_string = self.client.post(url, dumps({"req_resp": ""}), content_type="application/json")
        self.assertLess(empty_string.status_code, 500, empty_string.content[:1000])
        self.assertEqual(empty_list.status_code, empty_string.status_code, empty_string.content[:1000])

    # Regression: a deeply nested req_resp list in string form answered a 500 instead of invalid_json
    def test_request_response_post_deeply_nested_string_is_invalid_json(self):
        length = BurpRawRequestResponse.objects.count()
        for depth in (10001, 100000):
            with self.subTest(depth=depth):
                payload = {"req_resp": "[" * depth + "]" * depth}
                response = self.client.post("/api/v2/findings/7/request_response/", dumps(payload), content_type="application/json")
                self.assertEqual(400, response.status_code, response.content[:1000])
                self.assertIn("Invalid json list", str(response.data["req_resp"]))
                self.assertEqual(BurpRawRequestResponse.objects.count(), length)

    def test_request_response_get(self):
        response = self.client.get("/api/v2/findings/7/request_response/", format="json")
        # print('response.data:')
        # print(response.data)
        self.assertEqual(200, response.status_code, response.content[:1000])

    # Regression: a deeply nested JSON request body answered a 500 (RecursionError) instead of a parse error.
    # The depth at which json raises RecursionError follows the stack size (Python 3.14 checks stack use, and
    # parses 1000000 levels with an unlimited stack), so the decoder is made to raise it.
    def test_deeply_nested_json_body_is_parse_error(self):
        title = Finding.objects.get(id=7).title
        body = '{"title": "changed", "tags": [[[]]]}'
        with patch("rest_framework.utils.json.load", side_effect=RecursionError("maximum recursion depth exceeded")):
            response = self.client.patch("/api/v2/findings/7/", body, content_type="application/json")
        self.assertEqual(400, response.status_code, response.content[:1000])
        self.assertEqual({"message": "JSON request content is malformed"}, response.data)
        self.assertEqual(title, Finding.objects.get(id=7).title)


@versioned_fixtures
class RequestResponsePairsAuthzTest(DojoAPITestCase):

    fixtures = ["dojo_testdata.json"]

    def _client_for(self, username):
        user = User.objects.get(username=username)
        token = Token.objects.get(user=user)
        client = APIClient()
        client.credentials(HTTP_AUTHORIZATION="Token " + token.key)
        return client

    def test_admin_can_create_request_response_pair_positive_control(self):
        client = self._client_for("admin")
        before = BurpRawRequestResponse.objects.filter(finding_id=7).count()
        response = client.post(
            "/api/v2/request_response_pairs/",
            dumps({
                "finding": 7,
                "burpRequestBase64": "cmVxdWVzdAo=",
                "burpResponseBase64": "cmVzcG9uc2UK",
            }),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 201, response.content[:1000])
        self.assertEqual(BurpRawRequestResponse.objects.filter(finding_id=7).count(), before + 1)

    def test_unrelated_user_cannot_create_request_response_pair_on_hidden_finding(self):
        client = self._client_for("user2")
        # Sanity: the victim finding is genuinely hidden from this user.
        get_response = client.get("/api/v2/findings/7/")
        self.assertEqual(get_response.status_code, 404)

        before = BurpRawRequestResponse.objects.filter(finding_id=7).count()
        response = client.post(
            "/api/v2/request_response_pairs/",
            dumps({
                "finding": 7,
                "burpRequestBase64": "cmVxdWVzdAo=",
                "burpResponseBase64": "cmVzcG9uc2UK",
            }),
            content_type="application/json",
        )
        self.assertIn(response.status_code, (403, 404), response.content[:1000])
        self.assertEqual(BurpRawRequestResponse.objects.filter(finding_id=7).count(), before)

    def test_post_without_finding_returns_4xx(self):
        client = self._client_for("user2")
        response = client.post(
            "/api/v2/request_response_pairs/",
            dumps({
                "burpRequestBase64": "cmVxdWVzdAo=",
                "burpResponseBase64": "cmVzcG9uc2UK",
            }),
            content_type="application/json",
        )
        # check_post_permission raises ParseError (400) when "finding" is omitted.
        self.assertGreaterEqual(response.status_code, 400)
        self.assertLess(response.status_code, 500)


@versioned_fixtures
class FindingActionAuthzTest(DojoAPITestCase):

    fixtures = ["dojo_testdata.json"]

    def _client_for(self, username):
        user = User.objects.get(username=username)
        token = Token.objects.get(user=user)
        client = APIClient()
        client.credentials(HTTP_AUTHORIZATION="Token " + token.key)
        return client

    def test_admin_can_reset_finding_duplicate_status(self):
        client = self._client_for("admin")
        # Mark finding 2 as a duplicate of finding 3 first, then reset.
        set_response = client.post("/api/v2/findings/2/original/3/")
        self.assertEqual(set_response.status_code, status.HTTP_204_NO_CONTENT, set_response.content[:500])
        reset_response = client.post("/api/v2/findings/2/duplicate/reset/")
        self.assertEqual(reset_response.status_code, status.HTTP_204_NO_CONTENT, reset_response.content[:500])
        refreshed = Finding.objects.get(pk=2)
        self.assertFalse(refreshed.duplicate)
        self.assertIsNone(refreshed.duplicate_finding)

    def test_admin_can_set_finding_as_original(self):
        client = self._client_for("admin")
        response = client.post("/api/v2/findings/2/original/3/")
        self.assertEqual(response.status_code, status.HTTP_204_NO_CONTENT, response.content[:500])
        refreshed = Finding.objects.get(pk=2)
        self.assertTrue(refreshed.duplicate)
        self.assertEqual(refreshed.duplicate_finding_id, 3)

    def test_unrelated_user_cannot_reset_finding_duplicate_status(self):
        client = self._client_for("user2")
        # Sanity: finding 7 is not visible to this user.
        self.assertEqual(client.get("/api/v2/findings/7/").status_code, 404)

        before = Finding.objects.get(pk=7)
        before_duplicate = before.duplicate
        before_duplicate_finding_id = before.duplicate_finding_id

        response = client.post("/api/v2/findings/7/duplicate/reset/")
        self.assertIn(response.status_code, (403, 404), response.content[:500])

        after = Finding.objects.get(pk=7)
        self.assertEqual(after.duplicate, before_duplicate)
        self.assertEqual(after.duplicate_finding_id, before_duplicate_finding_id)

    def test_unrelated_user_cannot_set_finding_as_original(self):
        client = self._client_for("user2")
        # Sanity: finding 7 is not visible to this user.
        self.assertEqual(client.get("/api/v2/findings/7/").status_code, 404)

        before = Finding.objects.get(pk=7)
        before_duplicate = before.duplicate
        before_duplicate_finding_id = before.duplicate_finding_id

        response = client.post("/api/v2/findings/7/original/2/")
        self.assertIn(response.status_code, (403, 404), response.content[:500])

        after = Finding.objects.get(pk=7)
        self.assertEqual(after.duplicate, before_duplicate)
        self.assertEqual(after.duplicate_finding_id, before_duplicate_finding_id)


@versioned_fixtures
class FilesTest(DojoAPITestCase):
    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        testuser = User.objects.get(username="admin")
        token = Token.objects.get(user=testuser)
        self.client = APIClient()
        self.client.credentials(HTTP_AUTHORIZATION=f"Token {token.key}")
        self.path = pathlib.Path(__file__).parent.absolute()
        # model: file_id
        self.url_levels = {
            "findings/7": 0,
            "tests/3": 0,
            "engagements/1": 0,
        }

    def test_request_response_post_and_download(self):
        # Test the creation
        for level in self.url_levels:
            length = FileUpload.objects.count()
            with (get_unit_tests_scans_path("acunetix") / "one_finding.xml").open(encoding="utf-8") as testfile:
                payload = {
                    "title": level,
                    "file": testfile,
                }
                response = self.client.post(f"/api/v2/{level}/files/", payload)
                self.assertEqual(201, response.status_code, response.data)
                self.assertEqual(FileUpload.objects.count(), length + 1)
                # Save the ID of the newly created file object
                self.url_levels[level] = response.data.get("id")

        #  Test the download
        file_data = (get_unit_tests_scans_path("acunetix") / "one_finding.xml").read_text(encoding="utf-8")
        for level, file_id in self.url_levels.items():
            response = self.client.get(f"/api/v2/{level}/files/download/{file_id}/")
            self.assertEqual(200, response.status_code)
            downloaded_file = b"".join(response.streaming_content).decode().replace("\\n", "\n")
            self.assertEqual(file_data, downloaded_file)

    def test_request_response_get(self):
        for level in self.url_levels:
            response = self.client.get(f"/api/v2/{level}/files/")
            self.assertEqual(200, response.status_code)

    def test_file_with_quoted_name(self):
        level = "findings/7"
        with (get_unit_tests_scans_path("acunetix") / "one_finding.xml").open(encoding="utf-8") as testfile:
            # Create a new file first
            payload = {
                "title": 'A file "title" with Quotes & other bad chars #broken',
                "file": testfile,
            }
            response = self.client.post(f"/api/v2/{level}/files/", payload)
            self.assertEqual(201, response.status_code, response.data)
            file_id = response.data.get("id")

        # Download the file and ensure the content is accurate
        response = self.client.get(f"/api/v2/{level}/files/download/{file_id}/")
        downloaded_file = b"".join(response.streaming_content).decode().replace("\\n", "\n")
        file_data = (get_unit_tests_scans_path("acunetix") / "one_finding.xml").read_text(encoding="utf-8")
        self.assertEqual(file_data, downloaded_file)
        # Check the name of the file is correct
        if (match := re.search(r'filename="?(?P<filename>[^";]+)"?', response.get("Content-Disposition"))):
            filename = match.group("filename")
            self.assertEqual(filename, "A file -title- with Quotes - other bad chars -broken.xml")
        else:
            msg = "Content-Disposition header must contain the filename parameter"
            raise NotImplementedError(msg)


@versioned_fixtures
class FindingsTest(BaseClass.RelatedObjectsTest, BaseClass.BaseClassTest):
    fixtures = ["dojo_testdata.json"]

    def __init__(self, *args, **kwargs):
        self.endpoint_model = Finding
        self.endpoint_path = "findings"
        self.viewname = "finding"
        self.viewset = FindingViewSet
        self.payload = {
            "review_requested_by": 2,
            "reviewers": [2, 3],
            "defect_review_requested_by": 2,
            "test": 3,
            "url": "http://www.example.com",
            "thread_id": 1,
            "found_by": [],
            "title": "DUMMY FINDING123",
            "date": "2020-05-20",
            "cwe": 1,
            "severity": "High",
            "description": "TEST finding",
            "mitigation": "MITIGATION",
            "impact": "HIGH",
            "references": "",
            "reporter": 3,
            "active": False,
            "verified": False,
            "false_p": False,
            "duplicate": False,
            "out_of_scope": False,
            "under_review": False,
            "under_defect_review": False,
            "numerical_severity": "S0",
            "line": 100,
            "file_path": "",
            "static_finding": False,
            "dynamic_finding": False,
            "endpoints": [1, 2],
            "files": [],
            "tags": ["tag1", "tag_2"],
        }
        # Do not push to jira here as it will make the request fail due to jira not being configured
        self.update_fields = {"duplicate": False, "active": True, "tags": ["finding_tag_new"]}
        self.test_type = TestType.OBJECT_PERMISSIONS
        self.permission_check_class = Finding
        self.permission_create = Permissions.Finding_Add
        self.permission_update = Permissions.Finding_Edit
        self.permission_delete = Permissions.Finding_Delete
        self.deleted_objects = 2
        self.delete_id = 3
        BaseClass.RESTEndpointTest.__init__(self, *args, **kwargs)

    def test_related_fields_jira_matches_response_schema(self):
        def jira_for(finding):
            response = self.client.get(reverse("finding-detail", args=[finding.pk]), {"related_fields": "true"})
            self.assertEqual(200, response.status_code)
            return response.data["related_fields"]["jira"]

        self.assertIsNone(jira_for(Finding.objects.filter(jira_issue__isnull=True).first()))
        issue = JIRA_Issue.objects.exclude(finding=None).first()
        self.system_settings(enable_jira=False)
        jira = jira_for(issue.finding)
        self.assertEqual(jira["id"], issue.pk)
        self.assertIsNone(jira["url"])

        self.system_settings(enable_jira=True)
        issue.jira_project = JIRA_Project.objects.filter(jira_instance__isnull=False).first()
        issue.save(update_fields=["jira_project"])
        self.assertIsInstance(jira_for(issue.finding)["url"], str)

        components = self.schema["components"]["schemas"]
        jira_schema = components["FindingRelatedFields"]["properties"]["jira"]
        self.assertEqual(jira_schema["allOf"], [{"$ref": "#/components/schemas/JIRAIssue"}])
        self.assertTrue(jira_schema.get("nullable"))
        self.assertTrue(components["JIRAIssue"]["properties"]["url"].get("nullable"))

    def test_duplicate(self):
        # Reassign duplicate
        result = self.client.post(self.url + "2/original/3/")
        self.assertEqual(result.status_code, status.HTTP_204_NO_CONTENT, "Could not move duplicate")
        result = self.client.get(self.url + "2/")
        self.assertEqual(result.status_code, status.HTTP_200_OK, "Could not check new duplicate")
        result_json = result.json()
        self.assertTrue(result_json["duplicate"])
        self.assertEqual(result_json["duplicate_finding"], 3)

        # Check duplicate status
        result = self.client.get(self.url + "3/duplicate/")
        self.assertEqual(result.status_code, status.HTTP_200_OK, "Could not check duplicate status")
        result_json = result.json()
        # Should return all duplicates for id=3
        self.assertEqual({x["id"] for x in result_json}, {2, 4, 5, 6})

        # Reset duplicate
        result = self.client.post(self.url + "2/duplicate/reset/")
        self.assertEqual(result.status_code, status.HTTP_204_NO_CONTENT, "Could not reset duplicate")
        new_result = self.client.get(self.url + "2/")
        self.assertEqual(result.status_code, status.HTTP_204_NO_CONTENT, "Could not check reset duplicate status")
        result_json = new_result.json()
        self.assertFalse(result_json["duplicate"])
        self.assertIsNone(result_json["duplicate_finding"])

    def test_hash_code_includes_vulnerability_ids_on_create(self):
        zap_fields = ["title", "cwe", "severity", "vulnerability_ids"]
        current = dict(getattr(settings, "HASHCODE_FIELDS_PER_SCANNER", {}))
        current["ZAP Scan"] = zap_fields

        with override_settings(HASHCODE_FIELDS_PER_SCANNER=current):
            orig = Finding.objects.filter(test__test_type__name="ZAP Scan").first()
            self.assertIsNotNone(orig, "Fixture must provide a ZAP Scan finding")

            cve_value = "CVE-9999-0001"

            model_clone = Finding(
                test=orig.test,
                title=orig.title,
                date=orig.date,
                cwe=orig.cwe,
                severity=orig.severity,
                description=orig.description,
                mitigation=orig.mitigation,
                impact=orig.impact,
                references=orig.references,
                active=orig.active,
                verified=orig.verified,
                false_p=orig.false_p,
                duplicate=orig.duplicate,
                out_of_scope=orig.out_of_scope,
                under_review=orig.under_review,
                under_defect_review=orig.under_defect_review,
                numerical_severity=orig.numerical_severity,
                reporter=orig.reporter,
                static_finding=orig.static_finding,
                dynamic_finding=orig.dynamic_finding,
                file_path=orig.file_path,
                line=orig.line,
            )
            model_clone.unsaved_vulnerability_ids = [cve_value]
            model_clone.save()
            model_hash = model_clone.hash_code

            payload = self.payload.copy()
            payload.update({
                "test": orig.test.id,
                "title": orig.title,
                "cwe": orig.cwe,
                "severity": orig.severity,
                "vulnerability_ids": [{"vulnerability_id": cve_value}],
            })
            payload["found_by"] = []

            response = self.client.post(self.url, payload, format="json")
            self.assertEqual(201, response.status_code, response.content[:1000])
            new_id = response.data.get("id")
            self.assertIsNotNone(new_id)
            created = Finding.objects.get(id=new_id)

            self.assertEqual(model_hash, created.hash_code)

    def test_filter_steps_to_reproduce(self):
        # Confirm initial data
        result = self.client.get(self.url + "?steps_to_reproduce=lorem")
        self.assertEqual(result.status_code, status.HTTP_200_OK, "Could not filter on steps_to_reproduce")
        result_json = result.json()
        self.assertEqual(result_json["count"], 0)

        # Set steps to reproduce
        result = self.client.patch(self.url + "2/", data={"steps_to_reproduce": "Lorem ipsum dolor sit amet"})
        self.assertEqual(result.status_code, status.HTTP_200_OK, "Could not patch finding with steps to reproduce")
        self.assertEqual(result.json()["steps_to_reproduce"], "Lorem ipsum dolor sit amet")
        result = self.client.patch(self.url + "3/", data={"steps_to_reproduce": "Ut enim ad minim veniam"})
        self.assertEqual(result.status_code, status.HTTP_200_OK, "Could not patch finding with steps to reproduce")
        self.assertEqual(result.json()["steps_to_reproduce"], "Ut enim ad minim veniam")

        # Test
        result = self.client.get(self.url + "?steps_to_reproduce=lorem")
        self.assertEqual(result.status_code, status.HTTP_200_OK, "Could not filter on steps_to_reproduce")
        result_json = result.json()
        self.assertEqual(result_json["count"], 1)
        self.assertEqual(result_json["results"][0]["id"], 2)
        self.assertEqual(result_json["results"][0]["steps_to_reproduce"], "Lorem ipsum dolor sit amet")

        # Set steps to reproduce
        result = self.client.patch(self.url + "2/", data={"steps_to_reproduce": ""})
        self.assertEqual(result.status_code, status.HTTP_200_OK, "Could not patch finding with steps to reproduce")
        self.assertEqual(result.json()["steps_to_reproduce"], "")
        result = self.client.patch(self.url + "3/", data={"steps_to_reproduce": ""})
        self.assertEqual(result.status_code, status.HTTP_200_OK, "Could not patch finding with steps to reproduce")
        self.assertEqual(result.json()["steps_to_reproduce"], "")

    def test_severity_validation(self):
        result = self.client.patch(self.url + "2/", data={"severity": "Not a valid choice"})
        self.assertEqual(result.status_code, status.HTTP_400_BAD_REQUEST, "Severity just got set to something invalid")
        self.assertEqual(result.json()["severity"], ["Severity must be one of the following: ['Info', 'Low', 'Medium', 'High', 'Critical']"])

    def test_cvss3_validation(self):
        with self.subTest(i=0):
            self.assertEqual(None, Finding.objects.get(id=2).cvssv3)
            result = self.client.patch(self.url + "2/", data={"cvssv3": "CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", "cvssv3_score": 3})
            self.assertEqual(result.status_code, status.HTTP_200_OK)
            finding = Finding.objects.get(id=2)
            # valid so vector must be set and score calculated overrides the provided score
            self.assertEqual("CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", finding.cvssv3)
            self.assertEqual(8.8, finding.cvssv3_score)

        with self.subTest(i=1):
            result = self.client.patch(self.url + "5/", data={"cvssv3": "CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"})
            self.assertEqual(result.status_code, status.HTTP_200_OK)
            finding = Finding.objects.get(id=5)
            # valid so vector must be set and score calculated
            self.assertEqual("CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", finding.cvssv3)
            self.assertEqual(8.8, finding.cvssv3_score)

        with self.subTest(i=2):
            # extra slash makes it invalid
            result = self.client.patch(self.url + "3/", data={"cvssv3": "CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H/", "cvssv3_score": 3})
            self.assertEqual(result.status_code, status.HTTP_400_BAD_REQUEST)
            finding = Finding.objects.get(id=3)
            self.assertEqual(result.json()["cvssv3"], ["No valid CVSS3 vectors found by cvss.parse_cvss_from_text()"])
            # invalid vector, so no calculated score and no score stored
            self.assertEqual(None, finding.cvssv3)
            self.assertEqual(None, finding.cvssv3_score)

        with self.subTest(i=3):
            # no CVSS version prefix makes it invalid
            result = self.client.patch(self.url + "3/", data={"cvssv3": "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", "cvssv3_score": 4})
            self.assertEqual(result.status_code, status.HTTP_400_BAD_REQUEST)
            finding = Finding.objects.get(id=3)
            self.assertEqual(result.json()["cvssv3"], ["No valid CVSS3 vectors found by cvss.parse_cvss_from_text()"])
            # invalid vector, so no calculated score and no score stored
            self.assertEqual(None, finding.cvssv3)
            self.assertEqual(None, finding.cvssv3_score)

        with self.subTest(i=4):
            # CVSS4 version makes it invalid
            result = self.client.patch(self.url + "3/", data={"cvssv3": "CVSS:4.0/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", "cvssv3_score": 5})
            self.assertEqual(result.status_code, status.HTTP_400_BAD_REQUEST)
            self.assertEqual(result.json()["cvssv3"], ["No valid CVSS3 vectors found by cvss.parse_cvss_from_text()"])
            finding = Finding.objects.get(id=3)
            # invalid vector, so no calculated score and no score stored
            self.assertEqual(None, finding.cvssv3)
            self.assertEqual(None, finding.cvssv3_score)

        with self.subTest(i=5):
            # CVSS2 style vector makes not supported
            result = self.client.patch(self.url + "3/", data={"cvssv3": "AV:N/AC:L/Au:N/C:P/I:P/A:P", "cvssv3_score": 6})
            self.assertEqual(result.status_code, status.HTTP_400_BAD_REQUEST)
            self.assertEqual(result.json()["cvssv3"], ["Unsupported CVSS2 version detected."])
            finding = Finding.objects.get(id=3)
            # invalid vector, so no calculated score and no score stored
            self.assertEqual(None, finding.cvssv3)
            self.assertEqual(None, finding.cvssv3_score)

        with self.subTest(i=6):
            # CVSS2 prefix makes it invalid
            result = self.client.patch(self.url + "3/", data={"cvssv3": "CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P", "cvssv3_score": 7})
            self.assertEqual(result.status_code, status.HTTP_400_BAD_REQUEST)
            self.assertEqual(result.json()["cvssv3"], ["No valid CVSS3 vectors found by cvss.parse_cvss_from_text()"])
            finding = Finding.objects.get(id=3)
            # invalid vector, so no calculated score and no score stored
            self.assertEqual(None, finding.cvssv3)
            self.assertEqual(None, finding.cvssv3_score)

        with self.subTest(i=7):
            # try to put rubbish in there
            result = self.client.patch(self.url + "4/", data={"cvssv3": "happy little vector", "cvssv3_score": 3})
            self.assertEqual(result.status_code, status.HTTP_400_BAD_REQUEST)
            self.assertEqual(result.json()["cvssv3"], ["No valid CVSS3 vectors found by cvss.parse_cvss_from_text()"])
            finding = Finding.objects.get(id=4)
            # invalid vector, so no calculated score and no score stored
            self.assertEqual(None, finding.cvssv3)
            self.assertEqual(None, finding.cvssv3_score)

        with self.subTest(i=8):
            # CVSS4 in cvssv3 field
            result = self.client.patch(self.url + "3/", data={"cvssv3": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N", "cvssv3_score": 7})
            self.assertEqual(result.status_code, status.HTTP_400_BAD_REQUEST)
            self.assertEqual(result.json()["cvssv3"], ["CVSS4 vector cannot be stored in the cvssv3 field. Use the cvssv4 field."])
            finding = Finding.objects.get(id=3)
            # invalid vector, so no calculated score and no score stored
            self.assertEqual(None, finding.cvssv3)
            self.assertEqual(None, finding.cvssv3_score)

    def test_cvss4_validation(self):
        self.maxDiff = None
        with self.subTest(i=0):
            self.assertEqual(None, Finding.objects.get(id=2).cvssv3)
            result = self.client.patch(self.url + "2/", data={"cvssv4": "CVSS:4.0/AV:A/AC:H/AT:N/PR:H/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N/E:A/CR:M/IR:M/AR:M/MAV:A/MAC:H/MAT:P/MPR:L/MUI:P/MVC:L/MVI:L/MVA:L/MSC:L/MSI:H/MSA:H/S:P/AU:Y/R:U/V:C/RE:M/U:Green", "cvssv4_score": 3})
            self.assertEqual(result.status_code, status.HTTP_200_OK)
            finding = Finding.objects.get(id=2)
            # valid so vector must be set and score calculated overrides the provided score
            self.assertEqual("CVSS:4.0/AV:A/AC:H/AT:N/PR:H/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N/E:A/CR:M/IR:M/AR:M/MAV:A/MAC:H/MAT:P/MPR:L/MUI:P/MVC:L/MVI:L/MVA:L/MSC:L/MSI:H/MSA:H/S:P/AU:Y/R:U/V:C/RE:M/U:Green", finding.cvssv4)
            self.assertEqual(2.3, finding.cvssv4_score)

        with self.subTest(i=1):
            result = self.client.patch(self.url + "5/", data={"cvssv4": "CVSS:4.0/AV:A/AC:H/AT:N/PR:H/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N/E:A/CR:M/IR:M/AR:M/MAV:A/MAC:H/MAT:P/MPR:L/MUI:P/MVC:L/MVI:L/MVA:L/MSC:L/MSI:H/MSA:H/S:P/AU:Y/R:U/V:C/RE:M/U:Green"})
            self.assertEqual(result.status_code, status.HTTP_200_OK)
            finding = Finding.objects.get(id=5)
            # valid so vector must be set and score calculated
            self.assertEqual("CVSS:4.0/AV:A/AC:H/AT:N/PR:H/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N/E:A/CR:M/IR:M/AR:M/MAV:A/MAC:H/MAT:P/MPR:L/MUI:P/MVC:L/MVI:L/MVA:L/MSC:L/MSI:H/MSA:H/S:P/AU:Y/R:U/V:C/RE:M/U:Green", finding.cvssv4)
            self.assertEqual(2.3, finding.cvssv4_score)

        with self.subTest(i=2):
            # extra slash makes it invalid
            result = self.client.patch(self.url + "3/", data={"cvssv4": "CVSS:4.0/AV:A/AC:H/AT:N/PR:H/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N/E:A/CR:M/IR:M/AR:M/MAV:A/MAC:H/MAT:P/MPR:L/MUI:P/MVC:L/MVI:L/MVA:L/MSC:L/MSI:H/MSA:H/S:P/AU:Y/R:U/V:C/RE:M/U:Green/", "cvssv4_score": 3})
            self.assertEqual(result.status_code, status.HTTP_400_BAD_REQUEST)
            finding = Finding.objects.get(id=3)
            self.assertEqual(result.json()["cvssv4"], ["No valid CVSS4 vectors found by cvss.parse_cvss_from_text()"])
            # invalid vector, so no calculated score and no score stored
            self.assertEqual(None, finding.cvssv3)
            self.assertEqual(None, finding.cvssv3_score)

        with self.subTest(i=3):
            # no CVSS version prefix makes it invalid
            result = self.client.patch(self.url + "3/", data={"cvssv4": "AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N", "cvssv4_score": 4})
            self.assertEqual(result.status_code, status.HTTP_400_BAD_REQUEST)
            finding = Finding.objects.get(id=3)
            self.assertEqual(result.json()["cvssv4"], ["No valid CVSS4 vectors found by cvss.parse_cvss_from_text()"])
            # invalid vector, so no calculated score and no score stored
            self.assertEqual(None, finding.cvssv3)
            self.assertEqual(None, finding.cvssv3_score)

        with self.subTest(i=5):
            # CVSS2 style vector makes not supported
            result = self.client.patch(self.url + "3/", data={"cvssv4": "AV:N/AC:L/Au:N/C:P/I:P/A:P", "cvssv4_score": 6})
            self.assertEqual(result.status_code, status.HTTP_400_BAD_REQUEST)
            self.assertEqual(result.json()["cvssv4"], ["Unsupported CVSS2 version detected."])
            finding = Finding.objects.get(id=3)
            # invalid vector, so no calculated score and no score stored
            self.assertEqual(None, finding.cvssv4)
            self.assertEqual(None, finding.cvssv4_score)

        with self.subTest(i=6):
            # CVSS2 prefix makes it invalid
            result = self.client.patch(self.url + "3/", data={"cvssv4": "CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P", "cvssv4_score": 7})
            self.assertEqual(result.status_code, status.HTTP_400_BAD_REQUEST)
            self.assertEqual(result.json()["cvssv4"], ["No valid CVSS4 vectors found by cvss.parse_cvss_from_text()"])
            finding = Finding.objects.get(id=3)
            # invalid vector, so no calculated score and no score stored
            self.assertEqual(None, finding.cvssv4)
            self.assertEqual(None, finding.cvssv4_score)

        with self.subTest(i=7):
            # try to put rubbish in there
            result = self.client.patch(self.url + "4/", data={"cvssv4": "happy little vector", "cvssv4_score": 3})
            self.assertEqual(result.status_code, status.HTTP_400_BAD_REQUEST)
            self.assertEqual(result.json()["cvssv4"], ["No valid CVSS4 vectors found by cvss.parse_cvss_from_text()"])
            finding = Finding.objects.get(id=4)
            # invalid vector, so no calculated score and no score stored
            self.assertEqual(None, finding.cvssv4)
            self.assertEqual(None, finding.cvssv4_score)

        with self.subTest(i=8):
            # CVSS3 in CVSS4 field
            result = self.client.patch(self.url + "3/", data={"cvssv4": "CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", "cvssv4_score": 7})
            self.assertEqual(result.status_code, status.HTTP_400_BAD_REQUEST)
            self.assertEqual(result.json()["cvssv4"], ["CVSS3 vector cannot be stored in the cvssv4 field. Use the cvssv3 field."])
            finding = Finding.objects.get(id=3)
            # invalid vector, so no calculated score and no score stored
            self.assertEqual(None, finding.cvssv4)
            self.assertEqual(None, finding.cvssv4_score)


@versioned_fixtures
class FindingMetadataTest(BaseClass.BaseClassTest):
    fixtures = ["dojo_testdata.json"]

    def __init__(self, *args, **kwargs):
        self.endpoint_model = Finding
        self.endpoint_path = "findings"
        self.viewname = "finding"
        self.viewset = FindingViewSet
        self.payload = {}
        self.test_type = TestType.STANDARD
        self.deleted_objects = 3
        BaseClass.RESTEndpointTest.__init__(self, *args, **kwargs)

    def setUp(self):
        super().setUp()
        testuser = User.objects.get(username="admin")
        token = Token.objects.get(user=testuser)
        self.client = APIClient()
        self.client.credentials(HTTP_AUTHORIZATION="Token " + token.key)
        self.url = reverse(self.viewname + "-list")
        self.finding_id = 3
        self.delete_id = self.finding_id
        finding = Finding.objects.get(id=self.finding_id)
        self.base_url = f"{self.url}{self.finding_id}/metadata/"
        metadata = DojoMeta(finding=finding, name="test_meta", value="20")
        metadata.save()

    def test_create(self):
        response = self.client.post(self.base_url, data={"name": "test_meta2", "value": "40"})
        self.assertEqual(200, response.status_code, response.data)

        results = self.client.get(self.base_url).data
        correct = False
        for result in results:
            if result["name"] == "test_meta2" and result["value"] == "40":
                correct = True
                return

        self.assertTrue(correct, "Metadata was not created correctly")

    def test_create_duplicate(self):
        result = self.client.post(self.base_url, data={"name": "test_meta", "value": "40"})
        self.assertEqual(result.status_code, status.HTTP_400_BAD_REQUEST, "Metadata creation did not failed on duplicate")

    def test_get(self):
        results = self.client.get(self.base_url, format="json").data
        correct = False
        for result in results:
            if result["name"] == "test_meta" and result["value"] == "20":
                correct = True
                return

        self.assertTrue(correct, "Metadata was not created correctly")

    def test_update(self):
        self.client.put(self.base_url + "?name=test_meta", data={"name": "test_meta", "value": "40"})
        result = self.client.get(self.base_url).data[0]
        self.assertEqual(result["name"], "test_meta", "Metadata not edited correctly")
        self.assertEqual(result["value"], "40", "Metadata not edited correctly")

    def test_update_rejects_oversized_value(self):
        response = self.client.put(
            self.base_url + "?name=test_meta",
            data={"name": "test_meta", "value": "x" * 301},
        )
        self.assertEqual(status.HTTP_400_BAD_REQUEST, response.status_code, response.data)

        result = self.client.get(self.base_url).data[0]
        self.assertEqual(result["value"], "20", "Rejected update still wrote to the database")

    def test_update_rejects_missing_name(self):
        response = self.client.put(self.base_url + "?name=test_meta", data={"value": "40"})
        self.assertEqual(status.HTTP_400_BAD_REQUEST, response.status_code, response.data)
        # The unvalidated path also 400s here, but via IntegrityError with a misleading message.
        self.assertIsInstance(response.data, dict, response.data)
        self.assertIn("name", response.data)

        result = self.client.get(self.base_url).data[0]
        self.assertEqual(result["value"], "20", "Rejected update still wrote to the database")

    def test_delete(self):
        self.client.delete(self.base_url + "?name=test_meta")
        result = self.client.get(self.base_url).data
        self.assertEqual(len(result), 0, "Metadata not deleted correctly")


@versioned_fixtures
class FindingTemplatesTest(BaseClass.BaseClassTest):
    fixtures = ["dojo_testdata.json"]

    def __init__(self, *args, **kwargs):
        self.endpoint_model = Finding_Template
        self.endpoint_path = "finding_templates"
        self.viewname = "finding_template"
        self.viewset = FindingTemplatesViewSet
        self.payload = {
            "title": "Test template",
            "cwe": 0,
            "severity": "MEDIUM",
            "description": "test template",
            "mitigation": "None",
            "impact": "MEDIUM",
            "references": "",
        }
        self.update_fields = {"references": "some reference"}
        self.test_type = TestType.CONFIGURATION_PERMISSIONS
        self.deleted_objects = 1
        BaseClass.RESTEndpointTest.__init__(self, *args, **kwargs)


@versioned_fixtures
class JiraInstancesTest(BaseClass.BaseClassTest):
    fixtures = ["dojo_testdata.json"]

    def __init__(self, *args, **kwargs):
        self.endpoint_model = JIRA_Instance
        self.endpoint_path = "jira_instances"
        self.viewname = "jira_instance"
        self.viewset = JiraInstanceViewSet
        self.payload = {
            "url": "http://www.example.com",
            "username": "testuser",
            "password": "testuser",
            "default_issue_type": "Story",
            "epic_name_id": 1111,
            "open_status_key": 111,
            "close_status_key": 111,
            "info_mapping_severity": "LOW",
            "low_mapping_severity": "LOW",
            "medium_mapping_severity": "LOW",
            "high_mapping_severity": "LOW",
            "critical_mapping_severity": "LOW",
            "finding_text": "",
            "global_jira_sla_notification": False,
        }
        self.update_fields = {"epic_name_id": 1}
        self.test_type = TestType.CONFIGURATION_PERMISSIONS
        self.deleted_objects = 1
        BaseClass.RESTEndpointTest.__init__(self, *args, **kwargs)


@versioned_fixtures
class JiraIssuesTest(BaseClass.BaseClassTest):
    fixtures = ["dojo_testdata.json"]

    def __init__(self, *args, **kwargs):
        self.endpoint_model = JIRA_Issue
        self.endpoint_path = "jira_finding_mappings"
        self.viewname = "jira_issue"
        self.viewset = JiraIssuesViewSet
        self.payload = {
            "jira_id": "JIRA-1",
            "jira_key": "JIRA-1",
            "finding": 2,
        }
        self.update_fields = {"jira_change": "2022-01-02T13:47:38.021481Z"}
        self.test_type = TestType.OBJECT_PERMISSIONS
        self.permission_check_class = Finding
        self.permission_create = Permissions.Finding_Edit
        self.permission_update = Permissions.Finding_Edit
        self.permission_delete = Permissions.Finding_Edit
        self.deleted_objects = 1
        BaseClass.RESTEndpointTest.__init__(self, *args, **kwargs)


@versioned_fixtures
class JiraIssueProjectScopingTest(DojoAPITestCase):

    """
    The jira project on a jira finding mapping is writable, so a caller may only
    reference a project they are allowed to edit. A member of one product must
    not be able to attach or repoint a mapping to another product's project.
    """

    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        super().setUp()
        pt_a = self.create_product_type("scoping-pt-a")
        pt_b = self.create_product_type("scoping-pt-b")
        self.product_a = self.create_product("scoping-prod-a", prod_type=pt_a)
        self.product_b = self.create_product("scoping-prod-b", prod_type=pt_b)

        self.user = Dojo_User.objects.create(username="jira-scoping-user", is_staff=False, is_superuser=False)
        self.product_a.authorized_users.add(self.user)

        Test_Type.objects.get_or_create(name="scoping-tt")
        engagement = self.create_engagement("scoping-eng", self.product_a)
        test = self.create_test(engagement=engagement, scan_type="scoping-tt", title="scoping-test")
        self.finding = Finding.objects.create(
            title="scoping-finding", test=test, severity="Low",
            numerical_severity="S3", reporter=self.user,
        )

        # jira_instance is nullable; the scoping check only needs the projects to exist.
        self.project_a = JIRA_Project.objects.create(product=self.product_a, project_key="AAA")
        self.project_b = JIRA_Project.objects.create(product=self.product_b, project_key="BBB")

        token = Token.objects.create(user=self.user)
        self.client = APIClient()
        self.client.credentials(HTTP_AUTHORIZATION="Token " + token.key)
        self.url = reverse("jira_issue-list")

    def test_create_rejects_unauthorized_jira_project(self):
        before = JIRA_Issue.objects.count()
        response = self.client.post(self.url, {
            "jira_project": self.project_b.id, "jira_id": "1", "jira_key": "BBB-1",
            "finding": self.finding.id,
        }, format="json")
        self.assertEqual(status.HTTP_400_BAD_REQUEST, response.status_code, response.content[:500])
        self.assertEqual(before, JIRA_Issue.objects.count())

    def test_create_allows_authorized_jira_project(self):
        response = self.client.post(self.url, {
            "jira_project": self.project_a.id, "jira_id": "1", "jira_key": "AAA-1",
            "finding": self.finding.id,
        }, format="json")
        self.assertEqual(status.HTTP_201_CREATED, response.status_code, response.content[:500])
        self.assertEqual(self.project_a.id, JIRA_Issue.objects.get(id=response.data["id"]).jira_project_id)

    def test_update_rejects_unauthorized_jira_project(self):
        issue = JIRA_Issue.objects.create(jira_project=self.project_a, jira_id="1", jira_key="AAA-1", finding=self.finding)
        response = self.client.patch(f"{self.url}{issue.id}/", {"jira_project": self.project_b.id}, format="json")
        self.assertEqual(status.HTTP_400_BAD_REQUEST, response.status_code, response.content[:500])
        issue.refresh_from_db()
        self.assertEqual(self.project_a.id, issue.jira_project_id)


@versioned_fixtures
class JiraIssueAlreadyLinkedTest(DojoAPITestCase):

    """
    Which objects may share a Jira issue.

    A finding or a finding group cannot take an issue that another finding or finding group holds, in any
    product. Inside one product, only an engagement can share an issue with the other objects.
    """

    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        super().setUp()
        self.user = Dojo_User.objects.create(username="jira-linked-user", is_staff=False, is_superuser=False)
        Test_Type.objects.get_or_create(name="linked-tt")
        self.jira_instance = self._instance("linked-jira")
        self.engagement, self.finding, self.group, self.project = self._product("a")
        _, self.other_finding, _, self.other_project = self._product("b")
        self.engagement.product.authorized_users.add(self.user)
        self.held = JIRA_Issue.objects.create(
            jira_project=self.other_project, jira_id="10001", jira_key="BBB-1", finding=self.other_finding,
        )

        token = Token.objects.create(user=self.user)
        self.client = APIClient()
        self.client.credentials(HTTP_AUTHORIZATION="Token " + token.key)
        self.url = reverse("jira_issue-list")

    def _instance(self, name):
        return JIRA_Instance.objects.create(
            configuration_name=name, url=f"https://{name}.example.com", username="u",
            default_issue_type="Bug", epic_name_id=1, open_status_key=1, close_status_key=2,
            info_mapping_severity="Low", low_mapping_severity="Low", medium_mapping_severity="Low",
            high_mapping_severity="Low", critical_mapping_severity="Low",
        )

    def _product(self, name):
        product = self.create_product(f"linked-prod-{name}", prod_type=self.create_product_type(f"linked-pt-{name}"))
        engagement = self.create_engagement(f"linked-eng-{name}", product)
        test = self.create_test(engagement=engagement, scan_type="linked-tt", title=f"linked-test-{name}")
        finding = self._finding(test)
        group = Finding_Group.objects.create(name=f"linked-group-{name}", test=test, creator=self.user)
        project = JIRA_Project.objects.create(
            product=product, project_key=name.upper() * 3, jira_instance=self.jira_instance,
        )
        return engagement, finding, group, project

    def _finding(self, test):
        return Finding.objects.create(
            title="linked-finding", test=test, severity="Low", numerical_severity="S3", reporter=self.user,
        )

    def _post(self, **payload):
        return self.client.post(self.url, payload, format="json")

    def _assert_refused(self, response):
        self.assertEqual(status.HTTP_400_BAD_REQUEST, response.status_code, response.content[:500])

    def test_create_refuses_a_held_issue_however_it_is_named(self):
        parents = {"finding": self.finding.id}, {"finding_group": self.group.id}, {"engagement": self.engagement.id}
        names = (
            ("10001", "BBB-1"), ("BBB-1", "BBB-1"), ("bbb-1", "AAA-9"), ("10001", "AAA-9"), ("AAA-9", "BBB-1"),
        )
        projects = {"jira_project": self.project.id}, {}
        before = JIRA_Issue.objects.count()
        for parent in parents:
            for jira_id, jira_key in names:
                for project in projects:
                    with self.subTest(parent=parent, jira_id=jira_id, jira_key=jira_key, project=project):
                        self._assert_refused(self._post(jira_id=jira_id, jira_key=jira_key, **parent, **project))
        self.assertEqual(before, JIRA_Issue.objects.count())

    def test_create_refuses_a_jira_id_that_is_not_an_id_or_key(self):
        for jira_id in ("10001?a", "10001/", "./10001", "%310001", "010001", "BBB-01", "+10001", "\u0661\u0660"):
            with self.subTest(jira_id=jira_id):
                self._assert_refused(self._post(jira_id=jira_id, jira_key="AAA-9", finding=self.finding.id))

    def test_update_refuses_a_held_issue(self):
        own = JIRA_Issue.objects.create(
            jira_project=self.project, jira_id="10009", jira_key="AAA-9", finding=self.finding,
        )
        for payload in ({"jira_id": "10001"}, {"jira_id": "BBB-1"}, {"jira_key": "BBB-1"}):
            with self.subTest(payload=payload):
                self._assert_refused(self.client.patch(f"{self.url}{own.id}/", payload, format="json"))
        own.refresh_from_db()
        self.assertEqual(("10009", "AAA-9"), (own.jira_id, own.jira_key))

    def test_existing_shared_link_stays_editable(self):
        shared = JIRA_Issue.objects.create(
            jira_project=self.project, jira_id="10001", jira_key="BBB-1", finding=self.finding,
        )
        response = self.client.patch(
            f"{self.url}{shared.id}/", {"jira_id": "10001", "jira_change": "2026-01-02T13:47:38Z"}, format="json",
        )
        self.assertEqual(status.HTTP_200_OK, response.status_code, response.content[:500])

    def test_create_allows_an_issue_nothing_holds(self):
        response = self._post(jira_id="10002", jira_key="BBB-2", finding=self.finding.id)
        self.assertEqual(status.HTTP_201_CREATED, response.status_code, response.content[:500])

    def test_create_allows_the_same_id_on_another_jira_server(self):
        self.project.jira_instance = self._instance("linked-jira-2")
        self.project.save()
        response = self._post(jira_id="10001", jira_key="AAA-1", finding=self.finding.id)
        self.assertEqual(status.HTTP_201_CREATED, response.status_code, response.content[:500])

    def test_only_an_engagement_can_share_an_issue_inside_its_product(self):
        JIRA_Issue.objects.create(jira_project=self.project, jira_id="10003", jira_key="AAA-3", finding=self.finding)
        second = self._finding(self.finding.test)
        self._assert_refused(self._post(jira_id="10003", jira_key="AAA-3", finding_group=self.group.id))
        self._assert_refused(self._post(jira_id="10003", jira_key="AAA-3", finding=second.id))
        response = self._post(jira_id="10003", jira_key="AAA-3", engagement=self.engagement.id)
        self.assertEqual(status.HTTP_201_CREATED, response.status_code, response.content[:500])

    def test_a_finding_or_group_cannot_take_an_issue_a_finding_group_holds(self):
        JIRA_Issue.objects.create(jira_project=self.project, jira_id="10004", jira_key="AAA-4", finding_group=self.group)
        member = self._finding(self.finding.test)
        self.group.findings.add(member)
        other_group = Finding_Group.objects.create(name="linked-group-a2", test=self.finding.test, creator=self.user)
        for parent in ({"finding": member.id}, {"finding": self.finding.id}, {"finding_group": other_group.id}):
            with self.subTest(parent=parent):
                response = self._post(jira_id="10004", jira_key="AAA-4", **parent)
                JIRA_Issue.objects.filter(jira_id="10004").exclude(finding_group=self.group).delete()
                self._assert_refused(response)

    def test_update_that_moves_a_mapping_to_another_finding_is_checked(self):
        JIRA_Issue.objects.create(jira_project=self.project, jira_id="10005", jira_key="AAA-5", finding=self.finding)
        second = self._finding(self.finding.test)
        group_link = JIRA_Issue.objects.create(
            jira_project=self.project, jira_id="10005", jira_key="AAA-5", finding_group=self.group,
        )
        response = self.client.patch(
            f"{self.url}{group_link.id}/", {"finding": second.id, "finding_group": None}, format="json",
        )
        self._assert_refused(response)
        group_link.refresh_from_db()
        self.assertEqual((None, self.group.id), (group_link.finding_id, group_link.finding_group_id))

    def test_a_mapping_the_default_manager_hides_still_holds_its_issue(self):
        saved = {label: dict(funcs) for label, funcs in _DEFAULT_QUERYSET_FILTERS.items()}
        held_id = self.held.id
        register_default_queryset_filter("dojo.JIRA_Issue", "hide-held", lambda qs: qs.exclude(pk=held_id))
        try:
            self._assert_refused(self._post(jira_id="10001", jira_key="BBB-1", finding=self.finding.id))
        finally:
            _DEFAULT_QUERYSET_FILTERS.clear()
            _DEFAULT_QUERYSET_FILTERS.update(saved)

    def test_create_refuses_a_jira_key_that_is_not_a_key(self):
        keys = ("BBB-1?a", "BBB-1/", "./BBB-1", "BBB-01", "10001", "BBB 1", "-1", "BBB-\u0661")
        for number, jira_key in enumerate(keys, start=20001):
            with self.subTest(jira_key=jira_key):
                finding = self._finding(self.finding.test)
                self._assert_refused(self._post(jira_id=str(number), jira_key=jira_key, finding=finding.id))

    def test_update_keeps_an_unchanged_jira_key(self):
        own = JIRA_Issue.objects.create(
            jira_project=self.project, jira_id="10010", jira_key="legacy key", finding=self.finding,
        )
        response = self.client.patch(
            f"{self.url}{own.id}/", {"jira_key": "legacy key", "jira_change": "2026-01-02T13:47:38Z"}, format="json",
        )
        self.assertEqual(status.HTTP_200_OK, response.status_code, response.content[:500])

    def _post_resolved(self, jira_get_issue, **payload):
        self.system_settings(enable_jira=True)
        with patch("dojo.jira.services.jira_get_issue", **jira_get_issue) as get_issue:
            response = self._post(**payload)
        return response, get_issue

    def test_create_refuses_a_reference_jira_resolves_to_a_held_issue(self):
        # a key the held issue kept after a project move matches no stored value, but Jira resolves it
        held_issue = MagicMock(id=10001, key="BBB-1")
        before = JIRA_Issue.objects.count()
        for parent in ({"finding": self.finding.id}, {"finding_group": self.group.id}):
            with self.subTest(parent=parent):
                response, get_issue = self._post_resolved(
                    {"return_value": held_issue}, jira_id="OLD-1", jira_key="OLD-1", **parent,
                )
                self._assert_refused(response)
                get_issue.assert_called_once_with(self.project, "OLD-1")
        self.assertEqual(before, JIRA_Issue.objects.count())

    def test_create_refuses_a_reference_jira_cannot_resolve(self):
        before = JIRA_Issue.objects.count()
        for jira_get_issue in ({"return_value": None}, {"side_effect": requests.exceptions.ConnectionError}):
            with self.subTest(jira_get_issue=jira_get_issue):
                response, _ = self._post_resolved(
                    jira_get_issue, jira_id="10077", jira_key="AAA-77", finding=self.finding.id,
                )
                self._assert_refused(response)
                self.assertIn(b"does not exist or cannot be retrieved", response.content)
        self.assertEqual(before, JIRA_Issue.objects.count())

    def test_create_allows_a_reference_jira_resolves_to_a_free_issue(self):
        response, get_issue = self._post_resolved(
            {"return_value": MagicMock(id=10077, key="AAA-77")},
            jira_id="10077", jira_key="AAA-77", finding=self.finding.id, jira_project=self.project.id,
        )
        self.assertEqual(status.HTTP_201_CREATED, response.status_code, response.content[:500])
        get_issue.assert_called_once_with(self.project, "10077")

    def test_create_does_not_ask_jira_while_jira_is_disabled(self):
        self.system_settings(enable_jira=False)
        with patch("dojo.jira.services.jira_get_issue") as get_issue:
            response = self._post(jira_id="10078", jira_key="AAA-78", finding=self.finding.id)
        self.assertEqual(status.HTTP_201_CREATED, response.status_code, response.content[:500])
        get_issue.assert_not_called()

    def _form_is_valid(self, finding, jira_issue_key, jira_issue_id):
        form = JIRAFindingForm(
            {"jiraform-jira_issue": jira_issue_key}, prefix="jiraform", instance=finding,
            jira_project=self.project, push_all=False,
        )
        with patch("dojo.jira.services.jira_get_issue", return_value=MagicMock(id=jira_issue_id)):
            return form.is_valid(), form.errors

    def test_finding_form_applies_the_same_rule_as_the_api(self):
        engagement_holder, _, _, engagement_project = self._product("c")
        JIRA_Issue.objects.create(
            jira_project=engagement_project, jira_id="10006", jira_key="CCC-6", engagement=engagement_holder,
        )
        JIRA_Issue.objects.create(jira_project=self.project, jira_id="10007", jira_key="AAA-7", finding_group=self.group)
        JIRA_Issue.objects.create(jira_project=self.project, jira_id="10008", jira_key="AAA-8", engagement=self.engagement)
        cases = (
            (self.finding, "BBB-1", "10001", False),  # held by a finding in another product
            (self.finding, "CCC-6", "10006", False),  # held by an engagement in another product
            (self.finding, "AAA-7", "10007", False),  # held by a finding group in the same product
            (self.finding, "AAA-8", "10008", True),  # held by the engagement of the same product
            (None, "BBB-1", "10001", False),  # a new finding, held by a finding in another product
            (None, "AAA-7", "10007", False),  # a new finding, held by a finding group in the same product
            (None, "AAA-8", "10008", True),  # a new finding, held by the engagement of the same product
        )
        for finding, key, jira_id, expected in cases:
            with self.subTest(finding=finding, key=key):
                valid, errors = self._form_is_valid(finding, key, jira_id)
                self.assertEqual(expected, valid, errors)

    def test_finding_group_page_applies_the_same_rule_as_the_api(self):
        self.system_settings(enable_jira=True)
        own = JIRA_Issue.objects.create(
            jira_project=self.project, jira_id="10050", jira_key="AAA-50", finding_group=self.group,
        )
        admin = Dojo_User.objects.create(username="jira-linked-admin", is_staff=True, is_superuser=True)
        self.client.force_login(admin)
        held_issue = MagicMock(id="10001", key="BBB-1")
        with patch("dojo.jira.helper.jira_get_issue", return_value=held_issue):
            response = self.client.post(
                reverse("view_finding_group", args=(self.group.id,)), {"name": self.group.name, "jira_issue": "BBB-1"},
                follow=True,
            )
        self.assertRedirects(response, reverse("view_finding_group", args=(self.group.id,)))
        self.assertIn(
            "JIRA issue BBB-1 is already linked to another object.", [str(m) for m in response.context["messages"]],
        )
        self.assertEqual([own.id], list(JIRA_Issue.objects.filter(finding_group=self.group).values_list("id", flat=True)))


@versioned_fixtures
class JiraProjectTest(BaseClass.BaseClassTest):
    fixtures = ["dojo_testdata.json"]

    def __init__(self, *args, **kwargs):
        self.endpoint_model = JIRA_Project
        self.endpoint_path = "jira_projects"
        self.viewname = "jira_project"
        self.viewset = JiraProjectViewSet
        self.payload = {
            "project_key": "TEST KEY",
            "component": "",
            "push_all_issues": False,
            "enable_engagement_epic_mapping": False,
            "push_notes": False,
            "product": 1,
            "jira_instance": 2,
        }
        self.update_fields = {"jira_instance": 3}
        self.test_type = TestType.OBJECT_PERMISSIONS
        self.permission_check_class = Product
        self.permission_create = Permissions.Product_Edit
        self.permission_update = Permissions.Product_Edit
        self.permission_delete = Permissions.Product_Edit
        self.deleted_objects = 1
        BaseClass.RESTEndpointTest.__init__(self, *args, **kwargs)

    # Regression: a deeply nested JSON string in a JSON field answered a 500 instead of a 400
    def test_json_field_deeply_nested_string_is_invalid_json(self):
        count = JIRA_Project.objects.count()
        for field in ("custom_fields", "close_transition_fields", "reopen_transition_fields"):
            for depth in (10001, 100000):
                with self.subTest(field=field, depth=depth):
                    response = self.client.post(self.url, {**self.payload, field: "[" * depth + "]" * depth}, format="json")
                    self.assertEqual(400, response.status_code, response.content[:1000])
                    self.assertIn("Invalid JSON", str(response.data[field]))
        self.assertEqual(count, JIRA_Project.objects.count())

    # The accepted limit survives a real write: a JSON string nested exactly 10000 levels deep is
    # stored in the jsonb column and reads back at the same depth.
    def test_json_field_nested_at_limit_is_stored(self):
        depth = 10000
        response = self.client.post(self.url, {**self.payload, "custom_fields": "[" * depth + "]" * depth}, format="json")
        self.assertEqual(201, response.status_code, response.content[:1000])
        value = JIRA_Project.objects.get(id=response.data["id"]).custom_fields
        levels = 0
        while isinstance(value, list):
            levels += 1
            value = value[0] if value else None
        self.assertEqual(depth, levels)

    # A payload written before suppress_sla_notification_comments existed keeps working, and both SLA
    # comment fields stay plain booleans in every response.
    def test_sla_comment_fields_are_booleans_and_old_payloads_still_work(self):
        for sent in (False, True):
            created = self.client.post(self.url, {**self.payload, "product_jira_sla_notification": sent}, format="json")
            self.assertEqual(201, created.status_code, created.content[:1000])
            fetched = self.client.get(f"{self.url}{created.data['id']}/", format="json")
            self.assertEqual(200, fetched.status_code, fetched.content[:1000])
            persisted = JIRA_Project.objects.get(pk=created.data["id"])
            self.assertEqual(
                (
                    created.data["product_jira_sla_notification"], created.data["suppress_sla_notification_comments"],
                    fetched.data["product_jira_sla_notification"], fetched.data["suppress_sla_notification_comments"],
                    persisted.product_jira_sla_notification, persisted.suppress_sla_notification_comments,
                ),
                (sent, False, sent, False, sent, False),
                msg=f"sent product_jira_sla_notification={sent!r} without the new field",
            )
            self.assertIs(type(fetched.data["product_jira_sla_notification"]), bool)
            self.assertIs(type(fetched.data["suppress_sla_notification_comments"]), bool)

    def test_sla_comment_setting_cannot_both_send_and_suppress(self):
        both = {"product_jira_sla_notification": True, "suppress_sla_notification_comments": True}
        created = self.client.post(self.url, {**self.payload, **both}, format="json")
        self.assertEqual(400, created.status_code, created.content[:1000])
        self.assertIn("suppress_sla_notification_comments", created.data)

        # A PATCH is checked against the stored value of the field it leaves out.
        created = self.client.post(self.url, {**self.payload, "suppress_sla_notification_comments": True}, format="json")
        self.assertEqual(201, created.status_code, created.content[:1000])
        relative_url = f"{self.url}{created.data['id']}/"
        response = self.client.patch(relative_url, {"product_jira_sla_notification": True}, format="json")
        self.assertEqual(400, response.status_code, response.content[:1000])
        persisted = JIRA_Project.objects.get(pk=created.data["id"])
        self.assertEqual((persisted.product_jira_sla_notification, persisted.suppress_sla_notification_comments), (False, True))

        # Switching from suppress to send in one request is fine.
        response = self.client.patch(relative_url, {"product_jira_sla_notification": True, "suppress_sla_notification_comments": False}, format="json")
        self.assertEqual(200, response.status_code, response.content[:1000])
        persisted.refresh_from_db()
        self.assertEqual((persisted.product_jira_sla_notification, persisted.suppress_sla_notification_comments), (True, False))


@versioned_fixtures
class SonarqubeIssueTest(BaseClass.BaseClassTest):
    fixtures = ["dojo_testdata.json"]

    def __init__(self, *args, **kwargs):
        self.endpoint_model = Sonarqube_Issue
        self.endpoint_path = "sonarqube_issues"
        self.viewname = "sonarqube_issue"
        self.viewset = SonarqubeIssueViewSet
        self.payload = {
            "key": "AREwS5n5TxsFUNm31CxP",
            "status": "OPEN",
            "type": "VULNERABILITY",
        }
        self.update_fields = {"key": "AREwS5n5TxsFUNm31CxP"}
        self.test_type = TestType.STANDARD
        self.deleted_objects = 2
        BaseClass.RESTEndpointTest.__init__(self, *args, **kwargs)


@versioned_fixtures
class SonarqubeIssuesTransitionTest(BaseClass.BaseClassTest):
    fixtures = ["dojo_testdata.json"]

    def __init__(self, *args, **kwargs):
        self.endpoint_model = Sonarqube_Issue_Transition
        self.endpoint_path = "sonarqube_transitions"
        self.viewname = "sonarqube_issue_transition"
        self.viewset = SonarqubeIssuesTransitionTest
        self.payload = {
            "sonarqube_issue": 1,
            "finding_status": "Active, Verified",
            "sonarqube_status": "OPEN",
            "transitions": "confirm",
        }
        self.update_fields = {"sonarqube_status": "CLOSED"}
        self.test_type = TestType.STANDARD
        BaseClass.RESTEndpointTest.__init__(self, *args, **kwargs)


@versioned_fixtures
class ProductTest(BaseClass.BaseClassTest):
    fixtures = ["dojo_testdata.json"]

    def __init__(self, *args, **kwargs):
        self.endpoint_model = Product
        self.endpoint_path = "products"
        self.viewname = "product"
        self.viewset = ProductViewSet
        self.payload = {
            "product_manager": 2,
            "technical_contact": 3,
            "team_manager": 2,
            "prod_type": 1,
            "name": "Test Product",
            "description": "test product",
            "tags": ["mytag", "yourtag"],
        }
        self.update_fields = {"prod_type": 2}
        self.test_type = TestType.OBJECT_PERMISSIONS
        self.permission_check_class = Product
        self.permission_create = Permissions.Product_Type_Add_Product
        self.permission_update = Permissions.Product_Edit
        self.permission_delete = Permissions.Product_Delete
        self.deleted_objects = 25
        BaseClass.RESTEndpointTest.__init__(self, *args, **kwargs)


@versioned_fixtures
class AssetTest(BaseClass.BaseClassTest):
    fixtures = ["dojo_testdata.json"]

    def __init__(self, *args, **kwargs):
        self.endpoint_model = Product
        self.endpoint_path = "assets"
        self.viewname = "asset"
        self.viewset = AssetViewSet
        self.payload = {
            "product_manager": 2,
            "technical_contact": 3,
            "team_manager": 2,
            "organization": 1,
            "name": "Test Product",
            "description": "test product",
            "tags": ["mytag", "yourtag"],
        }
        self.update_fields = {"organization": 2}
        self.test_type = TestType.OBJECT_PERMISSIONS
        self.permission_check_class = Product
        self.permission_create = Permissions.Product_Type_Add_Product
        self.permission_update = Permissions.Product_Edit
        self.permission_delete = Permissions.Product_Delete
        self.deleted_objects = 25
        BaseClass.RESTEndpointTest.__init__(self, *args, **kwargs)


@versioned_fixtures
class TestsTest(BaseClass.RelatedObjectsTest, BaseClass.BaseClassTest):
    fixtures = ["dojo_testdata.json"]

    def __init__(self, *args, **kwargs):
        self.endpoint_model = Test
        self.endpoint_path = "tests"
        self.viewname = "test"
        self.viewset = TestsViewSet
        self.payload = {
            "test_type": 1,
            "environment": 1,
            "engagement": 2,
            "notes": [],
            "target_start": "2017-01-12T00:00",
            "target_end": "2017-01-12T00:00",
            "percent_complete": 0,
            "lead": 2,
            "tags": [],
            "version": "1.0",
            "branch_tag": "master",
            "commit_hash": "1234567890abcdefghijkl",
        }
        self.update_fields = {"percent_complete": 100}
        self.test_type = TestType.OBJECT_PERMISSIONS
        self.permission_check_class = Test
        self.permission_create = Permissions.Test_Add
        self.permission_update = Permissions.Test_Edit
        self.permission_delete = Permissions.Test_Delete
        self.deleted_objects = 5
        self.delete_id = 55
        BaseClass.RESTEndpointTest.__init__(self, *args, **kwargs)


@versioned_fixtures
class NoteTypesTest(BaseClass.BaseClassTest):
    fixtures = ["dojo_testdata.json"]

    def __init__(self, *args, **kwargs):
        self.endpoint_model = Note_Type
        self.endpoint_path = "note_type"
        self.viewname = "note_type"
        self.viewset = NoteTypeViewSet
        self.payload = {
            "name": "Test Note",
            "description": "not that much",
            "is_single": False,
            "is_active": True,
            "is_mandatory": False,
        }
        self.update_fields = {"description": "changed description"}
        self.test_type = TestType.CONFIGURATION_PERMISSIONS
        self.deleted_objects = 1
        BaseClass.RESTEndpointTest.__init__(self, *args, **kwargs)


@versioned_fixtures
class NotesTest(BaseClass.BaseClassTest):
    fixtures = ["dojo_testdata.json"]

    def __init__(self, *args, **kwargs):
        self.endpoint_model = Notes
        self.endpoint_path = "notes"
        self.viewname = "notes"
        self.viewset = NotesViewSet
        self.payload = {
            "id": 1,
            "entry": "updated_entry",
            "author": '{"username": "admin"}',
            "editor": '{"username": "user1"}',
        }
        self.update_fields = {"entry": "changed entry"}
        self.test_type = TestType.STANDARD
        BaseClass.RESTEndpointTest.__init__(self, *args, **kwargs)

    # Regression: PATCH /api/v2/notes/<id>/ without an "entry" (e.g. a body that
    # only carries read-only fields such as note_type) set entry to None and
    # inserted a NoteHistory row with data=NULL, hitting the NOT NULL constraint
    # on dojo_notehistory.data -> HTTP 500. It also silently blanked the note body.
    @parameterized.expand([
        # (patch payload, does the note body change?)
        ({"note_type": None}, False),   # only a read-only field -> empty validated_data
        ({}, False),                    # empty partial update
        ({"entry": "changed via patch"}, True),
    ])
    def test_partial_update_entry_handling(self, patch_payload, entry_should_change):
        listing = self.client.get(self.url, format="json").data
        note_id = listing["results"][0]["id"]
        detail_url = f"{self.url}{note_id}/"
        original_entry = Notes.objects.get(id=note_id).entry
        history_before = Notes.objects.get(id=note_id).history.count()

        response = self.client.patch(detail_url, patch_payload, format="json")
        self.assertEqual(200, response.status_code, response.content[:1000])

        note = Notes.objects.get(id=note_id)
        # A NoteHistory row is never written with data=NULL, whichever payload.
        self.assertFalse(
            note.history.filter(data__isnull=True).exists(),
            msg="a NoteHistory row was persisted with data=NULL",
        )
        if entry_should_change:
            self.assertEqual(
                note.entry, "changed via patch",
                msg=f"expected entry updated, persisted={note.entry!r}",
            )
            self.assertEqual(
                note.history.count(), history_before + 1,
                msg="an entry change should append exactly one history revision",
            )
        else:
            self.assertEqual(
                note.entry, original_entry,
                msg=f"expected entry preserved={original_entry!r}, persisted={note.entry!r}",
            )
            self.assertEqual(
                note.history.count(), history_before,
                msg="a partial update that leaves the body unchanged must add no history",
            )


# Regression: a note with no type returned "note_type": null, but the schema declared it non-nullable.
class NoteSchemaNullabilityTest(DojoAPITestCase):
    def test_a_note_without_type_or_editor_returns_nulls_the_schema_allows(self):
        note = Notes.objects.create(entry="no type", author=User.objects.create(username="note-schema-author"))
        note.history.add(NoteHistory.objects.create(data="first", current_editor=None, note_type=None))
        body = NoteSerializer(note).data
        self.assertIsNone(body["note_type"])
        self.assertIsNone(body["history"][0]["note_type"])
        self.assertIsNone(body["history"][0]["current_editor"])
        components = get_open_api3_json_schema()["components"]["schemas"]
        for component, field in (("Note", "note_type"), ("NoteHistory", "note_type"), ("NoteHistory", "current_editor")):
            with self.subTest(f"{component}.{field}"):
                declared = components[component]["properties"][field]
                self.assertTrue(declared.get("nullable"), f"{component}.{field} returns null but the schema declares {declared}")


@versioned_fixtures
class UsersTest(BaseClass.BaseClassTest):
    fixtures = ["dojo_testdata.json"]

    def __init__(self, *args, **kwargs):
        self.endpoint_model = User
        self.endpoint_path = "users"
        self.viewname = "user"
        self.viewset = UsersViewSet
        self.payload = {
            "username": "test_user",
            "first_name": "test",
            "last_name": "user",
            "email": "example@email.com",
            "is_active": True,
            "configuration_permissions": [217, 218],
        }
        self.update_fields = {"first_name": "test changed", "configuration_permissions": [219, 220]}
        self.test_type = TestType.CONFIGURATION_PERMISSIONS
        self.deleted_objects = 12
        BaseClass.RESTEndpointTest.__init__(self, *args, **kwargs)

    def test_create(self):
        payload = self.payload.copy() | {
            "password": "testTEST1234!@#$",
        }
        length = self.endpoint_model.objects.count()
        response = self.client.post(self.url, payload)
        self.assertEqual(201, response.status_code, response.content[:1000])
        self.assertEqual(self.endpoint_model.objects.count(), length + 1)

    def test_create_user_with_non_configuration_permissions(self):
        payload = self.payload.copy() | {
            "password": "testTEST1234!@#$",
        }
        payload["configuration_permissions"] = [25, 26]  # these permissions exist but user can not assign them becaause they are not "configuration_permissions"
        response = self.client.post(self.url, payload)
        self.assertEqual(response.status_code, 400)
        self.assertIn("object does not exist", response.data["message"])

    def test_update_user_with_non_configuration_permissions(self):
        payload = {}
        payload["configuration_permissions"] = [25, 26]  # these permissions exist but user can not assign them becaause they are not "configuration_permissions"
        response = self.client.patch(self.url + "3/", payload)
        self.assertEqual(response.status_code, 400)
        self.assertIn("object does not exist", response.data["message"])

    def test_update_user_other_permissions_will_not_leak_and_stay_untouched(self):
        payload = {}
        payload["configuration_permissions"] = [217, 218, 219]
        response = self.client.patch(self.url + "6/", payload)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data["configuration_permissions"], payload["configuration_permissions"])
        user_permissions = User.objects.get(username="user5").user_permissions.all().values_list("id", flat=True)
        self.assertEqual(set(user_permissions), set(payload["configuration_permissions"] + [26, 28]))


@versioned_fixtures
class UserContactInfoTest(BaseClass.BaseClassTest):
    fixtures = ["dojo_testdata.json"]

    def __init__(self, *args, **kwargs):
        self.endpoint_model = UserContactInfo
        self.endpoint_path = "user_contact_infos"
        self.viewname = "usercontactinfo"
        self.viewset = UserContactInfoViewSet
        self.payload = {
            "user": 4,
            "title": "Sir",
            "phone_number": "+999999999",
            "cell_number": "+999999999",
            "twitter_username": "defectdojo",
        }
        self.update_fields = {"title": "Lady"}
        self.test_type = TestType.STANDARD
        self.deleted_objects = 1
        BaseClass.RESTEndpointTest.__init__(self, *args, **kwargs)


@versioned_fixtures
class ProductPermissionTest(DojoAPITestCase):
    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        testuser = User.objects.get(username="user1")
        token = Token.objects.get(user=testuser)
        self.client = APIClient()
        self.client.credentials(HTTP_AUTHORIZATION="Token " + token.key)

    def test_user_should_not_have_access_to_product_3_in_list(self):
        response = self.client.get(
            reverse("product-list"), format="json")
        for obj in response.data["results"]:
            self.assertNotEqual(obj["id"], 3)

    def test_user_should_not_have_access_to_product_3_in_detail(self):
        response = self.client.get("http://testserver/api/v2/products/3/")
        self.assertEqual(response.status_code, 404)


@test_tag("non-parallel")
@versioned_fixtures
class ImportScanTest(BaseClass.BaseClassTest):
    fixtures = ["dojo_testdata.json"]

    def __init__(self, *args, **kwargs):
        self.endpoint_model = Test
        self.endpoint_path = "import-scan"
        self.viewname = "importscan"
        self.viewset = ImportScanView

        testfile = Path("tests/zap_sample.xml").open(encoding="utf-8")  # noqa: SIM115
        self.payload = {
            "minimum_severity": "Low",
            "active": False,
            "verified": True,
            "scan_type": "ZAP Scan",
            "file": testfile,
            "engagement": 1,
            "lead": 2,
            "tags": ["ci/cd", "api"],
            "version": "1.0.0",
        }
        self.test_type = TestType.OBJECT_PERMISSIONS
        self.permission_create = Permissions.Import_Scan_Result
        BaseClass.RESTEndpointTest.__init__(self, *args, **kwargs)

    def __del__(self: object):
        self.payload["file"].close()

    @patch("dojo.importers.default_reimporter.DefaultReImporter.process_scan")
    @patch("dojo.importers.default_importer.DefaultImporter.process_scan")
    @patch("dojo.authorization.api_permissions.user_has_permission")
    def test_create_not_authorized_product_name_engagement_name(self, mock, importer_mock, reimporter_mock):
        mock.return_value = False
        importer_mock.return_value = IMPORTER_MOCK_RETURN_VALUE
        reimporter_mock.return_value = REIMPORTER_MOCK_RETURN_VALUE

        with Path("tests/zap_sample.xml").open(encoding="utf-8") as testfile:
            payload = {
                "minimum_severity": "Low",
                "active": False,
                "verified": True,
                "scan_type": "ZAP Scan",
                "file": testfile,
                "product_name": "Python How-to",
                "engagement_name": "April monthly engagement",
                "lead": 2,
                "tags": ["ci/cd", "api"],
                "version": "1.0.0",
            }

            response = self.client.post(self.url, payload)
            self.assertEqual(403, response.status_code, response.content[:1000])
            mock.assert_called_with(User.objects.get(username="admin"),
                Engagement.objects.get(id=2),  # engagement id found via product name and engagement name
                permission_to_action(Permissions.Import_Scan_Result))
            importer_mock.assert_not_called()
            reimporter_mock.assert_not_called()

    @patch("dojo.importers.default_reimporter.DefaultReImporter.process_scan")
    @patch("dojo.importers.default_importer.DefaultImporter.process_scan")
    @patch("dojo.authorization.api_permissions.user_has_permission")
    def test_create_not_authorized_product_name_engagement_name_auto_create_engagement(self, mock, importer_mock, reimporter_mock):
        mock.return_value = False
        importer_mock.return_value = IMPORTER_MOCK_RETURN_VALUE
        reimporter_mock.return_value = REIMPORTER_MOCK_RETURN_VALUE

        with Path("tests/zap_sample.xml").open(encoding="utf-8") as testfile:
            payload = {
                "minimum_severity": "Low",
                "active": False,
                "verified": True,
                "scan_type": "ZAP Scan",
                "file": testfile,
                "product_name": "Python How-to",
                "engagement_name": "New engagement",
                "lead": 2,
                "tags": ["ci/cd", "api"],
                "version": "1.0.0",
                "auto_create_context": True,
            }

            response = self.client.post(self.url, payload)
            self.assertEqual(403, response.status_code, response.content[:1000])
            mock.assert_called_with(User.objects.get(username="admin"),
                Product.objects.get(id=1),
                permission_to_action(Permissions.Engagement_Add))
            importer_mock.assert_not_called()
            reimporter_mock.assert_not_called()

    @patch("dojo.importers.default_reimporter.DefaultReImporter.process_scan")
    @patch("dojo.importers.default_importer.DefaultImporter.process_scan")
    @patch("dojo.authorization.api_permissions.user_has_permission")
    def test_create_not_authorized_product_name_engagement_name_auto_create_product(self, mock, importer_mock, reimporter_mock):
        mock.return_value = False
        importer_mock.return_value = IMPORTER_MOCK_RETURN_VALUE
        reimporter_mock.return_value = REIMPORTER_MOCK_RETURN_VALUE

        with Path("tests/zap_sample.xml").open(encoding="utf-8") as testfile:
            payload = {
                "minimum_severity": "Low",
                "active": False,
                "verified": True,
                "scan_type": "ZAP Scan",
                "file": testfile,
                "product_type_name": "books",
                "product_name": "New Product",
                "engagement_name": "New engagement",
                "lead": 2,
                "tags": ["ci/cd", "api"],
                "version": "1.0.0",
                "auto_create_context": True,
            }

            response = self.client.post(self.url, payload)
            self.assertEqual(403, response.status_code, response.content[:1000])
            mock.assert_called_with(User.objects.get(username="admin"),
                Product_Type.objects.get(id=1),
                permission_to_action(Permissions.Product_Type_Add_Product))
            importer_mock.assert_not_called()
            reimporter_mock.assert_not_called()

    @patch("dojo.importers.default_reimporter.DefaultReImporter.process_scan")
    @patch("dojo.importers.default_importer.DefaultImporter.process_scan")
    @patch("dojo.authorization.api_permissions.user_has_global_permission")
    def test_create_not_authorized_product_name_engagement_name_auto_create_product_type(self, mock, importer_mock, reimporter_mock):
        mock.return_value = False
        importer_mock.return_value = IMPORTER_MOCK_RETURN_VALUE
        reimporter_mock.return_value = REIMPORTER_MOCK_RETURN_VALUE

        with Path("tests/zap_sample.xml").open(encoding="utf-8") as testfile:
            payload = {
                "minimum_severity": "Low",
                "active": False,
                "verified": True,
                "scan_type": "ZAP Scan",
                "file": testfile,
                "product_type_name": "more books",
                "product_name": "New Product",
                "engagement_name": "New engagement",
                "lead": 2,
                "tags": ["ci/cd", "api"],
                "version": "1.0.0",
                "auto_create_context": True,
            }

            response = self.client.post(self.url, payload)
            self.assertEqual(403, response.status_code, response.content[:1000])
            mock.assert_called_with(User.objects.get(username="admin"),
                permission_to_action(Permissions.Product_Type_Add))
            importer_mock.assert_not_called()
            reimporter_mock.assert_not_called()

    @patch("dojo.importers.default_reimporter.DefaultReImporter.process_scan")
    @patch("dojo.importers.default_importer.DefaultImporter.process_scan")
    @patch("dojo.authorization.api_permissions.user_has_permission")
    def test_create_authorized_product_name_engagement_name_auto_create_engagement(self, mock, importer_mock, reimporter_mock):
        """Test creating a new engagement should also check for import scan permission in the product"""
        mock.return_value = True
        importer_mock.return_value = IMPORTER_MOCK_RETURN_VALUE
        reimporter_mock.return_value = REIMPORTER_MOCK_RETURN_VALUE

        with Path("tests/zap_sample.xml").open(encoding="utf-8") as testfile:
            payload = {
                "minimum_severity": "Low",
                "active": False,
                "verified": True,
                "scan_type": "ZAP Scan",
                "file": testfile,
                "product_name": "Python How-to",
                "engagement_name": "New engagement",
                "lead": 2,
                "tags": ["ci/cd", "api"],
                "version": "1.0.0",
                "auto_create_context": True,
            }

            response = self.client.post(self.url, payload)
            self.assertEqual(201, response.status_code, response.content[:1000])
            mock.assert_has_calls([
                call(User.objects.get(username="admin"),
                    Product.objects.get(id=1),
                    permission_to_action(Permissions.Engagement_Add)),
                call(User.objects.get(username="admin"),
                    Product.objects.get(id=1),
                    permission_to_action(Permissions.Import_Scan_Result)),
            ])
            importer_mock.assert_called_once()
            reimporter_mock.assert_not_called()

    @patch("dojo.importers.default_reimporter.DefaultReImporter.process_scan")
    @patch("dojo.importers.default_importer.DefaultImporter.process_scan")
    @patch("dojo.authorization.api_permissions.user_has_permission")
    def test_create_authorized_product_name_engagement_name_auto_create_product(self, mock, importer_mock, reimporter_mock):
        mock.return_value = True
        importer_mock.return_value = IMPORTER_MOCK_RETURN_VALUE
        reimporter_mock.return_value = REIMPORTER_MOCK_RETURN_VALUE
        with Path("tests/zap_sample.xml").open(encoding="utf-8") as testfile:
            payload = {
                "minimum_severity": "Low",
                "active": False,
                "verified": True,
                "scan_type": "ZAP Scan",
                "file": testfile,
                "product_type_name": "books",
                "product_name": "New Product",
                "engagement_name": "New engagement",
                "lead": 2,
                "tags": ["ci/cd", "api"],
                "version": "1.0.0",
                "auto_create_context": True,
            }

            response = self.client.post(self.url, payload)
            self.assertEqual(201, response.status_code, response.content[:1000])
            mock.assert_called_with(User.objects.get(username="admin"),
                Product_Type.objects.get(id=1),
                permission_to_action(Permissions.Product_Type_Add_Product))
            importer_mock.assert_called_once()
            reimporter_mock.assert_not_called()

    @patch("dojo.importers.default_reimporter.DefaultReImporter.process_scan")
    @patch("dojo.importers.default_importer.DefaultImporter.process_scan")
    @patch("dojo.authorization.api_permissions.user_has_global_permission")
    def test_create_authorized_product_name_engagement_name_auto_create_product_type(self, mock, importer_mock, reimporter_mock):
        mock.return_value = True
        importer_mock.return_value = IMPORTER_MOCK_RETURN_VALUE
        reimporter_mock.return_value = REIMPORTER_MOCK_RETURN_VALUE

        with Path("tests/zap_sample.xml").open(encoding="utf-8") as testfile:
            payload = {
                "minimum_severity": "Low",
                "active": False,
                "verified": True,
                "scan_type": "ZAP Scan",
                "file": testfile,
                "product_type_name": "more books",
                "product_name": "New Product",
                "engagement_name": "New engagement",
                "lead": 2,
                "tags": ["ci/cd", "api"],
                "version": "1.0.0",
                "auto_create_context": True,
            }

            response = self.client.post(self.url, payload)
            self.assertEqual(201, response.status_code, response.content[:1000])
            mock.assert_called_with(User.objects.get(username="admin"),
                permission_to_action(Permissions.Product_Type_Add))
            importer_mock.assert_called_once()
            reimporter_mock.assert_not_called()


@versioned_fixtures
class ReimportScanTest(DojoAPITestCase):
    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        testuser = User.objects.get(username="admin")
        token = Token.objects.get(user=testuser)
        self.client = APIClient()
        self.client.credentials(HTTP_AUTHORIZATION="Token " + token.key)
        self.url = reverse("reimportscan" + "-list")

    # Specific tests for reimport

    @patch("dojo.importers.default_reimporter.DefaultReImporter.process_scan")
    @patch("dojo.importers.default_importer.DefaultImporter.process_scan")
    def test_reimport_zap_xml(self, importer_mock, reimporter_mock):
        importer_mock.return_value = IMPORTER_MOCK_RETURN_VALUE
        reimporter_mock.return_value = REIMPORTER_MOCK_RETURN_VALUE

        with Path("tests/zap_sample.xml").open(encoding="utf-8") as testfile:
            length = Test.objects.all().count()
            response = self.client.post(
                reverse("reimportscan-list"), {
                    "minimum_severity": "Low",
                    "active": True,
                    "verified": True,
                    "scan_type": "ZAP Scan",
                    "file": testfile,
                    "test": 3,
                    "version": "1.0.1",
                })
            self.assertEqual(length, Test.objects.all().count())
            self.assertEqual(201, response.status_code, response.content[:1000])
            # TODO: add schema check
            importer_mock.assert_not_called()
            reimporter_mock.assert_called_once()

    @patch("dojo.importers.default_reimporter.DefaultReImporter.process_scan")
    @patch("dojo.importers.default_importer.DefaultImporter.process_scan")
    @patch("dojo.authorization.api_permissions.user_has_permission")
    def test_create_not_authorized_product_name_engagement_name(self, mock, importer_mock, reimporter_mock):
        mock.return_value = False
        importer_mock.return_value = IMPORTER_MOCK_RETURN_VALUE
        reimporter_mock.return_value = REIMPORTER_MOCK_RETURN_VALUE

        with Path("tests/zap_sample.xml").open(encoding="utf-8") as testfile:
            payload = {
                "minimum_severity": "Low",
                "active": False,
                "verified": True,
                "scan_type": "ZAP Scan",
                "file": testfile,
                "product_name": "Security How-to",
                "engagement_name": "April monthly engagement",
                "lead": 2,
                "tags": ["ci/cd", "api"],
                "version": "1.0.0",
            }

            response = self.client.post(self.url, payload)
            self.assertEqual(403, response.status_code, response.content[:1000])
            mock.assert_called_with(User.objects.get(username="admin"),
                Test.objects.get(id=4),  # test id found via product name and engagement name and scan_type
                permission_to_action(Permissions.Import_Scan_Result))
            importer_mock.assert_not_called()
            reimporter_mock.assert_not_called()

    @patch("dojo.importers.default_reimporter.DefaultReImporter.process_scan")
    @patch("dojo.importers.default_importer.DefaultImporter.process_scan")
    @patch("dojo.authorization.api_permissions.user_has_permission")
    def test_create_authorized_product_name_engagement_name_scan_type_title_auto_create(self, mock, importer_mock, reimporter_mock):
        mock.return_value = True
        importer_mock.return_value = IMPORTER_MOCK_RETURN_VALUE
        reimporter_mock.return_value = REIMPORTER_MOCK_RETURN_VALUE

        with Path("tests/zap_sample.xml").open(encoding="utf-8") as testfile:
            payload = {
                "minimum_severity": "Low",
                "active": False,
                "verified": True,
                "scan_type": "ZAP Scan",
                "file": testfile,
                "product_name": "Security How-to",
                "engagement_name": "April monthly engagement",
                "test_title": "My ZAP Scan NEW",
                "version": "1.0.0",
                "auto_create_context": True,
            }

            response = self.client.post(self.url, payload)
            self.assertEqual(201, response.status_code, response.content[:1000])
            mock.assert_called_with(User.objects.get(username="admin"),
                Engagement.objects.get(id=4),
                permission_to_action(Permissions.Import_Scan_Result))
            importer_mock.assert_called_once()
            reimporter_mock.assert_not_called()

    @patch("dojo.importers.default_reimporter.DefaultReImporter.process_scan")
    @patch("dojo.importers.default_importer.DefaultImporter.process_scan")
    @patch("dojo.authorization.api_permissions.user_has_permission")
    def test_create_authorized_product_name_engagement_name_auto_create_engagement(self, mock, importer_mock, reimporter_mock):
        """Test creating a new engagement should also check for import scan permission in the product"""
        mock.return_value = True
        importer_mock.return_value = IMPORTER_MOCK_RETURN_VALUE
        reimporter_mock.return_value = REIMPORTER_MOCK_RETURN_VALUE

        with Path("tests/zap_sample.xml").open(encoding="utf-8") as testfile:
            payload = {
                "minimum_severity": "Low",
                "active": False,
                "verified": True,
                "scan_type": "ZAP Scan",
                "file": testfile,
                "product_name": "Python How-to",
                "engagement_name": "New engagement",
                "lead": 2,
                "tags": ["ci/cd", "api"],
                "version": "1.0.0",
                "auto_create_context": True,
            }

            response = self.client.post(self.url, payload)
            self.assertEqual(201, response.status_code, response.content[:1000])
            mock.assert_has_calls([
                call(User.objects.get(username="admin"),
                    Product.objects.get(id=1),
                    permission_to_action(Permissions.Engagement_Add)),
                call(User.objects.get(username="admin"),
                    Product.objects.get(id=1),
                    permission_to_action(Permissions.Import_Scan_Result)),
            ])
            importer_mock.assert_called_once()
            reimporter_mock.assert_not_called()

    @patch("dojo.importers.default_reimporter.DefaultReImporter.process_scan")
    @patch("dojo.importers.default_importer.DefaultImporter.process_scan")
    @patch("dojo.authorization.api_permissions.user_has_permission")
    def test_create_authorized_product_name_engagement_name_auto_create_product(self, mock, importer_mock, reimporter_mock):
        mock.return_value = True
        importer_mock.return_value = IMPORTER_MOCK_RETURN_VALUE
        reimporter_mock.return_value = REIMPORTER_MOCK_RETURN_VALUE

        with Path("tests/zap_sample.xml").open(encoding="utf-8") as testfile:
            payload = {
                "minimum_severity": "Low",
                "active": False,
                "verified": True,
                "scan_type": "ZAP Scan",
                "file": testfile,
                "product_type_name": "books",
                "product_name": "New Product",
                "engagement_name": "New engagement",
                "lead": 2,
                "tags": ["ci/cd", "api"],
                "version": "1.0.0",
                "auto_create_context": True,
            }

            response = self.client.post(self.url, payload)
            self.assertEqual(201, response.status_code, response.content[:1000])
            mock.assert_called_with(User.objects.get(username="admin"),
                Product_Type.objects.get(id=1),
                permission_to_action(Permissions.Product_Type_Add_Product))
            importer_mock.assert_called_once()
            reimporter_mock.assert_not_called()

    @patch("dojo.importers.default_reimporter.DefaultReImporter.process_scan")
    @patch("dojo.importers.default_importer.DefaultImporter.process_scan")
    @patch("dojo.authorization.api_permissions.user_has_global_permission")
    def test_create_authorized_product_name_engagement_name_auto_create_product_type(self, mock, importer_mock, reimporter_mock):
        mock.return_value = True
        importer_mock.return_value = IMPORTER_MOCK_RETURN_VALUE
        reimporter_mock.return_value = REIMPORTER_MOCK_RETURN_VALUE

        with Path("tests/zap_sample.xml").open(encoding="utf-8") as testfile:
            payload = {
                "minimum_severity": "Low",
                "active": False,
                "verified": True,
                "scan_type": "ZAP Scan",
                "file": testfile,
                "product_type_name": "more books",
                "product_name": "New Product",
                "engagement_name": "New engagement",
                "lead": 2,
                "tags": ["ci/cd", "api"],
                "version": "1.0.0",
                "auto_create_context": True,
            }

            response = self.client.post(self.url, payload)
            self.assertEqual(201, response.status_code, response.content[:1000])
            mock.assert_called_with(User.objects.get(username="admin"),
                permission_to_action(Permissions.Product_Type_Add))
            importer_mock.assert_called_once()
            reimporter_mock.assert_not_called()

    @patch("dojo.importers.default_reimporter.DefaultReImporter.process_scan")
    @patch("dojo.importers.default_importer.DefaultImporter.process_scan")
    @patch("dojo.authorization.api_permissions.user_has_permission")
    def test_create_not_authorized_test_id(self, mock, importer_mock, reimporter_mock):
        mock.return_value = False
        importer_mock.return_value = IMPORTER_MOCK_RETURN_VALUE
        reimporter_mock.return_value = REIMPORTER_MOCK_RETURN_VALUE

        with Path("tests/zap_sample.xml").open(encoding="utf-8") as testfile:
            payload = {
                    "minimum_severity": "Low",
                    "active": True,
                    "verified": True,
                    "scan_type": "ZAP Scan",
                    "file": testfile,
                    "test": 3,
                    "version": "1.0.1",
            }
            response = self.client.post(self.url, payload)
            self.assertEqual(403, response.status_code, response.content[:1000])
            mock.assert_called_with(User.objects.get(username="admin"),
                Test.objects.get(id=3),
                permission_to_action(Permissions.Import_Scan_Result))
            importer_mock.assert_not_called()
            reimporter_mock.assert_not_called()

    # copied tests from import, unsure how to use inheritance/mixins with test_ methods

    @patch("dojo.importers.default_reimporter.DefaultReImporter.process_scan")
    @patch("dojo.importers.default_importer.DefaultImporter.process_scan")
    @patch("dojo.authorization.api_permissions.user_has_permission")
    def test_create_not_authorized_product_name_engagement_name_auto_create_engagement(self, mock, importer_mock, reimporter_mock):
        mock.return_value = False
        importer_mock.return_value = IMPORTER_MOCK_RETURN_VALUE
        reimporter_mock.return_value = REIMPORTER_MOCK_RETURN_VALUE

        with Path("tests/zap_sample.xml").open(encoding="utf-8") as testfile:
            payload = {
                "minimum_severity": "Low",
                "active": False,
                "verified": True,
                "scan_type": "ZAP Scan",
                "file": testfile,
                "product_name": "Python How-to",
                "engagement_name": "New engagement",
                "lead": 2,
                "tags": ["ci/cd", "api"],
                "version": "1.0.0",
                "auto_create_context": True,
            }

            response = self.client.post(self.url, payload)
            self.assertEqual(403, response.status_code, response.content[:1000])
            mock.assert_called_with(User.objects.get(username="admin"),
                Product.objects.get(id=1),
                permission_to_action(Permissions.Engagement_Add))
            importer_mock.assert_not_called()
            reimporter_mock.assert_not_called()

    @patch("dojo.importers.default_reimporter.DefaultReImporter.process_scan")
    @patch("dojo.importers.default_importer.DefaultImporter.process_scan")
    @patch("dojo.authorization.api_permissions.user_has_permission")
    def test_create_not_authorized_product_name_engagement_name_auto_create_product(self, mock, importer_mock, reimporter_mock):
        mock.return_value = False
        importer_mock.return_value = IMPORTER_MOCK_RETURN_VALUE
        reimporter_mock.return_value = REIMPORTER_MOCK_RETURN_VALUE

        with Path("tests/zap_sample.xml").open(encoding="utf-8") as testfile:
            payload = {
                "minimum_severity": "Low",
                "active": False,
                "verified": True,
                "scan_type": "ZAP Scan",
                "file": testfile,
                "product_type_name": "books",
                "product_name": "New Product",
                "engagement_name": "New engagement",
                "lead": 2,
                "tags": ["ci/cd", "api"],
                "version": "1.0.0",
                "auto_create_context": True,
            }

            response = self.client.post(self.url, payload)
            self.assertEqual(403, response.status_code, response.content[:1000])
            mock.assert_called_with(User.objects.get(username="admin"),
                Product_Type.objects.get(id=1),
                permission_to_action(Permissions.Product_Type_Add_Product))
            importer_mock.assert_not_called()
            reimporter_mock.assert_not_called()

    @patch("dojo.importers.default_reimporter.DefaultReImporter.process_scan")
    @patch("dojo.importers.default_importer.DefaultImporter.process_scan")
    @patch("dojo.authorization.api_permissions.user_has_global_permission")
    def test_create_not_authorized_product_name_engagement_name_auto_create_product_type(self, mock, importer_mock, reimporter_mock):
        mock.return_value = False
        importer_mock.return_value = IMPORTER_MOCK_RETURN_VALUE
        reimporter_mock.return_value = REIMPORTER_MOCK_RETURN_VALUE

        with Path("tests/zap_sample.xml").open(encoding="utf-8") as testfile:
            payload = {
                "minimum_severity": "Low",
                "active": False,
                "verified": True,
                "scan_type": "ZAP Scan",
                "file": testfile,
                "product_type_name": "more books",
                "product_name": "New Product",
                "engagement_name": "New engagement",
                "lead": 2,
                "tags": ["ci/cd", "api"],
                "version": "1.0.0",
                "auto_create_context": True,
            }

            response = self.client.post(self.url, payload)
            self.assertEqual(403, response.status_code, response.content[:1000])
            mock.assert_called_with(User.objects.get(username="admin"),
                permission_to_action(Permissions.Product_Type_Add))
            importer_mock.assert_not_called()
            reimporter_mock.assert_not_called()

    @patch("dojo.importers.default_reimporter.DefaultReImporter.process_scan")
    @patch("dojo.importers.default_importer.DefaultImporter.process_scan")
    @patch("dojo.authorization.api_permissions.user_has_permission")
    def test_create_not_authorized_product_name_engagement_name_scan_type(self, mock, importer_mock, reimporter_mock):
        mock.return_value = False
        importer_mock.return_value = IMPORTER_MOCK_RETURN_VALUE
        reimporter_mock.return_value = REIMPORTER_MOCK_RETURN_VALUE

        with Path("tests/zap_sample.xml").open(encoding="utf-8") as testfile:
            payload = {
                "minimum_severity": "Low",
                "active": False,
                "verified": True,
                "scan_type": "ZAP Scan",
                "file": testfile,
                "product_name": "Security How-to",
                "engagement_name": "April monthly engagement",
                "version": "1.0.0",
            }

            response = self.client.post(self.url, payload)
            self.assertEqual(403, response.status_code, response.content[:1000])
            mock.assert_called_with(User.objects.get(username="admin"),
                Test.objects.get(id=4),  # engagement id found via product name and engagement name
                permission_to_action(Permissions.Import_Scan_Result))
            importer_mock.assert_not_called()
            reimporter_mock.assert_not_called()

    @patch("dojo.importers.default_reimporter.DefaultReImporter.process_scan")
    @patch("dojo.importers.default_importer.DefaultImporter.process_scan")
    @patch("dojo.authorization.api_permissions.user_has_permission")
    def test_create_not_authorized_product_name_engagement_name_scan_type_title(self, mock, importer_mock, reimporter_mock):
        mock.return_value = False
        importer_mock.return_value = IMPORTER_MOCK_RETURN_VALUE
        reimporter_mock.return_value = REIMPORTER_MOCK_RETURN_VALUE

        with Path("tests/zap_sample.xml").open(encoding="utf-8") as testfile:
            payload = {
                "minimum_severity": "Low",
                "active": False,
                "verified": True,
                "scan_type": "ZAP Scan",
                "file": testfile,
                "product_name": "Security How-to",
                "engagement_name": "April monthly engagement",
                "test_title": "My ZAP Scan",
                "version": "1.0.0",
            }

            response = self.client.post(self.url, payload)
            self.assertEqual(403, response.status_code, response.content[:1000])
            # A title lookup reads the report for its tool, so the user is refused on the engagement
            # (which holds test 4, found via product name, engagement name, scan_type and test_title)
            # before that lookup runs.
            mock.assert_called_with(User.objects.get(username="admin"),
                Test.objects.get(id=4).engagement,
                permission_to_action(Permissions.Import_Scan_Result))
            importer_mock.assert_not_called()
            reimporter_mock.assert_not_called()

    # Security tests: verify that conflicting ID-based and name-based identifiers are rejected

    @patch("dojo.importers.default_reimporter.DefaultReImporter.process_scan")
    @patch("dojo.importers.default_importer.DefaultImporter.process_scan")
    @patch("dojo.authorization.api_permissions.user_has_permission")
    def test_reimport_engagement_param_ignored_permission_checked_on_name_resolved_target(self, mock, importer_mock, reimporter_mock):
        """
        Engagement is not a declared field on ReImportScanSerializer — verify
        the permission check uses the name-resolved target, not the engagement param.
        """
        mock.return_value = False
        importer_mock.return_value = IMPORTER_MOCK_RETURN_VALUE
        reimporter_mock.return_value = REIMPORTER_MOCK_RETURN_VALUE

        with Path("tests/zap_sample.xml").open(encoding="utf-8") as testfile:
            payload = {
                "minimum_severity": "Low",
                "active": True,
                "verified": True,
                "scan_type": "ZAP Scan",
                "file": testfile,
                # engagement=1 belongs to Product 2 Engagement 1, but it should be ignored
                "engagement": 1,
                # These names resolve to Product 2's Engagement 4 -> Test 4
                "product_name": "Security How-to",
                "engagement_name": "April monthly engagement",
                "version": "1.0.0",
            }
            response = self.client.post(self.url, payload)
            self.assertEqual(403, response.status_code, response.content[:1000])
            # Permission must be checked on name-resolved Test 4 (in Engagement 4),
            # NOT on Test 3 (which belongs to the engagement=1 param)
            mock.assert_called_with(User.objects.get(username="admin"),
                Test.objects.get(id=4),
                permission_to_action(Permissions.Import_Scan_Result))
            importer_mock.assert_not_called()
            reimporter_mock.assert_not_called()

    @patch("dojo.importers.default_reimporter.DefaultReImporter.process_scan")
    @patch("dojo.importers.default_importer.DefaultImporter.process_scan")
    def test_reimport_with_test_id_mismatched_product_name_is_rejected(self, importer_mock, reimporter_mock):
        """Sending test ID from one product with product_name from another must be rejected."""
        importer_mock.return_value = IMPORTER_MOCK_RETURN_VALUE
        reimporter_mock.return_value = REIMPORTER_MOCK_RETURN_VALUE

        with Path("tests/zap_sample.xml").open(encoding="utf-8") as testfile:
            payload = {
                "minimum_severity": "Low",
                "active": True,
                "verified": True,
                "scan_type": "ZAP Scan",
                "file": testfile,
                # Test 3 belongs to Engagement 1 -> Product 2 ("Security How-to")
                "test": 3,
                # But product_name points to Product 1 ("Python How-to")
                "product_name": "Python How-to",
                "version": "1.0.0",
            }
            response = self.client.post(self.url, payload)
            self.assertEqual(400, response.status_code, response.content[:1000])
            importer_mock.assert_not_called()
            reimporter_mock.assert_not_called()

    @patch("dojo.importers.default_reimporter.DefaultReImporter.process_scan")
    @patch("dojo.importers.default_importer.DefaultImporter.process_scan")
    def test_reimport_with_test_id_mismatched_engagement_name_is_rejected(self, importer_mock, reimporter_mock):
        """Sending test ID from one engagement with engagement_name from another must be rejected."""
        importer_mock.return_value = IMPORTER_MOCK_RETURN_VALUE
        reimporter_mock.return_value = REIMPORTER_MOCK_RETURN_VALUE

        with Path("tests/zap_sample.xml").open(encoding="utf-8") as testfile:
            payload = {
                "minimum_severity": "Low",
                "active": True,
                "verified": True,
                "scan_type": "ZAP Scan",
                "file": testfile,
                # Test 3 belongs to Engagement 1 ("1st Quarter Engagement")
                "test": 3,
                # But engagement_name points to a different engagement
                "product_name": "Security How-to",
                "engagement_name": "April monthly engagement",
                "version": "1.0.0",
            }
            response = self.client.post(self.url, payload)
            self.assertEqual(400, response.status_code, response.content[:1000])
            importer_mock.assert_not_called()
            reimporter_mock.assert_not_called()


@versioned_fixtures
class ProductTypeTest(BaseClass.BaseClassTest):
    fixtures = ["dojo_testdata.json"]

    def __init__(self, *args, **kwargs):
        self.endpoint_model = Product_Type
        self.endpoint_path = "product_types"
        self.viewname = "product_type"
        self.viewset = ProductTypeViewSet
        self.payload = {
            "name": "Test Product Type",
            "description": "Test",
            "key_product": True,
            "critical_product": False,
        }
        self.update_fields = {"description": "changed"}
        self.test_type = TestType.OBJECT_PERMISSIONS
        self.permission_check_class = Product_Type
        self.permission_update = Permissions.Product_Type_Edit
        self.permission_delete = Permissions.Product_Type_Delete
        self.deleted_objects = 25
        BaseClass.RESTEndpointTest.__init__(self, *args, **kwargs)

    def test_create_object_not_authorized(self):
        self.setUp_not_authorized()

        response = self.client.post(self.url, self.payload)
        self.assertEqual(403, response.status_code, response.content[:1000])

    def test_create_not_authorized_reader(self):
        self.setUp_global_reader()

        response = self.client.post(self.url, self.payload)
        self.assertEqual(403, response.status_code, response.content[:1000])

    # test_create_authorized_owner: legacy authorization has no
    # Global_Role(Owner) concept — create-permission collapses to
    # is_superuser, which test_create is already exercising.


@versioned_fixtures
class OrganizationTest(BaseClass.BaseClassTest):
    fixtures = ["dojo_testdata.json"]

    def __init__(self, *args, **kwargs):
        self.endpoint_model = Product_Type
        self.endpoint_path = "organizations"
        self.viewname = "organization"
        self.viewset = OrganizationViewSet
        self.payload = {
            "name": "Test Organization",
            "description": "Test",
            "key_product": True,
            "critical_product": False,
        }
        self.update_fields = {"description": "changed"}
        self.test_type = TestType.OBJECT_PERMISSIONS
        self.permission_check_class = Product_Type
        self.permission_update = Permissions.Product_Type_Edit
        self.permission_delete = Permissions.Product_Type_Delete
        self.deleted_objects = 25
        BaseClass.RESTEndpointTest.__init__(self, *args, **kwargs)

    def test_create_object_not_authorized(self):
        self.setUp_not_authorized()

        response = self.client.post(self.url, self.payload)
        self.assertEqual(403, response.status_code, response.content[:1000])

    def test_create_not_authorized_reader(self):
        self.setUp_global_reader()

        response = self.client.post(self.url, self.payload)
        self.assertEqual(403, response.status_code, response.content[:1000])

    # test_create_authorized_owner: legacy authorization has no
    # Global_Role(Owner) concept — create-permission collapses to
    # is_superuser, which test_create is already exercising.


@versioned_fixtures
class LanguageTypeTest(BaseClass.BaseClassTest):
    fixtures = ["dojo_testdata.json"]

    def __init__(self, *args, **kwargs):
        self.endpoint_model = Language_Type
        self.endpoint_path = "language_types"
        self.viewname = "language_type"
        self.viewset = LanguageTypeViewSet
        self.payload = {
            "language": "Test",
            "color": "red",
            "created": "2018-08-16T16:58:23.908Z",
        }
        self.update_fields = {"color": "blue"}
        self.test_type = TestType.CONFIGURATION_PERMISSIONS
        self.deleted_objects = 1
        self.delete_id = 3
        BaseClass.RESTEndpointTest.__init__(self, *args, **kwargs)


@versioned_fixtures
class LanguageTest(BaseClass.BaseClassTest):
    fixtures = ["dojo_testdata.json"]

    def __init__(self, *args, **kwargs):
        self.endpoint_model = Languages
        self.endpoint_path = "languages"
        self.viewname = "languages"
        self.viewset = LanguageViewSet
        self.payload = {
            "product": 1,
            "language": 2,
            "user": 1,
            "files": 2,
            "blank": 3,
            "comment": 4,
            "code": 5,
            "created": "2018-08-16T16:58:23.908Z",
        }
        self.update_fields = {"code": 10}
        self.test_type = TestType.OBJECT_PERMISSIONS
        self.permission_check_class = Languages
        self.permission_create = Permissions.Language_Add
        self.permission_update = Permissions.Language_Edit
        self.permission_delete = Permissions.Language_Delete
        self.deleted_objects = 1
        BaseClass.RESTEndpointTest.__init__(self, *args, **kwargs)


@test_tag("non-parallel")
@versioned_fixtures
class ImportLanguagesTest(BaseClass.BaseClassTest):
    fixtures = ["dojo_testdata.json"]

    def __init__(self, *args, **kwargs):
        self.endpoint_model = Languages
        self.endpoint_path = "import-languages"
        self.viewname = "importlanguages"
        self.viewset = ImportLanguagesView
        self.payload = {
            "product": 1,
            "file": Path("unittests/files/defectdojo_cloc.json").open(encoding="utf-8"),  # noqa: SIM115
        }
        self.test_type = TestType.OBJECT_PERMISSIONS
        self.permission_check_class = Languages
        self.permission_create = Permissions.Language_Add
        BaseClass.RESTEndpointTest.__init__(self, *args, **kwargs)

    def __del__(self: object):
        self.payload["file"].close()

    def _build_payload(self, data):
        return {
            "product": 1,
            "file": SimpleUploadedFile(
                "defectdojo_cloc.json",
                json.dumps(data).encode("utf-8"),
                content_type="application/json",
            ),
        }

    def test_create(self):
        self.payload["file"].close()
        base_data = json.loads(
            Path("unittests/files/defectdojo_cloc.json").read_text(
                encoding="utf-8",
            ),
        )
        updated_data = json.loads(json.dumps(base_data))
        updated_data.pop("JSON", None)
        updated_data["Python"]["code"] = 51057
        updated_data["Go"] = {
            "nFiles": 1,
            "blank": 2,
            "comment": 3,
            "code": 4,
        }

        test_cases = [
            (
                "initial",
                base_data,
                {
                    "JSON": {
                        "files": 21,
                        "blank": 7,
                        "comment": 0,
                        "code": 63996,
                    },
                    "Python": {
                        "files": 432,
                        "blank": 10813,
                        "comment": 5054,
                        "code": 51056,
                    },
                },
            ),
            (
                "updated",
                updated_data,
                {
                    "Go": {
                        "files": 1,
                        "blank": 2,
                        "comment": 3,
                        "code": 4,
                    },
                    "Python": {
                        "files": 432,
                        "blank": 10813,
                        "comment": 5054,
                        "code": 51057,
                    },
                },
            ),
        ]

        product = Product.objects.get(id=1)
        for case_name, payload_data, expected in test_cases:
            with self.subTest(case=case_name):
                self.payload = self._build_payload(payload_data)
                response = self.client.post(self.url, self.payload)
                self.assertEqual(201, response.status_code, response.content[:1000])
                self.check_schema_response("post", "201", response)

                languages = (
                    Languages.objects.filter(product=1)
                    .select_related("language")
                    .order_by("language__language")
                )
                self.assertEqual(len(expected), languages.count())

                languages_by_name = {
                    language.language.language: language
                    for language in languages
                }
                self.assertEqual(set(expected.keys()), set(languages_by_name.keys()))

                for name, counts in expected.items():
                    language = languages_by_name[name]
                    self.assertEqual(product, language.product)
                    self.assertEqual(name, language.language.language)
                    self.assertEqual(counts["files"], language.files)
                    self.assertEqual(counts["blank"], language.blank)
                    self.assertEqual(counts["comment"], language.comment)
                    self.assertEqual(counts["code"], language.code)

    def test_create_with_invalid_json(self):
        """Invalid file content should return 400, not 500."""
        self.payload = {
            "product": 1,
            "file": SimpleUploadedFile(
                "bad.json",
                b"this is not json",
                content_type="application/json",
            ),
        }
        response = self.client.post(self.url, self.payload)
        self.assertEqual(400, response.status_code)

    def test_create_idempotent(self):
        """Importing the same file twice should succeed and produce identical results."""
        base_data = json.loads(
            Path("unittests/files/defectdojo_cloc.json").read_text(encoding="utf-8"),
        )
        for _ in range(2):
            self.payload = self._build_payload(base_data)
            response = self.client.post(self.url, self.payload)
            self.assertEqual(201, response.status_code, response.content[:1000])

        languages = Languages.objects.filter(product=1)
        # Should have exactly 2 languages (JSON and Python from the test file)
        self.assertEqual(2, languages.count())


@versioned_fixtures
class NotificationsTest(BaseClass.BaseClassTest):
    fixtures = ["dojo_testdata.json"]

    def __init__(self, *args, **kwargs):
        self.endpoint_model = Notifications
        self.endpoint_path = "notifications"
        self.viewname = "notifications"
        self.viewset = NotificationsViewSet
        self.payload = {
            "product": 1,
            "user": 3,
            "product_type_added": ["alert", "msteams"],
        }
        self.update_fields = {"product_added": ["alert", "msteams"]}
        self.test_type = TestType.STANDARD
        self.deleted_objects = 1
        BaseClass.RESTEndpointTest.__init__(self, *args, **kwargs)


@versioned_fixtures
class UserProfileTest(DojoAPITestCase):
    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        testuser = User.objects.get(username="admin")
        token = Token.objects.get(user=testuser)
        self.client = APIClient()
        self.client.credentials(HTTP_AUTHORIZATION="Token " + token.key)
        self.url = reverse("user_profile")

    def test_profile(self):
        response = self.client.get(reverse("user_profile"))
        data = json.loads(response.content)

        self.assertEqual(1, data["user"]["id"])
        self.assertEqual("admin", data["user"]["username"])
        self.assertTrue(data["user"]["is_superuser"])
        self.assertEqual(1, data["user_contact_info"]["user"])
        self.assertEqual("#admin", data["user_contact_info"]["twitter_username"])
        # Legacy authorization removed Global_Role, Dojo_Group_Member,
        # Product_Member, and Product_Type_Member from the OS profile payload.


@versioned_fixtures
class DevelopmentEnvironmentTest(BaseClass.AuthenticatedViewTest):
    fixtures = ["dojo_testdata.json"]

    def __init__(self, *args, **kwargs):
        self.endpoint_model = Development_Environment
        self.endpoint_path = "development_environments"
        self.viewname = "development_environment"
        self.viewset = DevelopmentEnvironmentViewSet
        self.payload = {
            "name": "Test_1",
        }
        self.update_fields = {"name": "Test_2"}
        self.test_type = TestType.CONFIGURATION_PERMISSIONS
        self.deleted_objects = 1
        BaseClass.RESTEndpointTest.__init__(self, *args, **kwargs)

    def test_delete(self):
        current_objects = self.client.get(self.url, format="json").data
        relative_url = self.url + "{}/".format(current_objects["results"][-1]["id"])
        response = self.client.delete(relative_url)
        self.assertEqual(409, response.status_code, response.content[:1000])

    def test_list_method_requires_no_authorization(self):
        """
        Tests the use case of not supplying GET permissions for the BaseDjangoModelPermission
        class used in the UserHasDevelopmentEnvironmentPermission class.
        """
        self.setUp_not_authorized()
        response = self.client.get(self.url, format="json")
        self.assertEqual(200, response.status_code, response.content[:1000])

    @parameterized.expand(
        [
            (
                "add_development_environment",
                "post",
                201,
                {
                    "name": "Test_1",
                },
            ),
            (
                "change_development_environment",
                "put",
                200,
                {"name": "Test_2"},
            ),
            (
                "change_development_environment",
                "put",
                200,
                {"name": "Test_3"},
            ),
            (
                "delete_development_environment",
                "delete",
                409,  # Deletion is blocked because of existing references, but it is better than 403 for this test
                None,
            ),
        ],
    )
    def test_user_needs_configuration_permission(self, codename, method, expected_status, payload):
        """
        Tests that BaseDjangoModelPermission enforces the django configuration permissions
        through the class used in the UserHasDevelopmentEnvironmentPermission class.
        """
        # Ensure we get a 403 first
        self.setUp_not_authorized()
        response = self.client.post(self.url, payload, format="json")
        self.assertEqual(403, response.status_code, response.content[:1000])
        # Now Get the same user as self.client is using, add the permission, and try again
        testuser = User.objects.get(id=self.NOT_AUTHORIZED_USER_ID)
        permission = Permission.objects.get(codename=codename)
        testuser.user_permissions.add(permission)
        if method in {"put", "patch", "delete"}:
            current_objects = self.client.get(self.url, format="json").data
            relative_url = self.url + "{}/".format(current_objects["results"][-1]["id"])
        else:
            relative_url = self.url
        response = getattr(self.client, method)(relative_url, payload, format="json")
        self.assertEqual(expected_status, response.status_code, response.content[:1000])


@versioned_fixtures
class TestTypeTest(BaseClass.AuthenticatedViewTest):
    fixtures = ["dojo_testdata.json"]

    def __init__(self, *args, **kwargs):
        self.endpoint_model = Test_Type
        self.endpoint_path = "test_types"
        self.viewname = "test_type"
        self.viewset = TestTypesViewSet
        self.payload = {
            "name": "Test_1",
        }
        self.update_fields = {"active": False}
        self.test_type = TestType.CONFIGURATION_PERMISSIONS
        self.deleted_objects = 1
        BaseClass.RESTEndpointTest.__init__(self, *args, **kwargs)

    def test_name_read_only(self):
        current_objects = self.client.get(self.url, format="json").data
        relative_url = self.url + "{}/".format(current_objects["results"][-1]["id"])
        payload = {"name": "New name"}
        response = self.client.patch(relative_url, payload, format="json")
        self.assertEqual(200, response.status_code, response.content[:1000])
        # See that the request was politley ignored and that name did not change
        self.assertEqual(current_objects["results"][-1]["name"], response.data["name"])


@versioned_fixtures
class ConfigurationPermissionTest(BaseClass.BaseClassTest):
    fixtures = ["dojo_testdata.json"]

    def __init__(self, *args, **kwargs):
        self.endpoint_model = Permission
        self.endpoint_path = "configuration_permissions"
        self.viewname = "permission"
        self.viewset = ConfigurationPermissionViewSet
        self.test_type = TestType.STANDARD
        BaseClass.RESTEndpointTest.__init__(self, *args, **kwargs)


@versioned_fixtures
class AnnouncementTest(BaseClass.BaseClassTest):
    fixtures = ["dojo_testdata.json"]

    def __init__(self, *args, **kwargs):
        self.endpoint_model = Announcement
        self.endpoint_path = "announcements"
        self.viewname = "announcement"
        self.viewset = AnnouncementViewSet
        self.payload = {
            "message": "Test template",
            "style": "info",
            "dismissable": True,
        }
        self.update_fields = {"style": "warning"}
        self.test_type = TestType.CONFIGURATION_PERMISSIONS
        self.deleted_objects = 8
        BaseClass.RESTEndpointTest.__init__(self, *args, **kwargs)

    def test_create(self):
        self.skipTest("Only one Announcement can exists")


@versioned_fixtures
class NotificationWebhooksTest(BaseClass.BaseClassTest):
    fixtures = ["dojo_testdata.json"]

    def __init__(self, *args, **kwargs):
        self.endpoint_model = Notification_Webhooks
        self.endpoint_path = "notification_webhooks"
        self.viewname = "notification_webhooks"
        self.viewset = NotificationWebhooksViewSet
        self.payload = {
            "name": "My endpoint",
            "url": "http://webhook.endpoint:8080/post",
        }
        self.update_fields = {
            "header_name": "Auth",
            "header_value": "token x",
        }
        self.test_type = TestType.STANDARD
        self.deleted_objects = 1
        BaseClass.RESTEndpointTest.__init__(self, *args, **kwargs)


@versioned_fixtures
class BurpRawRequestResponseTest(BaseClass.BaseClassTest):
    fixtures = ["dojo_testdata.json"]

    def __init__(self, *args, **kwargs):
        self.endpoint_model = BurpRawRequestResponse
        self.endpoint_path = "request_response_pairs"
        self.viewname = "request_response_pairs"
        self.viewset = BurpRawRequestResponseViewSet
        self.payload = {
            "finding": 2,
            "burpRequestBase64": "cmVxdWVzdAo=",
            "burpResponseBase64": "cmVzcG9uc2UK",
        }

        self.update_fields = {
            "finding": 2,
            "burpRequestBase64": "cmVxdWVzdCAtIGVkaXRlZAo=",
            "burpResponseBase64": "cmVzcG9uc2UgLSBlZGl0ZWQK",
        }
        self.test_type = TestType.STANDARD
        self.deleted_objects = 1
        BaseClass.RESTEndpointTest.__init__(self, *args, **kwargs)


class OpenAPISchemaGenerationTest(DojoAPITestCase):

    """
    Render the full OpenAPI v3 schema and gate that generation is error-free.

    drf-spectacular does not raise when it fails to introspect a view or
    serializer -- it logs an error and drops the operation from the schema, so a
    broken endpoint (e.g. a serializer whose field querysets raise for the
    unauthenticated request used at schema time) silently ships incomplete API
    docs and can trip downstream postprocessing. Fail the build if schema
    generation produces any error.
    """

    def test_schema_generation_produces_no_errors(self):
        GENERATOR_STATS.reset()
        generator = spectacular_settings.DEFAULT_GENERATOR_CLASS()
        schema = generator.get_schema(request=None, public=True)

        # Structurally valid per the OpenAPI 3 spec ...
        validate_schema(schema)

        # ... and generated without drf-spectacular logging any error (a logged
        # error means an operation was silently dropped from the schema).
        errors = list(GENERATOR_STATS._error_cache)
        self.assertEqual(
            errors,
            [],
            f"OpenAPI schema generation produced {len(errors)} error(s):\n"
            + "\n".join(str(error) for error in errors),
        )
