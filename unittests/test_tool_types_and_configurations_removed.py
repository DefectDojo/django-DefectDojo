import importlib

from django.apps import apps
from django.contrib.auth.models import Permission
from django.test import override_settings
from django.urls import NoReverseMatch, reverse
from rest_framework.test import APIClient

import dojo.models
from dojo.deprecations import get_deprecation
from dojo.models import User
from dojo.urls import v2_api
from dojo.user.utils import get_configuration_permissions_fields
from unittests.dojo_test_case import DojoTestCase, versioned_fixtures

MODELS = ("Tool_Type", "Tool_Configuration", "Tool_Product_Settings", "Tool_Product_History")
API_PATHS = ("tool_types", "tool_configurations", "tool_product_settings")
API_BASENAMES = ("tool_type", "tool_configuration", "tool_product_settings")
CLASSIC_URL_NAMES = (
    "tool_type", "add_tool_type", "edit_tool_type",
    "tool_config", "add_tool_config", "edit_tool_config",
    "new_tool_product", "all_tool_product", "edit_tool_product", "delete_tool_product",
)
MODULES = ("dojo.tool_type", "dojo.tool_config", "dojo.tool_product")


@versioned_fixtures
@override_settings(SECURE_SSL_REDIRECT=False)
class TestToolTypesAndConfigurationsRemoved(DojoTestCase):
    fixtures = ["dojo_testdata.json"]

    def test_the_models_are_gone(self):
        for name in MODELS:
            with self.subTest(model=name):
                self.assertFalse(hasattr(dojo.models, name))
                with self.assertRaises(LookupError):
                    apps.get_model("dojo", name)

    def test_the_modules_are_gone(self):
        for module in MODULES:
            with self.subTest(module=module), self.assertRaises(ImportError):
                importlib.import_module(module)

    def test_the_api_routes_are_not_registered(self):
        prefixes = {prefix for prefix, _viewset, _basename in v2_api.registry}
        basenames = {basename for _prefix, _viewset, basename in v2_api.registry}
        for path, basename in zip(API_PATHS, API_BASENAMES, strict=True):
            with self.subTest(path=path):
                self.assertNotIn(path, prefixes)
                self.assertNotIn(basename, basenames)
                with self.assertRaises(NoReverseMatch):
                    reverse(f"{basename}-list")

    def test_the_api_routes_answer_404(self):
        client = APIClient()
        client.force_authenticate(User.objects.get(username="admin"))
        for path in API_PATHS:
            with self.subTest(path=path):
                self.assertEqual(404, client.get(f"/api/v2/{path}/").status_code)

    def test_the_classic_pages_are_gone(self):
        for name in CLASSIC_URL_NAMES:
            with self.subTest(name=name), self.assertRaises(NoReverseMatch):
                reverse(name, args=(1,)) if "tool_product" in name else reverse(name)

    def test_the_declarations_are_gone(self):
        for key in ("tool_type", "tool_configuration"):
            with self.subTest(key=key):
                self.assertIsNone(get_deprecation(key))

    def test_the_configuration_permissions_are_gone(self):
        codenames = {
            f"{action}_{model}"
            for action in ("view", "add", "change", "delete")
            for model in ("tool_type", "tool_configuration")
        }
        self.assertFalse(Permission.objects.filter(content_type__app_label="dojo", codename__in=codenames).exists())
        offered = {
            codename
            for field in get_configuration_permissions_fields(include_disabled=True)
            for codename in field.codenames()
        }
        self.assertFalse(codenames & offered)
