"""
The ``pre_delete`` hook of the assets and organizations routers.

A downstream distribution builds these routers with a ``pre_delete`` callable to refuse a delete it must not
allow (the way it passes ``on_write`` to persist its own columns). The hook runs once the 404 and 403 checks
have passed and before the delete is run or queued, so a refusal raised from it leaves the row in place and
a caller who may not delete the row never reaches it. With no hook the delete runs as before.
"""

from __future__ import annotations

from unittest import mock

from crum import impersonate
from django.core.exceptions import PermissionDenied
from django.test import RequestFactory

from dojo.api_v3.errors import ProblemDetail
from dojo.models import Dojo_User, Product, Product_Type
from dojo.product.api_v3.routes import build_assets_router
from dojo.product_type.api_v3.routes import build_organizations_router
from unittests.dojo_test_case import DojoTestCase


class Refused(Exception):  # noqa: N818 - named for what it means in these tests

    """What a downstream hook raises to refuse the delete."""


def _view(router, url_name):
    for path_view in router.path_operations.values():
        for operation in path_view.operations:
            if operation.url_name == url_name:
                return operation.view_func
    msg = f"no operation named {url_name}"
    raise LookupError(msg)


class _PreDeleteHookCases:

    """
    Calls the router's view directly, so it needs neither the /api/v3 mount (V3_FEATURE_LOCATIONS) nor a
    fixture: the hook is the router factory's contract, whichever URLconf mounts it.
    """

    build = None
    url_name = ""
    model = None
    id_kwarg = ""
    async_delete = ""
    permission_check = ""

    def setUp(self):
        super().setUp()
        self.admin = Dojo_User.objects.create_superuser("v3_pre_delete_admin", "v3-admin@example.com", "x")
        self.organization = Product_Type.objects.create(name="v3 pre-delete parent organization")
        self.hook = mock.Mock()
        self.view = _view(type(self).build(pre_delete=self.hook), self.url_name)

    def make_row(self):
        raise NotImplementedError

    def call(self, view, row, user=None):
        # The authorized querysets read the user from crum, which the middleware sets on a real request.
        request = RequestFactory().delete("/")
        request.user = user or self.admin
        with impersonate(request.user):
            return view(request, **{self.id_kwarg: row.pk})

    def delete(self, row, user=None):
        with self.settings(ASYNC_OBJECT_DELETE=False):
            return self.call(self.view, row, user)

    def test_the_hook_sees_the_row_and_the_request_before_the_delete(self):
        row = self.make_row()
        seen = []

        def hook(instance, request):
            seen.append((instance.pk, request.user, self.model.objects.filter(pk=instance.pk).exists()))

        self.view = _view(type(self).build(pre_delete=hook), self.url_name)
        response = self.delete(row)
        self.assertEqual(204, response.status_code)
        self.assertEqual([(row.pk, self.admin, True)], seen, "called once, with the row still there")
        self.assertFalse(self.model.objects.filter(pk=row.pk).exists())

    def test_a_hook_that_raises_refuses_the_delete_before_it_is_queued(self):
        row = self.make_row()
        self.hook.side_effect = Refused
        with (
            mock.patch(self.async_delete) as queue,
            self.settings(ASYNC_OBJECT_DELETE=True),
            self.assertRaises(Refused),
        ):
            self.call(self.view, row)
        queue.assert_not_called()
        self.assertTrue(self.model.objects.filter(pk=row.pk).exists())

    def test_the_hook_is_not_reached_for_a_row_the_caller_cannot_see(self):
        stranger = Dojo_User.objects.create_user(username="v3_pre_delete_stranger", password="x")  # noqa: S106
        row = self.make_row()
        with self.assertRaises(ProblemDetail) as raised:
            self.delete(row, user=stranger)
        self.assertEqual(404, raised.exception.status)
        self.hook.assert_not_called()

    def test_the_hook_is_not_reached_for_a_row_the_caller_cannot_delete(self):
        row = self.make_row()
        with mock.patch(self.permission_check, return_value=False), self.assertRaises(PermissionDenied):
            self.delete(row)
        self.hook.assert_not_called()
        self.assertTrue(self.model.objects.filter(pk=row.pk).exists())

    def test_without_a_hook_the_delete_runs(self):
        view = _view(type(self).build(), self.url_name)
        row = self.make_row()
        with self.settings(ASYNC_OBJECT_DELETE=False):
            response = self.call(view, row)
        self.assertEqual(204, response.status_code)
        self.assertFalse(self.model.objects.filter(pk=row.pk).exists())


class TestApiV3AssetPreDeleteHook(_PreDeleteHookCases, DojoTestCase):
    build = build_assets_router
    url_name = "assets_delete"
    model = Product
    id_kwarg = "asset_id"
    async_delete = "dojo.product.api_v3.routes.async_delete"
    permission_check = "dojo.product.api_v3.routes.user_has_permission"

    def make_row(self):
        return Product.objects.create(
            name="v3 pre-delete asset",
            description="d",
            prod_type=self.organization,
            sla_configuration_id=1,
        )


class TestApiV3OrganizationPreDeleteHook(_PreDeleteHookCases, DojoTestCase):
    build = build_organizations_router
    url_name = "organizations_delete"
    model = Product_Type
    id_kwarg = "organization_id"
    async_delete = "dojo.product_type.api_v3.routes.async_delete"
    permission_check = "dojo.product_type.api_v3.routes.user_has_permission"

    def make_row(self):
        return Product_Type.objects.create(name="v3 pre-delete organization")
