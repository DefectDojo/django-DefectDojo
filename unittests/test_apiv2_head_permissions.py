from django.contrib.auth.models import Permission
from django.urls import reverse
from rest_framework.authtoken.models import Token
from rest_framework.test import APIClient

from dojo.models import Dojo_User, SLA_Configuration
from dojo.urls import v2_api
from unittests.dojo_test_case import DojoTestCase


class HeadPermissionTest(DojoTestCase):

    """
    HEAD answers with the same status as GET for a user without permissions on each API v2 route.

    The detail requests share one id, so many of them stop at 404 before an object permission runs.
    test_head_with_view_permission covers a granted permission on two routes.
    """

    @classmethod
    def setUpTestData(cls):
        cls.user = Dojo_User.objects.create_user(username="head-reader", email="head-reader@example.test")
        cls.sla = SLA_Configuration.objects.create(name="head-sla")

    def setUp(self):
        self.client = APIClient()
        self.client.credentials(HTTP_AUTHORIZATION="Token " + Token.objects.get_or_create(user=self.user)[0].key)

    def grant(self, codename):
        self.user.user_permissions.add(Permission.objects.get(codename=codename, content_type__app_label__in=("auth", "dojo")))

    def test_head_matches_get_without_permissions(self):
        refused = 0
        for prefix, _viewset, basename in v2_api.registry:
            for url in (f"/api/v2/{prefix}/", f"/api/v2/{prefix}/{self.user.pk}/"):
                with self.subTest(basename=basename, url=url):
                    expected = self.client.get(url).status_code
                    self.assertEqual(expected, self.client.head(url).status_code)
                    refused += expected == 403
        self.assertGreater(refused, 0)

    def test_head_with_view_permission(self):
        for codename, basename, pk in (("view_user", "user", self.user.pk), ("view_sla_configuration", "sla_configurations", self.sla.pk)):
            urls = (reverse(f"{basename}-list"), reverse(f"{basename}-detail", args=(pk,)))
            for url in urls:
                with self.subTest(url=url, granted=False):
                    self.assertEqual(403, self.client.head(url).status_code)
            self.grant(codename)
            for url in urls:
                with self.subTest(url=url, granted=True):
                    self.assertEqual(200, self.client.head(url).status_code)
