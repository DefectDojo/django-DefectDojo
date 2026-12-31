import re
from html import unescape
from unittest.mock import patch

from django.test import override_settings
from django.urls import reverse
from watson import search as watson

from dojo.models import Dojo_User
from unittests.dojo_test_case import DojoTestCase, versioned_fixtures


@override_settings(SECURE_SSL_REDIRECT=False, V3_FEATURE_LOCATIONS=False, WATSON_SEARCH_ENABLED=True)
@versioned_fixtures
class TestExperimentalSearch(DojoTestCase):
    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        super().setUp()
        self.client.force_login(Dojo_User.objects.get(username="admin"))
        self.url = reverse("simple_search")

    def test_combined_search_only_runs_when_opened(self):
        query = "absent & nonexistent"
        with patch("dojo.search.views.watson.search", wraps=watson.search) as combined:
            response = self.client.get(self.url, {"query": query})
            self.assertEqual(response.status_code, 200)
            combined.assert_not_called()
            link = re.search(r'href="([^"]*tab=experimental[^"]*)"', response.content.decode())
            self.assertIsNotNone(link, "the experimental search must be reachable even without facet results")

            response = self.client.get(self.url + unescape(link.group(1)))
            self.assertEqual(response.status_code, 200)
            combined.assert_called_once()
            self.assertEqual(combined.call_args.args, (query,))
            self.assertEqual(response.context["activetab"], "generic")
            self.assertContains(response, "No experimental results.")
