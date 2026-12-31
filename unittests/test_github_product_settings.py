from unittest.mock import patch

from django.urls import reverse

from dojo.github.models import GITHUB_Conf, GITHUB_Issue, GITHUB_PKey
from dojo.github.services import close_external_issue_github
from dojo.models import Finding
from unittests.dojo_test_case import DojoTestCase, versioned_fixtures


@versioned_fixtures
class GitHubProductSettingsTest(DojoTestCase):

    """A product has at most one usable GitHub record, also when an old double submit left several."""

    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        self.system_settings(enable_github=True)
        self.client.force_login(self.get_test_admin())
        self.finding = Finding.objects.filter(active=True).first()
        self.product = self.finding.test.engagement.product
        self.conf = GITHUB_Conf.objects.create(configuration_name="acme", api_key="not-a-key")

    def edit_product(self, **github):
        data = {
            "name": self.product.name,
            "description": self.product.description,
            "prod_type": self.product.prod_type_id,
            "sla_configuration": self.product.sla_configuration_id,
            **github,
        }
        response = self.client.post(reverse("edit_product", args=(self.product.id,)), data)
        self.assertEqual(302, response.status_code, response.content[:1000])

    def records(self):
        return list(GITHUB_PKey.objects.filter(product=self.product).values_list("git_project", "git_conf"))

    def close(self):
        return self.client.post(
            reverse("finding-close", args=(self.finding.id,)), {"is_mitigated": True}, content_type="application/json",
        )

    def test_edit_product_with_blank_github_fields_saves_no_record(self):
        self.edit_product()
        self.assertEqual([], self.records())

    def test_edit_product_saves_and_updates_one_record(self):
        self.edit_product(git_project="acme/app", git_conf=self.conf.id)
        self.edit_product(git_project="acme/web", git_conf=self.conf.id)
        self.assertEqual([("acme/web", self.conf.id)], self.records())

    def test_edit_product_updates_the_record_in_use_when_there_are_several(self):
        GITHUB_PKey.objects.create(product=self.product)
        GITHUB_PKey.objects.create(product=self.product, git_project="acme/app", git_conf=self.conf)
        self.edit_product(git_project="acme/web", git_conf=self.conf.id)
        self.assertEqual({("", None), ("acme/web", self.conf.id)}, set(self.records()))

    def test_closing_a_finding_works_with_several_records(self):
        GITHUB_PKey.objects.create(product=self.product)
        GITHUB_PKey.objects.create(product=self.product)
        response = self.close()
        self.assertEqual(200, response.status_code, response.content[:1000])
        self.finding.refresh_from_db()
        self.assertTrue(self.finding.is_mitigated)

    def test_the_github_issue_is_closed_with_the_record_in_use(self):
        GITHUB_PKey.objects.create(product=self.product)
        GITHUB_PKey.objects.create(product=self.product, git_project="acme/app", git_conf=self.conf)
        GITHUB_Issue.objects.create(finding=self.finding, issue_id="7", issue_url="https://github.com/acme/app/issues/7")
        with patch("dojo.github.services.Github") as github:
            close_external_issue_github(self.finding, "Closed by defectdojo", self.product, self.finding.test.engagement)
        github.return_value.get_repo.assert_called_once_with("acme/app")
        github.return_value.get_repo.return_value.get_issue.return_value.edit.assert_called_once_with(state="closed")
