"""The addresses the Jira integration connects to, and what a failed connection shows."""

import json
from unittest.mock import patch

import requests
from django.test import override_settings
from django.urls import reverse
from django.utils.http import urlencode
from jira.exceptions import JIRAError

from dojo.jira import helper as jira_helper
from dojo.models import Engagement, JIRA_Instance, JIRA_Issue, JIRA_Project
from dojo.notifications.models import Alerts
from dojo.utils_ssrf import ConfiguredUrlNotAllowed
from unittests.dojo_test_case import DojoTestCase, versioned_fixtures
from unittests.local_network import ANSWER, NOT_ALLOWED, REDIRECTED, REFUSAL, answer, network

SERVER_INFO = "/rest/api/2/serverInfo"
TRANSITIONS = "/rest/api/latest/issue/10001/transitions"
JIRA_ANSWERS = {
    SERVER_INFO: answer(200, "Content-Type: application/json", body=json.dumps({"versionNumbers": [9, 0, 0], "deploymentType": "Server"})),
}
JIRA_NAMES = {"jira.example.com": ["10.0.0.5"]}
JIRA_URL = "http://jira.example.com"


class TestJiraClientAddresses(DojoTestCase):
    def setUp(self):
        super().setUp()
        self.enterContext(patch("dojo.jira.helper.get_behaviour_setting", side_effect=lambda _name: 0))

    def _connect(self, url):
        return jira_helper.connect_to_jira(url, "user", "secret")

    def test_refused_before_anything_is_sent(self):
        for label, (url, names, _answers) in NOT_ALLOWED.items():
            with self.subTest(label), network(names, JIRA_ANSWERS) as server:
                with self.assertRaises(ConfiguredUrlNotAllowed):
                    self._connect(url.partition("/latest")[0].rstrip("/"))
                self.assertEqual(server.asked_for, [])

    def test_a_redirect_is_not_followed_to_a_refused_address(self):
        answers = {SERVER_INFO: answer(302, "Location: http://169.254.169.254/latest/")}
        with network(JIRA_NAMES, answers) as server:
            with self.assertRaises(ConfiguredUrlNotAllowed):
                self._connect(JIRA_URL)
            self.assertEqual(server.asked_for, ["10.0.0.5"])

    def test_every_later_request_is_checked(self):
        with network(JIRA_NAMES, JIRA_ANSWERS) as server:
            jira = self._connect(JIRA_URL)
            sent = len(server.received)
            requests_made = {
                "the session": lambda: jira._session.get("http://169.254.169.254/latest/"),
                "a resource": lambda: jira._session.post("http://127.0.0.1/", json={}),
                "an attachment": lambda: jira._session.get("http://[fd00:ec2::254]/latest/"),
            }
            for label, make_request in requests_made.items():
                with self.subTest(label), self.assertRaises(ConfiguredUrlNotAllowed):
                    make_request()
            self.assertEqual(len(server.received), sent)

    def test_private_networks_unless_blocked(self):
        with network(JIRA_NAMES, JIRA_ANSWERS) as server:
            self.assertEqual(self._connect(JIRA_URL).deploymentType, "Server")
            sent = len(server.received)
            with override_settings(OUTBOUND_BLOCK_PRIVATE_NETWORKS=True), self.assertRaises(ConfiguredUrlNotAllowed):
                self._connect(JIRA_URL)
            self.assertEqual(len(server.received), sent)

    def test_the_client_can_be_closed(self):
        with network(JIRA_NAMES, JIRA_ANSWERS):
            jira = self._connect(JIRA_URL)
            jira.close()
            self.assertIsNone(jira._session)


@versioned_fixtures
class TestJiraConnectionFailures(DojoTestCase):
    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        super().setUp()
        self.system_settings(enable_jira=True)
        self.client.force_login(self.get_test_admin())
        Alerts.objects.all().delete()

    def _submit(self, view, url, *args):
        data = {
            "configuration_name": "jira", "url": url, "username": "user", "password": "secret", "issue_key": "KEY-1",
            "default_issue_type": "Bug", "epic_name_id": 1, "open_status_key": 1, "close_status_key": 1,
            "info_mapping_severity": "Info", "low_mapping_severity": "Low", "medium_mapping_severity": "Medium",
            "high_mapping_severity": "High", "critical_mapping_severity": "Critical",
            "accepted_mapping_resolution": "Fixed", "false_positive_mapping_resolution": "False Positive",
        }
        return self.client.post(reverse(view, args=args), urlencode(data), content_type="application/x-www-form-urlencoded")

    def _shown(self, response):
        return response.content.decode() + "".join(Alerts.objects.values_list("description", flat=True))

    def _pages(self):
        return (("add_jira",), ("add_jira_advanced",), ("edit_jira", JIRA_Instance.objects.first().pk))

    def test_a_refused_address_is_explained_without_naming_it(self):
        for view, *args in self._pages():
            before = JIRA_Instance.objects.count()
            with self.subTest(view), network({"jira.example.com": ["169.254.169.254"]}) as server:
                response = self._submit(view, JIRA_URL, *args)
                self.assertEqual(response.status_code, 200)
                self.assertIn(REFUSAL, self._shown(response))
                self.assertNotIn("169.254.169.254", self._shown(response))
                self.assertNotIn("169.254.169.254", server.asked_for)
                self.assertEqual(JIRA_Instance.objects.count(), before)

    def test_what_answered_is_not_shown(self):
        for view, *args in self._pages():
            answers = {SERVER_INFO: answer(403, "X-Answer: " + ANSWER)}
            with self.subTest(view), network(JIRA_NAMES, answers):
                response = self._submit(view, JIRA_URL, *args)
                self.assertEqual(response.status_code, 200)
                self.assertIn("Response status code: 403", self._shown(response))
                self.assertNotIn(ANSWER, self._shown(response))

    def test_description_of_a_failed_connection(self):
        for error, expected in (
            (JIRAError(status_code=401, text="secret"), "Response status code: 401"),
            (requests.exceptions.ConnectionError("secret"), "The connection failed."),
        ):
            with self.subTest(type(error).__name__):
                self.assertEqual(jira_helper.describe_connection_failure(error), expected)


@versioned_fixtures
class TestCloseEpicAddresses(DojoTestCase):
    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        super().setUp()
        self.system_settings(enable_jira=True)
        self.engagement = Engagement.objects.get(pk=1)
        self.instance = JIRA_Instance.objects.first()
        JIRA_Project.objects.filter(engagement=self.engagement).delete()
        JIRA_Project.objects.create(
            engagement=self.engagement, jira_instance=self.instance, project_key="KEY", enable_engagement_epic_mapping=True,
        )
        JIRA_Issue.objects.filter(engagement=self.engagement).delete()
        JIRA_Issue.objects.create(engagement=self.engagement, jira_id="10001", jira_key="KEY-1")
        Alerts.objects.all().delete()

    def _close(self, url):
        JIRA_Instance.objects.filter(pk=self.instance.pk).update(url=url)
        return jira_helper.close_epic(self.engagement.pk, push_to_jira=True)

    def test_refused_before_anything_is_sent(self):
        for label, (url, names, _answers) in NOT_ALLOWED.items():
            with self.subTest(label), network(names) as server:
                self.assertFalse(self._close(url.partition("/latest")[0].rstrip("/")))
                self.assertEqual(server.asked_for, [])
                self.assertIn(REFUSAL, Alerts.objects.last().description)

    def test_a_redirect_is_not_followed_to_a_refused_address(self):
        _url, _names, answers = REDIRECTED
        with network(JIRA_NAMES, JIRA_ANSWERS | {TRANSITIONS: answers["/start"]}) as server:
            self.assertFalse(self._close(JIRA_URL))
            self.assertEqual(set(server.asked_for), {"10.0.0.5"})

    def test_an_allowed_address_is_sent_the_transition(self):
        with network(JIRA_NAMES, JIRA_ANSWERS | {TRANSITIONS: answer(204, body="")}) as server:
            self.assertTrue(self._close(JIRA_URL))
        method, path, headers, body = server.received[-1]
        self.assertEqual((method, path), ("POST", TRANSITIONS))
        self.assertIn("authorization", headers)
        self.assertIn("transition", json.loads(body))
