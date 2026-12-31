"""The addresses the Jira integration connects to, and what a failed connection shows."""

import json
from pathlib import Path
from unittest.mock import patch

import requests
from django.core.files import File
from django.test import override_settings
from django.urls import reverse
from django.utils.http import urlencode
from jira.exceptions import JIRAError
from jira.resources import Issue
from requests.adapters import HTTPAdapter

from dojo.jira import helper as jira_helper
from dojo.models import Engagement, Finding, JIRA_Instance, JIRA_Issue, JIRA_Project, Notes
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

    def test_certificates_are_checked_unless_that_is_turned_off(self):
        for verify in (True, False):
            values = {"JIRA_SSL_VERIFY": verify, "JIRA_MAX_RETRIES": 0}
            with (
                self.subTest(verify),
                patch("dojo.jira.helper.get_behaviour_setting", side_effect=lambda name, values=values: values.get(name, 0)),
                network(JIRA_NAMES, JIRA_ANSWERS),
                patch.object(HTTPAdapter, "send", autospec=True, side_effect=HTTPAdapter.send) as send,
            ):
                self._connect(JIRA_URL)
                self.assertIs(send.call_args.kwargs["verify"], verify)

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
            (JIRAError(text="secret"), "The address did not answer as Jira does."),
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

    def test_what_answered_is_not_shown(self):
        with network(JIRA_NAMES, JIRA_ANSWERS | {TRANSITIONS: answer(400, "X-Answer: " + ANSWER, body=ANSWER)}):
            self.assertFalse(self._close(JIRA_URL))
        shown = "".join(Alerts.objects.values_list("description", flat=True))
        self.assertIn("Response status code: 400", shown)
        self.assertNotIn(ANSWER, shown)

    def test_a_server_that_is_not_jira(self):
        for body in ("{}", '{"versionNumbers": null}', "[]"):
            answers = {SERVER_INFO: answer(200, "Content-Type: application/json", body=body)}
            with self.subTest(body), network(JIRA_NAMES, answers):
                self.assertFalse(self._close(JIRA_URL))
                self.assertEqual(Alerts.objects.last().description, "The address did not answer as Jira does.")

    def test_an_allowed_address_is_sent_the_transition(self):
        with network(JIRA_NAMES, JIRA_ANSWERS | {TRANSITIONS: answer(204, body="")}) as server:
            self.assertTrue(self._close(JIRA_URL))
        method, path, headers, body = server.received[-1]
        self.assertEqual((method, path), ("POST", TRANSITIONS))
        self.assertIn("authorization", headers)
        self.assertIn("transition", json.loads(body))


ISSUE = "/rest/api/2/issue/10001"
COMMENT = ISSUE + "/comment"
ATTACHMENTS = "/rest/api/2/issue/KEY-1/attachments"
ELSEWHERE = "http://other.example.com/page"
NAMES = JIRA_NAMES | {"other.example.com": ["10.0.0.7"], "inside.example.com": ["169.254.169.254"]}
STATUS = "Response status code: 403"
FAILED = "The connection failed."
NOT_AS_JIRA = "The address did not answer as Jira does."


def _json(value, status=200):
    return answer(status, "Content-Type: application/json", body=json.dumps(value))


def _to(url):
    return answer(302, f"Location: {url}")


@versioned_fixtures
class TestWhatAFailureShows(DojoTestCase):

    """An alert or a response has what Jira itself said, and nothing another host answered."""

    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        super().setUp()
        self.system_settings(enable_jira=True, jira_max_retries=0)
        self.finding = Finding.objects.filter(test__engagement=1, active=True, verified=True).first()
        engagement = self.finding.test.engagement
        self.instance = JIRA_Instance.objects.first()
        JIRA_Issue.objects.all().delete()
        JIRA_Project.objects.all().delete()
        self.project = JIRA_Project.objects.create(
            engagement=engagement, product=engagement.product, jira_instance=self.instance, project_key="KEY",
            push_notes=True, enable_engagement_epic_mapping=True,
        )
        self.issue = JIRA_Issue.objects.create(
            finding=self.finding, jira_id="10001", jira_key="KEY-1", jira_project=self.project,
        )
        self.enterContext(patch("dojo.jira.helper.get_issuetype_fields", return_value=["summary", "description"]))

    def _shown(self, call, answers, url=JIRA_URL):
        """What a call returns and the alerts it raises."""
        JIRA_Instance.objects.update(url=url)
        self.instance.refresh_from_db()
        Alerts.objects.all().delete()
        with network(NAMES, JIRA_ANSWERS | {"/page": answer(403, "X-Answer: " + ANSWER)} | answers):
            result = call()
        return f"{result} " + " ".join(Alerts.objects.values_list("description", flat=True))

    def _push(self):
        self.client.force_login(self.get_test_admin())
        response = self.client.patch(
            reverse("finding-detail", args=(self.finding.pk,)), {"push_to_jira": True}, content_type="application/json",
        )
        self.assertEqual(response.status_code, 400)
        return response.content.decode()

    def _add(self):
        JIRA_Issue.objects.all().delete()
        return jira_helper.add_jira_issue(Finding.objects.get(pk=self.finding.pk))

    def _comment(self):
        note = Notes.objects.create(author=self.get_test_admin(), entry="note")
        return jira_helper.add_comment_internal(self.issue.pk, note.pk, force_push=True)

    def _attach(self):
        jira = jira_helper.get_jira_connection(self.instance)
        issue = Issue({}, None, raw={"key": "KEY-1", "fields": {"attachment": []}})
        with Path(__file__).open("rb") as file:
            return jira_helper.jira_attachment(self.finding, jira, issue, File(file, name="notes.txt"))

    def _update_epic(self):
        engagement = self.finding.test.engagement
        JIRA_Issue.objects.get_or_create(
            engagement=engagement, defaults={"jira_id": "10001", "jira_key": "KEY-1", "jira_project": self.project},
        )
        return jira_helper.update_epic(engagement.pk)

    def _calls(self):
        """Each kind of call, and the path it asks for first after connecting."""
        return {
            "update an epic": (self._update_epic, ISSUE),
            "push": (self._push, ISSUE),
            "comment": (self._comment, COMMENT),
            "simple comment": (lambda: jira_helper.add_simple_jira_comment(self.instance, self.issue, "note"), COMMENT),
            "simple comment by id": (
                lambda: jira_helper.add_simple_jira_comment_by_id("10001", self.instance.pk, "note"), COMMENT,
            ),
            "close a deleted finding's issue": (
                lambda: jira_helper.close_deleted_finding_jira_issue("10001", self.instance.pk, 1), ISSUE,
            ),
            "read an issue": (lambda: jira_helper.jira_get_issue(self.project, "10001"), ISSUE),
        }

    def _check(self, shown, expected):
        self.assertIn(expected, shown)
        for detail in (ANSWER, "169.254", "other.example.com", ":8099"):
            self.assertNotIn(detail, shown)

    def test_an_address_that_is_not_jira(self):
        for label, (call, _path) in self._calls().items():
            with self.subTest(label):
                self._check(self._shown(call, {SERVER_INFO: answer(403, "X-Answer: " + ANSWER)}), STATUS)

    def test_an_address_that_is_not_http_or_not_allowed(self):
        self._check(self._shown(self._push, {SERVER_INFO: f"{ANSWER}\r\n".encode()}), FAILED)
        self._check(self._shown(self._push, {}, "http://inside.example.com"), REFUSAL)

    def test_a_redirect_to_another_host(self):
        for label, (call, path) in self._calls().items():
            with self.subTest(label):
                self._check(self._shown(call, {path: _to(ELSEWHERE)}), STATUS)

    def test_a_redirect_to_a_host_that_is_not_http_or_not_allowed(self):
        self._check(self._shown(self._push, {ISSUE: _to(ELSEWHERE), "/page": f"{ANSWER}\r\n".encode()}), FAILED)
        self._check(self._shown(self._push, {ISSUE: _to("http://inside.example.com/")}), REFUSAL)

    def test_another_port_is_another_host(self):
        self._check(self._shown(self._push, {ISSUE: _to(f"{JIRA_URL}:8099/page")}), STATUS)

    def test_an_address_in_an_answer(self):
        issue = {"id": "10001", "key": "KEY-1", "self": ELSEWHERE, "fields": {"labels": [], "components": []}}
        with patch("dojo.jira.helper.push_status_to_jira"):
            self._check(self._shown(self._push, {ISSUE: _json(issue)}), STATUS)

    def test_a_new_issue_answered_by_another_host(self):
        for reply, expected in ((answer(403), STATUS), (_json({"found": ANSWER}), NOT_AS_JIRA)):
            with self.subTest(expected):
                answers = {"/rest/api/2/issue": answer(307, f"Location: {ELSEWHERE}"), "/page": reply}
                self._check(self._shown(self._add, answers), expected)

    def test_an_answer_another_host_gives_after_a_redirect(self):
        for value in ({"fields": ANSWER}, [ANSWER], ANSWER):
            for label, (call, path) in self._calls().items():
                with self.subTest(label, value=value):
                    self._check(self._shown(call, {path: _to(ELSEWHERE), "/page": _json(value)}), NOT_AS_JIRA)

    def test_another_host_that_answers_as_jira_does(self):
        reply = _json({"errorMessages": [ANSWER]}, status=403)
        for url in (ELSEWHERE, f"{JIRA_URL}:8099/page"):
            for label, (call, path) in self._calls().items():
                with self.subTest(label, url=url):
                    self._check(self._shown(call, {path: _to(url), "/page": reply}), STATUS)

    def test_a_redirect_on_the_same_host_is_followed(self):
        answers = {ISSUE: _to(f"{JIRA_URL}:80/moved"), "/moved": _json({"errorMessages": ["No such issue."]}, status=404)}
        self._check(self._shown(self._update_epic, answers), "No such issue.")

    def test_another_address_of_the_same_jira(self):
        """A redirect that stays on the host, and links that carry the address Jira knows itself by."""
        issue = {"id": "10001", "key": "KEY-1", "fields": {"labels": [], "components": []}}
        cases = {
            "redirect": {ISSUE: _to(f"{JIRA_URL}:80/moved"), "/moved": _json(issue | {"self": f"{JIRA_URL}/moved"})},
            "link": {ISSUE: _json(issue | {"self": ELSEWHERE}), "/page": _json(issue | {"self": ELSEWHERE})},
        }
        for label, answers in cases.items():
            with self.subTest(label):
                self.assertIn("JIRA EPIC updated successfully.", self._shown(self._update_epic, answers))

    def test_an_attachment(self):
        empty = [{"filename": ANSWER, "size": 0}]
        cases = {
            "another host refuses it": ({ATTACHMENTS: _to(ELSEWHERE)}, STATUS),
            "another host accepts it": ({ATTACHMENTS: _to(ELSEWHERE), "/page": _json(empty)}, NOT_AS_JIRA),
            "an answer in another form": ({ATTACHMENTS: _json(empty)}, NOT_AS_JIRA),
            "what Jira says": ({ATTACHMENTS: _json({"errorMessages": ["Too large."]}, status=413)}, "Too large."),
        }
        for label, (answers, expected) in cases.items():
            with self.subTest(label):
                self._check(self._shown(self._attach, answers), expected)

    def test_a_time_to_wait_that_is_not_a_number(self):
        self.system_settings(jira_max_retries=1)
        busy = answer(503, f"Retry-After: {ANSWER}")
        for label, (call, path) in self._calls().items():
            for asked in (SERVER_INFO, path):
                with self.subTest(label, asked=asked):
                    self._check(self._shown(call, {asked: busy}), NOT_AS_JIRA)

    def test_an_epic_that_cannot_be_created(self):
        engagement = self.finding.test.engagement
        shown = self._shown(lambda: jira_helper.add_epic(engagement.pk), {"/rest/api/2/issue": answer(403)})
        self._check(shown, f"JIRA add epic failed for engagement {engagement.pk}")
        self.assertTrue(Alerts.objects.filter(title="Jira Engagement/Epic Create Error").exists())

    def test_what_jira_says_is_kept(self):
        said = "The priority field is required."
        for form in ({"errorMessages": [said]}, {"errorMessages": [], "errors": {"priority": said}}):
            for label, (call, path) in self._calls().items():
                with self.subTest(label, form=form):
                    shown = self._shown(call, {path: _json(form | {"other": ANSWER}, status=400)})
                    self._check(shown, said)

    def test_an_answer_in_another_form(self):
        for value in ({"message": ANSWER}, [ANSWER], ANSWER):
            for label, (call, path) in self._calls().items():
                with self.subTest(label, value=value):
                    self._check(self._shown(call, {path: _json(value, status=403)}), STATUS)

    def test_the_log_has_the_answer(self):
        with self.assertLogs("dojo.jira.helper", "WARNING") as logs:
            self._shown(self._push, {ISSUE: _to(ELSEWHERE)})
        self.assertIn(ANSWER, "\n".join(logs.output))
