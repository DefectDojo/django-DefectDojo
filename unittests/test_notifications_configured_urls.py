"""Notifications sent to URLs an administrator configures: webhooks and Microsoft Teams."""

import json
import os
from unittest.mock import patch

import requests
from django.test import override_settings
from django.urls import reverse
from rest_framework.authtoken.models import Token
from rest_framework.test import APIClient

from dojo.models import Dojo_User
from dojo.notifications.helper import (
    MSTeamsNotificationManger,
    WebhookNotificationManger,
)
from dojo.notifications.models import Alerts, Notification_Webhooks
from dojo.utils_ssrf import describe_request_failure
from unittests.dojo_test_case import DojoTestCase, versioned_fixtures
from unittests.local_network import ANSWER, NOT_ALLOWED, REDIRECTED, REFUSAL, answer, network

Status = Notification_Webhooks.Status


@versioned_fixtures
class TestWebhookAddresses(DojoTestCase):
    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        super().setUp()
        self.system_settings(enable_webhooks_notifications=True)
        self.endpoint = Notification_Webhooks.objects.filter(owner=None).first()
        Notification_Webhooks.objects.exclude(pk=self.endpoint.pk).delete()
        Alerts.objects.all().delete()

    def _send(self, url):
        Notification_Webhooks.objects.filter(pk=self.endpoint.pk).update(
            url=url, status=Status.STATUS_ACTIVE, note=None, header_name="X-Key", header_value="key-value",
        )
        with patch("dojo.notifications.helper.webhook_reactivation.apply_async"):
            WebhookNotificationManger().send_webhooks_notification(event="ping", description="Test")
        self.endpoint.refresh_from_db()

    def _alert_text(self):
        return " ".join(Alerts.objects.values_list("description", flat=True))

    def test_address_that_is_not_allowed_receives_nothing(self):
        for label, (url, names, answers) in NOT_ALLOWED.items():
            with self.subTest(label), network(names, answers) as server:
                self._send(url)
                self.assertEqual(server.received, [])
                self.assertEqual(self.endpoint.status, Status.STATUS_INACTIVE_PERMANENT)
                self.assertIn(REFUSAL, self.endpoint.note)
                self.assertIn(REFUSAL, self._alert_text())

    def test_redirect_to_an_address_that_is_not_allowed_is_not_followed(self):
        url, names, answers = REDIRECTED
        with network(names, answers) as server:
            self._send(url)
        self.assertEqual([target for _method, target, *_ in server.received], ["/start"])
        self.assertIn(REFUSAL, self.endpoint.note)
        self.assertNotIn("169.254", self.endpoint.note + self._alert_text())

    def test_public_and_private_addresses_receive_the_notification(self):
        for address in ("8.8.8.8", "10.0.0.5"):
            with self.subTest(address), network({"hooks.example.com": [address]}) as server:
                self._send("http://hooks.example.com:8080/in")
                self.assertEqual(self.endpoint.status, Status.STATUS_ACTIVE)
                (method, target, headers, body), = server.received
                self.assertEqual((method, target, headers["host"]), ("POST", "/in", "hooks.example.com:8080"))
                self.assertEqual((headers["x-key"], headers["x-defectdojo-event"]), ("key-value", "ping"))
                self.assertEqual(json.loads(body)["description"], "Test")
                self.assertEqual(server.asked_for, [address])

    @override_settings(OUTBOUND_BLOCK_PRIVATE_NETWORKS=True)
    def test_private_address_receives_nothing_when_private_networks_are_blocked(self):
        with network({"hooks.example.com": ["10.0.0.5"], "public.example.com": ["8.8.8.8"]}) as server:
            self._send("http://hooks.example.com/")
            self.assertEqual(server.received, [])
            self.assertIn(REFUSAL, self.endpoint.note)
            self._send("http://public.example.com/")
            self.assertEqual(len(server.received), 1)

    def test_answer_is_not_repeated(self):
        cases = {
            "an error": (answer(400), "Response status code: 400"),
            "not HTTP": (f"{ANSWER}\r\n".encode(), "Exception: The connection failed."),
        }
        for label, (reply, note) in cases.items():
            with self.subTest(label), network({"hooks.example.com": ["10.0.0.5"]}, {"/": reply}) as server:
                self._send("http://hooks.example.com/")
                self.assertGreaterEqual(len(server.received), 1)
                self.assertEqual(self.endpoint.note, note)
                self.assertNotIn(ANSWER, self._alert_text())

    def test_a_timeout_is_not_repeated(self):
        error = requests.exceptions.ReadTimeout(ANSWER)
        with patch("dojo.notifications.helper.post_to_configured_url", side_effect=error):
            self._send("http://hooks.example.com/")
        self.assertEqual(self.endpoint.status, Status.STATUS_INACTIVE_TMP)
        self.assertEqual(self.endpoint.note, "The request timed out.")

    def test_name_that_does_not_resolve(self):
        with network() as server:
            self._send("http://hooks.example.com/")
        self.assertEqual(server.asked_for, [])
        self.assertEqual(self.endpoint.note, "Exception: The connection failed.")

    def test_proxy_resolves_what_this_host_cannot(self):
        with (
            network({"proxy.example.com": ["10.0.0.9"]}) as server,
            patch.dict(os.environ, {"http_proxy": "http://proxy.example.com:3128"}),
        ):
            self._send("http://hooks.example.com/in")
            self.assertEqual([target for _m, target, *_ in server.received], ["http://hooks.example.com/in"])
            self._send("http://169.254.169.254/latest/")
            self.assertEqual(len(server.received), 1)
        self.assertIn(REFUSAL, self.endpoint.note)


@versioned_fixtures
class TestMicrosoftTeamsAddress(DojoTestCase):
    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        super().setUp()
        Alerts.objects.all().delete()

    def _send(self, url):
        self.system_settings(enable_msteams_notifications=True, msteams_url=url)
        MSTeamsNotificationManger().send_msteams_notification(
            event="other", title="Title", description="Test", url="http://localhost/alert",
        )
        return " ".join(Alerts.objects.values_list("description", flat=True))

    def test_address_that_is_not_allowed_receives_nothing(self):
        for label, (url, names, answers) in NOT_ALLOWED.items():
            with self.subTest(label), network(names, answers) as server:
                self.assertIn(REFUSAL, self._send(url))
                self.assertEqual(server.received, [])

    def test_redirect_to_an_address_that_is_not_allowed_is_not_followed(self):
        url, names, answers = REDIRECTED
        with network(names, answers) as server:
            alert = self._send(url)
        self.assertEqual([target for _method, target, *_ in server.received], ["/start"])
        self.assertIn(REFUSAL, alert)
        self.assertNotIn("169.254", alert)

    def test_message_is_delivered(self):
        with network({"teams.example.com": ["8.8.8.8"]}) as server:
            self.assertEqual(self._send("http://teams.example.com/hook"), "")
        (method, target, headers, body), = server.received
        self.assertEqual((method, target, headers["content-type"]), ("POST", "/hook", "application/json"))
        self.assertIn("Test", json.dumps(json.loads(body)))

    def test_answer_is_not_repeated(self):
        with network({"teams.example.com": ["10.0.0.5"]}, {"/hook-token": answer(500)}):
            alert = self._send("http://teams.example.com/hook-token")
        self.assertIn("Response status code: 500", alert)
        self.assertNotIn(ANSWER, alert)

    def test_url_is_not_repeated(self):
        with network():
            alert = self._send("http://teams.example.com/hook-token")
        self.assertEqual(alert.strip(), " ".join(["The connection failed."] * Alerts.objects.count()))


@versioned_fixtures
class TestConfiguringAWebhook(DojoTestCase):
    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        super().setUp()
        self.system_settings(enable_webhooks_notifications=True)
        Notification_Webhooks.objects.all().delete()
        self.admin = Dojo_User.objects.get(username="admin")
        self.client.force_login(self.admin)
        self.api = APIClient()
        self.api.credentials(HTTP_AUTHORIZATION=f"Token {Token.objects.get(user=self.admin).key}")

    def _add(self, url):
        return self.client.post(reverse("add_notification_webhook"), {"name": "hook", "url": url, "owner": ""})

    def test_page_reports_a_refused_address_and_saves_nothing(self):
        with network() as server:
            response = self._add("http://127.0.0.1:8080/")
        self.assertContains(response, REFUSAL)
        self.assertEqual(server.received, [])
        self.assertFalse(Notification_Webhooks.objects.exists())

    def test_page_reports_the_status_and_not_the_redirect(self):
        answers = {"/": answer(307, "Location: /moved?key=example"), "/moved?key=example": answer(404)}
        with network({"hooks.example.com": ["10.0.0.5"]}, answers):
            response = self._add("http://hooks.example.com/")
        self.assertContains(response, "Response status code: 404")
        self.assertNotContains(response, "key=example")
        self.assertNotContains(response, ANSWER)

    def test_page_saves_an_address_that_answers(self):
        with network({"hooks.example.com": ["10.0.0.5"]}):
            self.assertRedirects(self._add("http://hooks.example.com/"), reverse("notification_webhooks"))
        self.assertEqual(Notification_Webhooks.objects.get().url, "http://hooks.example.com/")

    def test_page_reports_a_refused_change(self):
        hook = Notification_Webhooks.objects.create(name="hook", url="http://hooks.example.com/")
        with network() as server:
            response = self.client.post(
                reverse("edit_notification_webhook", args=(hook.id,)),
                {"name": "hook", "url": "http://169.254.169.254/latest/", "owner": ""},
            )
        self.assertContains(response, REFUSAL)
        self.assertEqual(server.received, [])
        hook.refresh_from_db()
        self.assertEqual(hook.url, "http://hooks.example.com/")

    def test_api(self):
        names = {"hooks.example.com": ["10.0.0.5"], "inside.example.com": ["169.254.169.254"]}
        cases = (
            ("http://hooks.example.com/", 201),
            ("http://unresolved.example.com/", 201),
            ("http://127.0.0.1/", 400),
            ("http://inside.example.com/", 400),
            ("http://8.8.8.8:99999/", 400),
        )
        with network(names) as server:
            for number, (url, status) in enumerate(cases):
                with self.subTest(url):
                    response = self.api.post(
                        reverse("notification_webhooks-list"), {"name": f"hook-{number}", "url": url}, format="json",
                    )
                    self.assertEqual(response.status_code, status, response.data)
                    if status == 400:
                        self.assertIn("url", response.data)
                        self.assertNotIn("169.254", str(response.data))
        self.assertEqual(server.received, [])

    def test_api_can_still_change_a_webhook_whose_address_is_no_longer_allowed(self):
        hook = Notification_Webhooks.objects.create(name="hook", url="http://127.0.0.1/")
        response = self.api.patch(
            reverse("notification_webhooks-detail", args=(hook.id,)), {"name": "renamed"}, format="json",
        )
        self.assertEqual(response.status_code, 200, response.data)


class TestDescribeRequestFailure(DojoTestCase):
    def test_text_of_a_failed_request_is_not_used(self):
        for error, expected in (
            (requests.exceptions.ConnectTimeout("secret"), "The request timed out."),
            (requests.exceptions.ReadTimeout("secret"), "The request timed out."),
            (requests.exceptions.SSLError("secret"), "A secure connection could not be established."),
            (requests.exceptions.ProxyError("secret"), "The connection failed."),
            (requests.exceptions.TooManyRedirects("secret"), "The request could not be completed."),
            (requests.exceptions.HTTPError("secret"), "The request could not be completed."),
        ):
            with self.subTest(type(error).__name__):
                self.assertEqual(describe_request_failure(error), expected)

    def test_other_errors_keep_their_text(self):
        self.assertEqual(describe_request_failure(ValueError("bad template")), "bad template")
