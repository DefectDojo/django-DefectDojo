import datetime
from unittest.mock import patch

from django.db import connection
from django.test.utils import CaptureQueriesContext
from rest_framework.authtoken.models import Token
from rest_framework.reverse import reverse
from rest_framework.test import APIClient, APITestCase

import dojo.risk_acceptance.helper as ra_helper
from dojo.authorization.models import (
    Product_Type_Member,
    Role,
)
from dojo.authorization.roles_permissions import Roles
from dojo.finding.helper import save_vulnerability_ids
from dojo.models import (
    Dojo_User,
    Endpoint,
    Endpoint_Status,
    Engagement,
    Finding,
    JIRA_Issue,
    Product,
    Product_Member,
    Product_Type,
    Risk_Acceptance,
    Test,
    Test_Type,
    User,
)
from unittests.dojo_test_case import skip_unless_v2


class TestBulkRiskAcceptanceApi(APITestCase):

    @classmethod
    def setUpTestData(cls):
        cls.user = User.objects.create(username="molly", first_name="Molly", last_name="Mocket", is_staff=True)
        cls.token = Token.objects.create(user=cls.user)
        cls.product_type = Product_Type.objects.create(name="Web App")
        cls.product = Product.objects.create(prod_type=cls.product_type, name="Flopper", description="Test product")
        Product_Type_Member.objects.create(product_type=cls.product_type, user=cls.user, role=Role.objects.get(id=Roles.Owner))
        cls.product_2 = Product.objects.create(prod_type=cls.product_type, name="Flopper2", description="Test product2")
        cls.engagement = Engagement.objects.create(product=cls.product, target_start=datetime.datetime(2000, 1, 1, tzinfo=datetime.UTC),
                                                   target_end=datetime.datetime(2000, 2, 1, tzinfo=datetime.UTC))
        cls.engagement_2a = Engagement.objects.create(product=cls.product_2, target_start=datetime.datetime(2000, 1, 1, tzinfo=datetime.UTC),
                                                   target_end=datetime.datetime(2000, 2, 1, tzinfo=datetime.UTC))
        cls.engagement_2b = Engagement.objects.create(product=cls.product_2, target_start=datetime.datetime(2000, 1, 1, tzinfo=datetime.UTC),
                                                   target_end=datetime.datetime(2000, 2, 1, tzinfo=datetime.UTC))

        cls.test_type = Test_Type.objects.create(name="Risk Acceptance Mock Scan", static_tool=True)
        cls.test_a = Test.objects.create(engagement=cls.engagement, test_type=cls.test_type,
                                         target_start=datetime.datetime(2000, 1, 1, tzinfo=datetime.UTC), target_end=datetime.datetime(2000, 2, 1, tzinfo=datetime.UTC))
        cls.test_b = Test.objects.create(engagement=cls.engagement, test_type=cls.test_type,
                                         target_start=datetime.datetime(2000, 1, 1, tzinfo=datetime.UTC), target_end=datetime.datetime(2000, 2, 1, tzinfo=datetime.UTC))
        cls.test_c = Test.objects.create(engagement=cls.engagement, test_type=cls.test_type,
                                         target_start=datetime.datetime(2000, 1, 1, tzinfo=datetime.UTC), target_end=datetime.datetime(2000, 2, 1, tzinfo=datetime.UTC))

        cls.test_d = Test.objects.create(engagement=cls.engagement_2a, test_type=cls.test_type,
                                         target_start=datetime.datetime(2000, 1, 1, tzinfo=datetime.UTC), target_end=datetime.datetime(2000, 2, 1, tzinfo=datetime.UTC))
        cls.test_e = Test.objects.create(engagement=cls.engagement_2b, test_type=cls.test_type,
                                         target_start=datetime.datetime(2000, 1, 1, tzinfo=datetime.UTC), target_end=datetime.datetime(2000, 2, 1, tzinfo=datetime.UTC))

        def create_finding(test: Test, reporter: User, cve: str) -> Finding:
            return Finding(test=test, title=f"Finding {cve}", cve=cve, severity="High", verified=True,
                           description="Hello world!", mitigation="Delete system32", impact="Everything",
                           reporter=reporter, numerical_severity="S1", static_finding=True, dynamic_finding=False)

        Finding.objects.bulk_create(
            create_finding(cls.test_a, cls.user, f"CVE-1999-{i}") for i in range(50, 150, 3))
        for finding in Finding.objects.filter(test=cls.test_a):
            save_vulnerability_ids(finding, [finding.cve])
        Finding.objects.bulk_create(
            create_finding(cls.test_b, cls.user, f"CVE-1999-{i}") for i in range(51, 150, 3))
        for finding in Finding.objects.filter(test=cls.test_b):
            save_vulnerability_ids(finding, [finding.cve])
        Finding.objects.bulk_create(
            create_finding(cls.test_c, cls.user, f"CVE-1999-{i}") for i in range(52, 150, 3))
        for finding in Finding.objects.filter(test=cls.test_c):
            save_vulnerability_ids(finding, [finding.cve])

        Finding.objects.bulk_create(
            create_finding(cls.test_d, cls.user, f"CVE-2000-{i}") for i in range(50, 150, 3))
        for finding in Finding.objects.filter(test=cls.test_d):
            save_vulnerability_ids(finding, [finding.cve])
        Finding.objects.bulk_create(
            create_finding(cls.test_e, cls.user, f"CVE-1999-{i}") for i in range(50, 150, 3))
        for finding in Finding.objects.filter(test=cls.test_e):
            save_vulnerability_ids(finding, [finding.cve])

    def setUp(self) -> None:
        self.client = APIClient()
        self.client.credentials(HTTP_AUTHORIZATION="Token " + self.token.key)

    def test_test_accept_risks(self):
        accepted_risks = [{"vulnerability_id": f"CVE-1999-{i}", "justification": "Demonstration purposes",
                           "accepted_by": "King of the Internet"} for i in range(100, 150)]
        result = self.client.post(reverse("test-accept-risks", kwargs={"pk": self.test_a.id}), data=accepted_risks,
                                  format="json")
        self.assertEqual(len(result.json()), 17)
        self.assertEqual(self.test_a.unaccepted_open_findings.count(), 17)
        self.assertEqual(self.test_b.unaccepted_open_findings.count(), 33)
        self.assertEqual(self.test_c.unaccepted_open_findings.count(), 33)

        self.assertEqual(self.test_d.unaccepted_open_findings.count(), 34)
        self.assertEqual(self.engagement_2a.risk_acceptance.count(), 0)

    def test_engagement_accept_risks(self):
        accepted_risks = [{"vulnerability_id": f"CVE-1999-{i}", "justification": "Demonstration purposes",
                           "accepted_by": "King of the Internet"} for i in range(100, 150)]
        result = self.client.post(reverse("engagement-accept-risks", kwargs={"pk": self.engagement.id}),
                                  data=accepted_risks, format="json")
        self.assertEqual(len(result.json()), 50)
        self.assertEqual(self.engagement.unaccepted_open_findings.count(), 50)

        self.assertEqual(self.engagement_2a.risk_acceptance.count(), 0)
        self.assertEqual(self.engagement_2a.unaccepted_open_findings.count(), 34)

    def test_finding_accept_risks(self):
        accepted_risks = [{"vulnerability_id": f"CVE-1999-{i}", "justification": "Demonstration purposes",
                           "accepted_by": "King of the Internet"} for i in range(60, 140)]
        result = self.client.post(reverse("finding-accept-risks"), data=accepted_risks, format="json")
        self.assertEqual(len(result.json()), 106)
        self.assertEqual(Finding.unaccepted_open_findings().count(), 62)

        self.assertEqual(self.engagement_2a.risk_acceptance.count(), 0)
        self.assertEqual(self.engagement_2a.unaccepted_open_findings.count(), 34)

        for ra in self.engagement_2b.risk_acceptance.all():
            for finding in ra.accepted_findings.all():
                self.assertEqual(self.engagement_2a.product, finding.test.engagement.product)

    def test_finding_accept_risks_bounded_without_table_statistics(self):
        """
        Regression: accept_risks must not depend on the planner having statistics.

        Test databases are vacuumed but never analyzed (test data is always rolled back), which
        leaves pg_class claiming these tables are empty. The planner then estimated one row per
        table and ran the old "id IN (SELECT ... FROM dojo_finding ...)" UPDATE as nested
        sequential scans, about a minute per statement, which hung the CI unit test job.
        """
        with connection.cursor() as cursor:
            cursor.execute("SELECT rolsuper FROM pg_roles WHERE rolname = current_user")
            if not cursor.fetchone()[0]:
                self.skipTest("needs a superuser to fake table statistics in pg_class")
            # Rolled back with the test transaction, like everything else here.
            cursor.execute(
                "UPDATE pg_class SET relpages = 1, reltuples = 0 WHERE oid = ANY(%s::regclass[])",
                [["dojo_finding", "dojo_test", "dojo_engagement", "dojo_findingvulnerabilityreference",
                  "dojo_vulnerability", "dojo_risk_acceptance_accepted_findings"]],
            )
            cursor.execute("SET LOCAL statement_timeout = '10s'")

        accepted_risks = [{"vulnerability_id": f"CVE-1999-{i}", "justification": "Demonstration purposes",
                           "accepted_by": "King of the Internet"} for i in range(60, 140)]
        result = self.client.post(reverse("finding-accept-risks"), data=accepted_risks, format="json")
        self.assertEqual(result.status_code, 201)
        self.assertEqual(len(result.json()), 106)
        self.assertEqual(Finding.unaccepted_open_findings().count(), 62)


class TestBulkRiskAcceptanceRbac(APITestCase):

    """Tests that accept_risks endpoints use RBAC (Permissions.Risk_Acceptance) instead of is_staff."""

    @classmethod
    def setUpTestData(cls):
        cls.product_type = Product_Type.objects.create(name="RBAC Test Type")
        cls.test_type = Test_Type.objects.create(name="RBAC Mock Scan", static_tool=True)

        # Product with full risk acceptance enabled (default)
        cls.product_enabled = Product.objects.create(
            prod_type=cls.product_type, name="RBAC Enabled",
            description="Full risk acceptance enabled",
            enable_full_risk_acceptance=True,
        )
        # Product with full risk acceptance disabled
        cls.product_disabled = Product.objects.create(
            prod_type=cls.product_type, name="RBAC Disabled",
            description="Full risk acceptance disabled",
            enable_full_risk_acceptance=False,
        )

        cls.engagement_enabled = Engagement.objects.create(
            product=cls.product_enabled,
            target_start=datetime.datetime(2000, 1, 1, tzinfo=datetime.UTC),
            target_end=datetime.datetime(2000, 2, 1, tzinfo=datetime.UTC),
        )
        cls.engagement_disabled = Engagement.objects.create(
            product=cls.product_disabled,
            target_start=datetime.datetime(2000, 1, 1, tzinfo=datetime.UTC),
            target_end=datetime.datetime(2000, 2, 1, tzinfo=datetime.UTC),
        )

        cls.test_enabled = Test.objects.create(
            engagement=cls.engagement_enabled, test_type=cls.test_type,
            target_start=datetime.datetime(2000, 1, 1, tzinfo=datetime.UTC),
            target_end=datetime.datetime(2000, 2, 1, tzinfo=datetime.UTC),
        )
        cls.test_disabled = Test.objects.create(
            engagement=cls.engagement_disabled, test_type=cls.test_type,
            target_start=datetime.datetime(2000, 1, 1, tzinfo=datetime.UTC),
            target_end=datetime.datetime(2000, 2, 1, tzinfo=datetime.UTC),
        )

        # Writer user: a member of both products (legacy: any member of
        # authorized_users can perform risk acceptance).
        cls.writer = Dojo_User.objects.create(username="rbac_writer", is_staff=False)
        cls.writer_token = Token.objects.create(user=cls.writer)
        Product_Member.objects.create(
            product=cls.product_enabled, user=cls.writer,
            role=Role.objects.get(id=Roles.Writer),
        )
        Product_Member.objects.create(
            product=cls.product_disabled, user=cls.writer,
            role=Role.objects.get(id=Roles.Writer),
        )
        cls.product_enabled.authorized_users.add(cls.writer)
        cls.product_disabled.authorized_users.add(cls.writer)

        # Reader user: NOT in authorized_users — under legacy this is the
        # only way to deny access (Reader/Writer/Maintainer/Owner are all
        # the same bit). The Product_Member row is informational only.
        cls.reader = Dojo_User.objects.create(username="rbac_reader", is_staff=False)
        cls.reader_token = Token.objects.create(user=cls.reader)
        Product_Member.objects.create(
            product=cls.product_enabled, user=cls.reader,
            role=Role.objects.get(id=Roles.Reader),
        )

        def create_finding(test, reporter, cve):
            return Finding(
                test=test, title=f"Finding {cve}", cve=cve, severity="High",
                verified=True, description="Test", mitigation="Test",
                impact="Test", reporter=reporter, numerical_severity="S1",
                static_finding=True, dynamic_finding=False,
            )

        # Findings on the enabled product
        Finding.objects.bulk_create(
            create_finding(cls.test_enabled, cls.writer, f"CVE-2024-{i}") for i in range(10))
        for f in Finding.objects.filter(test=cls.test_enabled):
            save_vulnerability_ids(f, [f.cve])

        # Findings on the disabled product
        Finding.objects.bulk_create(
            create_finding(cls.test_disabled, cls.writer, f"CVE-2024-{i + 100}") for i in range(5))
        for f in Finding.objects.filter(test=cls.test_disabled):
            save_vulnerability_ids(f, [f.cve])

    def _client_for(self, token):
        client = APIClient()
        client.credentials(HTTP_AUTHORIZATION="Token " + token.key)
        return client

    def _accepted_risks(self, cve_ids):
        return [{"vulnerability_id": cve, "justification": "Test", "accepted_by": "Tester"} for cve in cve_ids]

    # --- Writer (has Risk_Acceptance) succeeds on enabled product ---

    def test_writer_can_accept_risks_on_engagement(self):
        client = self._client_for(self.writer_token)
        result = client.post(
            reverse("engagement-accept-risks", kwargs={"pk": self.engagement_enabled.id}),
            data=self._accepted_risks(["CVE-2024-0"]),
            format="json",
        )
        self.assertEqual(result.status_code, 201)

    def test_writer_can_accept_risks_on_test(self):
        client = self._client_for(self.writer_token)
        result = client.post(
            reverse("test-accept-risks", kwargs={"pk": self.test_enabled.id}),
            data=self._accepted_risks(["CVE-2024-1"]),
            format="json",
        )
        self.assertEqual(result.status_code, 201)

    def test_writer_can_accept_risks_on_findings(self):
        client = self._client_for(self.writer_token)
        result = client.post(
            reverse("finding-accept-risks"),
            data=self._accepted_risks(["CVE-2024-2"]),
            format="json",
        )
        self.assertEqual(result.status_code, 201)

    # --- Non-member (reader is not in product.authorized_users under
    # legacy) sees the object as not-found because get_authorized_*
    # filters return an empty queryset, hiding existence rather than
    # leaking it via 403. ---

    def test_non_member_not_found_on_engagement(self):
        client = self._client_for(self.reader_token)
        result = client.post(
            reverse("engagement-accept-risks", kwargs={"pk": self.engagement_enabled.id}),
            data=self._accepted_risks(["CVE-2024-3"]),
            format="json",
        )
        self.assertEqual(result.status_code, 404)

    def test_non_member_not_found_on_test(self):
        client = self._client_for(self.reader_token)
        result = client.post(
            reverse("test-accept-risks", kwargs={"pk": self.test_enabled.id}),
            data=self._accepted_risks(["CVE-2024-4"]),
            format="json",
        )
        self.assertEqual(result.status_code, 404)

    def test_reader_gets_empty_result_on_findings(self):
        client = self._client_for(self.reader_token)
        result = client.post(
            reverse("finding-accept-risks"),
            data=self._accepted_risks(["CVE-2024-5"]),
            format="json",
        )
        # Mass endpoint returns 201 with empty results (no authorized engagements)
        self.assertEqual(result.status_code, 201)
        self.assertEqual(len(result.json()), 0)

    # --- enable_full_risk_acceptance=False blocks risk acceptance ---

    def test_engagement_blocked_when_full_risk_acceptance_disabled(self):
        client = self._client_for(self.writer_token)
        result = client.post(
            reverse("engagement-accept-risks", kwargs={"pk": self.engagement_disabled.id}),
            data=self._accepted_risks(["CVE-2024-100"]),
            format="json",
        )
        self.assertEqual(result.status_code, 403)

    def test_test_blocked_when_full_risk_acceptance_disabled(self):
        client = self._client_for(self.writer_token)
        result = client.post(
            reverse("test-accept-risks", kwargs={"pk": self.test_disabled.id}),
            data=self._accepted_risks(["CVE-2024-101"]),
            format="json",
        )
        self.assertEqual(result.status_code, 403)

    def test_mass_endpoint_skips_disabled_products(self):
        client = self._client_for(self.writer_token)
        # Use a CVE that exists only on the disabled product
        result = client.post(
            reverse("finding-accept-risks"),
            data=self._accepted_risks(["CVE-2024-102"]),
            format="json",
        )
        self.assertEqual(result.status_code, 201)
        # No risk acceptances created because the matching engagement's product has it disabled
        self.assertEqual(len(result.json()), 0)
        # Findings on disabled product remain unaccepted
        self.assertEqual(self.engagement_disabled.unaccepted_open_findings.count(), 5)


class TestBulkRiskAcceptanceSideEffects(APITestCase):

    """accept_risks gives the findings what every other way of accepting risk gives them, in a bounded number of queries."""

    @classmethod
    def setUpTestData(cls):
        cls.user = User.objects.create(username="side_effects", first_name="Side", last_name="Effects", is_staff=True)
        cls.token = Token.objects.create(user=cls.user)
        cls.product_type = Product_Type.objects.create(name="Side Effects Type")
        Product_Type_Member.objects.create(product_type=cls.product_type, user=cls.user, role=Role.objects.get(id=Roles.Owner))
        cls.product = Product.objects.create(prod_type=cls.product_type, name="Side Effects", description="Test product")
        cls.engagement = Engagement.objects.create(product=cls.product, target_start=datetime.datetime(2000, 1, 1, tzinfo=datetime.UTC),
                                                   target_end=datetime.datetime(2000, 2, 1, tzinfo=datetime.UTC))
        cls.test_type = Test_Type.objects.create(name="Side Effects Mock Scan", static_tool=True)

    def setUp(self) -> None:
        self.client = APIClient()
        self.client.credentials(HTTP_AUTHORIZATION="Token " + self.token.key)

    def _test_with_findings(self, count: int, cve: str = "CVE-2030-1") -> tuple[Test, list[Finding]]:
        test = Test.objects.create(engagement=self.engagement, test_type=self.test_type,
                                   target_start=datetime.datetime(2000, 1, 1, tzinfo=datetime.UTC),
                                   target_end=datetime.datetime(2000, 2, 1, tzinfo=datetime.UTC))
        findings = []
        for i in range(count):
            finding = Finding.objects.create(test=test, title=f"Side effects {cve} {i}", cve=cve, severity="High",
                                             verified=True, active=True, description="x", reporter=self.user,
                                             numerical_severity="S1", static_finding=True, dynamic_finding=False)
            save_vulnerability_ids(finding, [cve])
            findings.append(finding)
        return test, findings

    def _accept(self, test: Test, cve: str = "CVE-2030-1"):
        response = self.client.post(
            reverse("test-accept-risks", kwargs={"pk": test.id}),
            data=[{"vulnerability_id": cve, "justification": "Side effects", "accepted_by": "Tester"}],
            format="json",
        )
        self.assertEqual(response.status_code, 201, response.content[:1000])
        return response

    def test_accept_risks_adds_the_note_and_links_the_engagement(self):
        test, findings = self._test_with_findings(2)
        response = self._accept(test)
        self.assertEqual(len(response.json()), 1)
        risk_acceptance = self.engagement.risk_acceptance.get(id=response.json()[0]["id"])
        for finding in findings:
            finding.refresh_from_db()
            self.assertTrue(finding.risk_accepted)
            self.assertFalse(finding.active)
            notes = list(finding.notes.all())
            self.assertEqual(len(notes), 1)
            self.assertEqual(notes[0].author, self.user)
            self.assertIn("added this finding to the risk acceptance", notes[0].entry)
            self.assertIn(risk_acceptance.name, notes[0].entry)
            self.assertIn(f"/engagement/{self.engagement.id}/risk_acceptance/{risk_acceptance.id}", notes[0].entry)

    def test_accept_risks_runs_the_status_bookkeeping(self):
        test, findings = self._test_with_findings(2)
        old = datetime.datetime(2001, 1, 1, tzinfo=datetime.UTC)
        Finding.objects.filter(id__in=[f.id for f in findings]).update(last_status_update=old)
        self._accept(test)
        for finding in findings:
            finding.refresh_from_db()
            self.assertGreater(finding.last_status_update, old)

    @skip_unless_v2
    def test_accept_risks_marks_endpoint_statuses(self):
        test, findings = self._test_with_findings(2)
        endpoint = Endpoint.objects.create(product=self.product, protocol="https", host="side-effects.example.com")
        statuses = [Endpoint_Status.objects.create(finding=finding, endpoint=endpoint) for finding in findings]
        self._accept(test)
        for status in statuses:
            status.refresh_from_db()
            self.assertTrue(status.mitigated)
            self.assertTrue(status.risk_accepted)

    def test_accept_risks_pushes_findings_with_a_jira_issue(self):
        test, findings = self._test_with_findings(3)
        JIRA_Issue.objects.create(finding=findings[0], jira_id="10001", jira_key="SIDE-1")
        with (
            patch("dojo.jira.services.is_jira_enabled", return_value=True),
            patch("dojo.jira.services.is_push_all_issues", return_value=True),
            patch("dojo.jira.services.is_keep_in_sync", return_value=False),
            patch("dojo.jira.services.push") as push,
            self.captureOnCommitCallbacks(execute=True),
        ):
            self._accept(test)
        self.assertEqual([call.args[0].id for call in push.call_args_list], [findings[0].id])

    def test_accept_risks_posts_the_jira_comment(self):
        test, findings = self._test_with_findings(2)
        with (
            patch("dojo.risk_acceptance.helper.post_jira_comments") as post_jira_comments,
            self.captureOnCommitCallbacks(execute=True),
        ):
            self._accept(test)
        post_jira_comments.assert_called_once()
        self.assertEqual({f.id for f in post_jira_comments.call_args.args[1]}, {f.id for f in findings})

    def _accept_cost(self, count: int) -> int:
        test, _ = self._test_with_findings(count)
        with CaptureQueriesContext(connection) as ctx:
            self._accept(test)
        return len(ctx.captured_queries)

    def test_accept_risks_query_count_does_not_grow_with_findings(self):
        self._accept_cost(1)  # warm-up: fills ContentType and other first-request caches
        cost_small = self._accept_cost(2)
        cost_large = self._accept_cost(10)
        # Allow a small constant (a cache warming differently), never a per-finding cost.
        self.assertLessEqual(
            cost_large - cost_small,
            3,
            msg=f"accepting 2 findings took {cost_small} queries, accepting 10 took {cost_large}",
        )

    def test_accepted_comment_for_an_acceptance_that_never_expires(self):
        # accept_risks can create one with no expiration date (an explicit null); its comment must still build.
        risk_acceptance = Risk_Acceptance.objects.create(name="Never expires", owner=self.user, expiration_date=None)
        self.engagement.risk_acceptance.add(risk_acceptance)
        text = ra_helper.accepted_message_creator(risk_acceptance)
        self.assertIn("Never expires", text)
        self.assertNotIn("expires on", text)
