import copy
import datetime
import logging
import re
from unittest.mock import patch

from dateutil.relativedelta import relativedelta
from django.conf import settings
from django.db import connection
from django.db.models import Q
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone

# from unittest.mock import patch
from django.utils.datastructures import MultiValueDict
from django.utils.http import urlencode

# from unittest import skip
import dojo.risk_acceptance.helper as ra_helper
from dojo.models import Endpoint, Endpoint_Status, Engagement, Finding, Risk_Acceptance, System_Settings
from dojo.utils import get_system_setting
from unittests.dojo_test_case import DojoTestCase, versioned_fixtures

logger = logging.getLogger(__name__)


@versioned_fixtures
class RiskAcceptanceTestUI(DojoTestCase):
    fixtures = ["dojo_testdata.json"]

    data_risk_accceptance = {
        "name": "Accept: Unit test",
        "accepted_findings": [72808],
        "recommendation": "A",
        "recommendation_details": "recommendation 1",
        "decision": "A",
        "decision_details": "it has been decided!",
        "accepted_by": "pointy haired boss",
        # 'path: (binary)
        "owner": 1,
        "expiration_date": "2021-07-15",
        "reactivate_expired": True,
    }

    data_remove_finding_from_ra = {
        "remove_finding": "Remove",
        "remove_finding_id": 666,
    }

    def __init__(self, *args, **kwargs):
        DojoTestCase.__init__(self, *args, **kwargs)

    def setUp(self):
        self.system_settings(enable_jira=True)
        self.client.force_login(self.get_test_admin())

    def add_risk_acceptance(self, eid, data_risk_accceptance, fid=None):

        args = (eid, fid) if fid else (eid,)

        response = self.client.post(reverse("add_risk_acceptance", args=args), data_risk_accceptance)
        self.assertEqual(302, response.status_code, response.content[:1000])
        return response

    def assert_all_active_not_risk_accepted(self, findings):
        if not all(finding.active for finding in findings):
            return False

        return bool(not any(finding.risk_accepted for finding in findings))

    def assert_all_inactive_risk_accepted(self, findings):
        if any(finding.active for finding in findings):
            return False

        return bool(all(finding.risk_accepted for finding in findings))

    def test_add_risk_acceptance_single_findings_accepted(self):
        ra_data = copy.copy(self.data_risk_accceptance)
        ra_data["accepted_findings"] = [2]
        ra_data["return_url"] = reverse("view_finding", args=(2, ))
        response = self.add_risk_acceptance(1, ra_data, 2)
        self.assertEqual("/finding/2", response.url)
        ra = Risk_Acceptance.objects.last()
        self.assert_all_active_not_risk_accepted(ra.accepted_findings.all())

    def test_add_risk_acceptance_multiple_findings_accepted(self):
        ra_data = copy.copy(self.data_risk_accceptance)
        # Two findings the acceptance holds. Finding 3 would be a member it never accepts (a duplicate), which an
        # expiry leaves inactive: see the unaccepted duplicate tests below.
        ra_data["accepted_findings"] = [2, 7]
        response = self.add_risk_acceptance(1, ra_data)
        self.assertEqual("/engagement/1", response.url)
        ra = Risk_Acceptance.objects.last()
        self.assert_all_active_not_risk_accepted(ra.accepted_findings.all())

    def test_add_findings_to_risk_acceptance_findings_accepted(self):
        # create risk acceptance first
        self.test_add_risk_acceptance_multiple_findings_accepted()
        ra = Risk_Acceptance.objects.last()

        data_add_findings_to_ra = {
            "add_findings": "Add Selected Findings",
            "accepted_findings": [4, 5],
        }

        response = self.client.post(reverse("view_risk_acceptance", args=(1, ra.id)),
                    urlencode(MultiValueDict(data_add_findings_to_ra), doseq=True),
                    content_type="application/x-www-form-urlencoded")

        self.assertEqual(302, response.status_code, response.content[:1000])
        self.assert_all_inactive_risk_accepted(Finding.objects.filter(id__in=[2, 3, 4, 5]))

    def test_add_risk_acceptance_only_covers_the_engagements_findings(self):
        # finding 22 belongs to engagement 3 of the same product
        ra_data = copy.copy(self.data_risk_accceptance)
        ra_data["accepted_findings"] = [2, 22]
        response = self.client.post(reverse("add_risk_acceptance", args=(1,)), ra_data)
        self.assertEqual(200, response.status_code)
        self.assertIn("accepted_findings", response.context["form"].errors)
        self.assertFalse(Risk_Acceptance.objects.filter(name=ra_data["name"]).exists())
        self.assertTrue(self.assert_all_active_not_risk_accepted(Finding.objects.filter(id__in=[2, 22])))

    def test_add_risk_acceptance_form_only_suggests_the_engagements_findings(self):
        own = self.client.get(reverse("add_risk_acceptance", args=(1, 2)))
        self.assertEqual(200, own.status_code)
        self.assertEqual(f"Accept: {Finding.objects.get(id=2).title}", own.context["form"].initial["name"])

        other = self.client.get(reverse("add_risk_acceptance", args=(1, 22)))
        self.assertEqual(404, other.status_code)
        self.assertNotContains(other, Finding.objects.get(id=22).title, status_code=404)

    def test_add_findings_to_risk_acceptance_only_covers_the_engagements_findings(self):
        self.test_add_risk_acceptance_multiple_findings_accepted()
        ra = Risk_Acceptance.objects.last()

        data_add_findings_to_ra = {
            "add_findings": "Add Selected Findings",
            "accepted_findings": [4, 22],
        }
        response = self.client.post(reverse("view_risk_acceptance", args=(1, ra.id)),
                    urlencode(MultiValueDict(data_add_findings_to_ra), doseq=True),
                    content_type="application/x-www-form-urlencoded")

        self.assertEqual(200, response.status_code, response.content[:1000])
        self.assertNotIn(22, ra.accepted_findings.values_list("id", flat=True))
        self.assertTrue(self.assert_all_active_not_risk_accepted(Finding.objects.filter(id=22)))

    def test_remove_findings_from_risk_acceptance_findings_active(self):
        # create risk acceptance first
        self.test_add_risk_acceptance_multiple_findings_accepted()

        data = copy.copy(self.data_remove_finding_from_ra)
        data["remove_finding_id"] = 2
        ra = Risk_Acceptance.objects.last()
        response = self.client.post(reverse("edit_risk_acceptance", args=(1, ra.id)), data)
        self.assertEqual(302, response.status_code, response.content[:1000])
        self.assert_all_active_not_risk_accepted(Finding.objects.filter(id=2))
        self.assert_all_inactive_risk_accepted(Finding.objects.filter(id=7))

    def test_remove_risk_acceptance_findings_active(self):
        self.test_add_risk_acceptance_multiple_findings_accepted()
        ra = Risk_Acceptance.objects.last()

        findings = ra.accepted_findings.all()

        data = {"id": ra.id}

        self.client.post(reverse("delete_risk_acceptance", args=(1, ra.id)), data)

        self.assert_all_active_not_risk_accepted(findings)
        self.assert_all_active_not_risk_accepted(Finding.objects.filter(test__engagement=1))

    def test_expire_risk_acceptance_findings_active(self):
        self.test_add_risk_acceptance_multiple_findings_accepted()
        ra = Risk_Acceptance.objects.last()
        # ra.reactivate_expired = True # default True
        # ra.save()

        findings = ra.accepted_findings.all()

        data = {"id": ra.id}

        self.client.post(reverse("expire_risk_acceptance", args=(1, ra.id)), data)

        ra.refresh_from_db()
        self.assert_all_active_not_risk_accepted(findings)
        self.assertEqual(ra.expiration_date.date(), timezone.now().date())
        self.assertEqual(ra.expiration_date_handled.date(), timezone.now().date())
        self.assertIsNone(ra.expiration_date_warned)

        self.assert_all_active_not_risk_accepted(Finding.objects.filter(test__engagement=1))
        # findings remain in (expired) risk acceptance
        self.assertTrue(all(finding in ra.accepted_findings.all() for finding in findings))

    def test_expire_risk_acceptance_findings_not_active(self):
        self.test_add_risk_acceptance_multiple_findings_accepted()
        ra = Risk_Acceptance.objects.last()
        ra.reactivate_expired = False
        ra.save()

        findings = ra.accepted_findings.all()

        data = {"id": ra.id}

        self.client.post(reverse("expire_risk_acceptance", args=(1, ra.id)), data)

        ra.refresh_from_db()
        # no reactivation on expiry
        self.assert_all_inactive_risk_accepted(findings)
        self.assertEqual(ra.expiration_date.date(), timezone.now().date())
        self.assertEqual(ra.expiration_date_handled.date(), timezone.now().date())
        self.assertIsNone(ra.expiration_date_warned)

        self.assert_all_active_not_risk_accepted(Finding.objects.filter(test__engagement=1).filter(~Q(id=2)))
        # findings remain in (expired) risk acceptance
        self.assertTrue(all(finding in ra.accepted_findings.all() for finding in findings))

    def test_expire_risk_acceptance_sla_not_reset(self):
        self.test_add_risk_acceptance_multiple_findings_accepted()
        ra = Risk_Acceptance.objects.last()
        # ra.restart_sla_expired = False # default is False
        # ra.save()

        findings = ra.accepted_findings.all()

        data = {"id": ra.id}

        self.client.post(reverse("expire_risk_acceptance", args=(1, ra.id)), data)

        ra.refresh_from_db()

        self.assertTrue(all(finding.sla_start_date != timezone.now().date() for finding in findings))

    def test_expire_risk_acceptance_sla_reset(self):
        self.test_add_risk_acceptance_multiple_findings_accepted()
        ra = Risk_Acceptance.objects.last()
        ra.restart_sla_expired = True
        ra.save()

        findings = ra.accepted_findings.all()

        data = {"id": ra.id}

        self.client.post(reverse("expire_risk_acceptance", args=(1, ra.id)), data)

        ra.refresh_from_db()

        self.assertTrue(all(finding.sla_start_date == timezone.now().date() for finding in findings))

    def test_expire_risk_acceptance_verified_not_restored_by_default(self):
        # Behavioral guard: without restore_verified_expired, reactivating a finding on expiry
        # must NOT touch its Verified flag. It reactivates but keeps whatever Verified it had.
        self.test_add_risk_acceptance_multiple_findings_accepted()
        ra = Risk_Acceptance.objects.last()
        # restore_verified_expired defaults to False; do not enable it.
        finding_ids = list(ra.accepted_findings.values_list("id", flat=True))
        Finding.objects.filter(id__in=finding_ids).update(verified=False)

        self.client.post(reverse("expire_risk_acceptance", args=(1, ra.id)), {"id": ra.id})

        reactivated = Finding.objects.filter(id__in=finding_ids)
        self.assert_all_active_not_risk_accepted(reactivated)
        self.assertTrue(
            all(not finding.verified for finding in reactivated),
            "Verified must stay unchanged on expiry when restore_verified_expired is off",
        )

    def test_expire_risk_acceptance_restores_verified_when_enabled(self):
        # Behavioral guard: with restore_verified_expired on, findings that reactivate on expiry
        # come back Active AND Verified (the "Active, Verified" state some metrics rely on).
        self.test_add_risk_acceptance_multiple_findings_accepted()
        ra = Risk_Acceptance.objects.last()
        ra.restore_verified_expired = True
        ra.save()
        finding_ids = list(ra.accepted_findings.values_list("id", flat=True))
        Finding.objects.filter(id__in=finding_ids).update(verified=False)

        self.client.post(reverse("expire_risk_acceptance", args=(1, ra.id)), {"id": ra.id})

        reactivated = Finding.objects.filter(id__in=finding_ids)
        self.assert_all_active_not_risk_accepted(reactivated)
        self.assertTrue(
            all(finding.verified for finding in reactivated),
            "restore_verified_expired must mark reactivated findings Verified",
        )

    def test_reinstate_risk_acceptance_findings_accepted(self):
        # first create an expired risk acceptance
        self.test_expire_risk_acceptance_findings_active()
        ra = Risk_Acceptance.objects.last()

        findings = ra.accepted_findings.all()

        data = {"id": ra.id}

        self.client.post(reverse("reinstate_risk_acceptance", args=(1, ra.id)), data)

        ra.refresh_from_db()
        expiration_delta_days = get_system_setting("risk_acceptance_form_default_days", 90)
        risk_acceptance_expiration_date = timezone.now() + relativedelta(days=expiration_delta_days)

        self.assertEqual(ra.expiration_date.date(), risk_acceptance_expiration_date.date())
        self.assertIsNone(ra.expiration_date_handled)
        self.assertIsNone(ra.expiration_date_warned)
        self.assert_all_inactive_risk_accepted(findings)
        self.assert_all_active_not_risk_accepted(Finding.objects.filter(test__engagement=1).filter(~Q(id=2)))
        # findings remain in (expired) risk acceptance
        self.assertTrue(all(finding in ra.accepted_findings.all() for finding in findings))

    def test_reinstate_risk_acceptance_keeps_requested_expiration_date(self):
        """Extending an expired risk acceptance to a specific future date keeps that date."""
        self.test_expire_risk_acceptance_findings_active()
        ra = Risk_Acceptance.objects.last()
        findings = ra.accepted_findings.all()

        # The edit form and the API serializer both save the new date before calling reinstate,
        # so reinstate sees the requested date on the instance and the previous one as argument.
        old_expiration_date = ra.expiration_date
        requested_expiration_date = timezone.now() + relativedelta(days=30)
        ra.expiration_date = requested_expiration_date
        ra.save()

        ra_helper.reinstate(ra, old_expiration_date)

        ra.refresh_from_db()
        self.assertEqual(ra.expiration_date.date(), requested_expiration_date.date())
        # and it is genuinely reinstated, not merely re-dated
        self.assertIsNone(ra.expiration_date_handled)
        self.assertIsNone(ra.expiration_date_warned)
        self.assertTrue(self.assert_all_inactive_risk_accepted(findings))

    def test_reinstate_risk_acceptance_defaults_when_no_date_requested(self):
        """The Reinstate action edits no date, so the configured window applies."""
        self.test_expire_risk_acceptance_findings_active()
        ra = Risk_Acceptance.objects.last()

        # what reinstate_risk_acceptance() passes: the date the risk acceptance already carries
        ra_helper.reinstate(ra, ra.expiration_date)

        ra.refresh_from_db()
        expected = timezone.now() + relativedelta(days=ra_helper.expiration_days())
        self.assertEqual(ra.expiration_date.date(), expected.date())

    def test_reinstate_risk_acceptance_honors_a_past_date_the_caller_chose(self):
        """
        Any date the caller supplied is kept, including one in the past.

        The fallback exists for the Reinstate action, which supplies no date at all. A past
        date is still a deliberate choice, so it is stored as-is and the next expiration run
        simply lapses the risk acceptance again - the alternative would be silently
        overriding the user's input, which is the behaviour this whole path removed.
        """
        self.test_expire_risk_acceptance_findings_active()
        ra = Risk_Acceptance.objects.last()

        old_expiration_date = ra.expiration_date
        requested_expiration_date = timezone.now() - relativedelta(days=3)
        ra.expiration_date = requested_expiration_date
        ra.save()

        ra_helper.reinstate(ra, old_expiration_date)

        ra.refresh_from_db()
        self.assertEqual(ra.expiration_date.date(), requested_expiration_date.date())

    def test_reinstate_leaves_out_a_finding_accepted_in_another_risk_acceptance(self):
        """
        A finding accepted again elsewhere after the expiry stays where it is now accepted.

        Reinstating used to keep it in both risk acceptances. Expiring or deleting either one later
        then cleared the finding's single risk_accepted flag while the other still listed it.
        """
        self.test_expire_risk_acceptance_findings_active()
        expired = Risk_Acceptance.objects.last()
        moved, *kept = list(expired.accepted_findings.order_by("id"))
        other = Risk_Acceptance.objects.create(name="Accepted elsewhere", owner=self.get_test_admin())
        ra_helper.add_findings_to_risk_acceptance(self.get_test_admin(), other, [moved])

        ra_helper.reinstate(expired, expired.expiration_date)

        expired.refresh_from_db()
        moved.refresh_from_db()
        self.assertNotIn(moved, expired.accepted_findings.all(), "the moved finding stays out of the reinstated acceptance")
        self.assertIn(moved, other.accepted_findings.all())
        self.assertTrue(moved.risk_accepted, "the other acceptance still holds the finding")
        self.assertFalse(moved.active)
        self.assertEqual(sorted(f.id for f in kept), sorted(expired.accepted_findings.values_list("id", flat=True)))
        self.assert_all_inactive_risk_accepted(expired.accepted_findings.all())

    def test_reinstate_leaves_out_a_finding_simply_risk_accepted_since(self):
        self.test_expire_risk_acceptance_findings_active()
        expired = Risk_Acceptance.objects.last()
        moved = expired.accepted_findings.order_by("id").first()
        product = moved.test.engagement.product
        product.enable_simple_risk_acceptance = True
        product.save()
        ra_helper.simple_risk_accept(self.get_test_admin(), moved)

        ra_helper.reinstate(expired, expired.expiration_date)

        moved.refresh_from_db()
        self.assertNotIn(moved, expired.accepted_findings.all())
        self.assertTrue(moved.risk_accepted, "the simple risk acceptance still holds the finding")

    def test_reinstate_keeps_members_an_acceptance_did_not_reactivate(self):
        """Without reactivate_expired the members stay risk accepted by this acceptance, so none is left out."""
        self.test_expire_risk_acceptance_findings_not_active()
        expired = Risk_Acceptance.objects.last()
        members = sorted(expired.accepted_findings.values_list("id", flat=True))

        ra_helper.reinstate(expired, expired.expiration_date)

        self.assertEqual(members, sorted(expired.accepted_findings.values_list("id", flat=True)))
        self.assert_all_inactive_risk_accepted(expired.accepted_findings.all())

    # Regression: reinstating kept a member closed since the expiry, so the next expiry reopened it.
    def _close_a_member_reinstate_and_expire_again(self, closed_fields, *, reinstate_through_view=False):
        self.test_expire_risk_acceptance_findings_active()
        expired = Risk_Acceptance.objects.last()
        closed, *still_open = list(expired.accepted_findings.order_by("id"))
        self.assertTrue(still_open, "the control needs a member that stays open")
        for field, value in closed_fields.items():
            setattr(closed, field, value)
        closed.active = False
        closed.save(dedupe_option=False)

        if reinstate_through_view:
            self.client.post(reverse("reinstate_risk_acceptance", args=(1, expired.id)), {"id": expired.id})
        else:
            ra_helper.reinstate(expired, expired.expiration_date)

        expired.refresh_from_db()
        closed.refresh_from_db()
        members = set(expired.accepted_findings.values_list("id", flat=True))
        self.assertNotIn(closed.id, members, f"the closed member stays out of the reinstated acceptance, members={members}")
        self.assertEqual({f.id for f in still_open}, members, "the open members are reinstated")
        for finding in Finding.objects.filter(id__in=members):
            self.assertFalse(finding.active, msg=f"finding {finding.id} active={finding.active}")
            self.assertTrue(finding.risk_accepted, msg=f"finding {finding.id} risk_accepted={finding.risk_accepted}")
        self.assertFalse(closed.active, msg=f"reinstating leaves the closed finding closed, active={closed.active}")
        self.assertFalse(closed.risk_accepted, msg=f"risk_accepted={closed.risk_accepted}")

        ra_helper.expire_now(expired)

        closed.refresh_from_db()
        self.assertFalse(closed.active, msg=f"the next expiry must not reopen it, active={closed.active}")
        for field, value in closed_fields.items():
            self.assertEqual(getattr(closed, field), value, msg=f"{field}={getattr(closed, field)} after the next expiry")
        return closed

    def test_reinstate_leaves_out_a_member_mitigated_since_the_expiry(self):
        closed = self._close_a_member_reinstate_and_expire_again(
            {"is_mitigated": True, "mitigated": timezone.now()},
        )
        self.assertIsNotNone(closed.mitigated, "the next expiry must not clear the mitigation")

    def test_reinstate_leaves_out_a_member_marked_false_positive_since_the_expiry(self):
        self._close_a_member_reinstate_and_expire_again({"false_p": True})

    def test_reinstate_leaves_out_a_member_marked_out_of_scope_since_the_expiry(self):
        self._close_a_member_reinstate_and_expire_again({"out_of_scope": True})

    def test_reinstate_leaves_out_a_member_marked_duplicate_since_the_expiry(self):
        self._close_a_member_reinstate_and_expire_again({"duplicate": True})

    def test_reinstate_action_leaves_out_a_member_closed_since_the_expiry(self):
        self._close_a_member_reinstate_and_expire_again(
            {"is_mitigated": True, "mitigated": timezone.now()}, reinstate_through_view=True,
        )

    # Regression: taking a member out of an expired acceptance (removing it, or deleting the acceptance) set it
    # active again even when it was closed since the expiry, and its save cleared the close.
    def _accepted(self, name="Accept: closed members"):
        """An acceptance on engagement 1 accepting two of its open findings, written through the helpers, not the views."""
        first = Finding.objects.get(id=2)
        second = Finding.objects.create(
            title="Second open member", test=first.test, severity="High", reporter=self.get_test_admin(), active=True,
        )
        findings = [first, second]
        risk_acceptance = Risk_Acceptance.objects.create(name=name, owner=self.get_test_admin(), reactivate_expired=True)
        Engagement.objects.get(id=1).risk_acceptance.add(risk_acceptance)
        ra_helper.add_findings_to_risk_acceptance(self.get_test_admin(), risk_acceptance, findings)
        return risk_acceptance

    def _close_a_member_since_the_expiry(self, closed_fields):
        expired = self._accepted()
        ra_helper.expire_now(expired)
        closed, *still_open = list(expired.accepted_findings.order_by("id"))
        self.assertTrue(still_open, "the control needs a member that stays open")
        for field, value in closed_fields.items():
            setattr(closed, field, value)
        closed.active = False
        closed.save(dedupe_option=False)
        status = self._endpoint_status(closed, "closed-member.example.com", mitigated=True)
        closed.refresh_from_db()
        before = {field: getattr(closed, field) for field in (*closed_fields, "mitigated", "mitigated_by_id")}
        return expired, closed, still_open, status, before

    def _endpoint_status(self, finding, host, **flags):
        """An endpoint status on the finding, or None with V3 locations on: endpoints do not exist there."""
        if settings.V3_FEATURE_LOCATIONS:
            return None
        endpoint = Endpoint.objects.create(host=host, product=finding.test.engagement.product)
        return Endpoint_Status.objects.create(endpoint=endpoint, finding=finding, **flags)

    def _assert_still_closed(self, closed, status, before):
        closed.refresh_from_db()
        self.assertFalse(closed.active, msg=f"the closed member was reopened, active={closed.active}")
        self.assertFalse(closed.risk_accepted, msg=f"risk_accepted={closed.risk_accepted}")
        for field, value in before.items():
            self.assertEqual(value, getattr(closed, field), msg=f"{field}={getattr(closed, field)}, was {value}")
        if status is None:
            return
        status.refresh_from_db()
        self.assertTrue(status.mitigated, msg=f"its endpoint status was unmitigated, mitigated={status.mitigated}")
        self.assertFalse(status.risk_accepted, msg=f"endpoint status risk_accepted={status.risk_accepted}")

    def _remove_a_closed_member(self, closed_fields):
        expired, closed, still_open, status, before = self._close_a_member_since_the_expiry(closed_fields)

        ra_helper.remove_finding_from_risk_acceptance(self.get_test_admin(), expired, closed)

        members = set(expired.accepted_findings.values_list("id", flat=True))
        self.assertEqual({f.id for f in still_open}, members, "only the removed member leaves")
        self._assert_still_closed(closed, status, before)
        self.assertTrue(closed.notes.filter(entry__contains="removed this finding from the risk acceptance").exists())

    def _delete_with_a_closed_member(self, closed_fields):
        expired, closed, still_open, status, before = self._close_a_member_since_the_expiry(closed_fields)

        ra_helper.delete(expired.engagement, expired)

        self.assertFalse(Risk_Acceptance.objects.filter(id=expired.id).exists())
        self._assert_still_closed(closed, status, before)
        for finding in Finding.objects.filter(id__in=[f.id for f in still_open]):
            self.assertTrue(finding.active, msg=f"open member {finding.id} active={finding.active}")
            self.assertFalse(finding.risk_accepted, msg=f"open member {finding.id} risk_accepted={finding.risk_accepted}")

    def test_remove_keeps_a_member_mitigated_since_the_expiry_closed(self):
        self._remove_a_closed_member({"is_mitigated": True, "mitigated": timezone.now()})

    def test_remove_keeps_a_member_marked_false_positive_since_the_expiry_closed(self):
        self._remove_a_closed_member({"false_p": True})

    def test_remove_keeps_a_member_marked_out_of_scope_since_the_expiry_closed(self):
        self._remove_a_closed_member({"out_of_scope": True})

    def test_delete_keeps_a_member_mitigated_since_the_expiry_closed(self):
        self._delete_with_a_closed_member({"is_mitigated": True, "mitigated": timezone.now()})

    def test_delete_keeps_a_member_marked_false_positive_since_the_expiry_closed(self):
        self._delete_with_a_closed_member({"false_p": True})

    def test_delete_keeps_a_member_marked_out_of_scope_since_the_expiry_closed(self):
        self._delete_with_a_closed_member({"out_of_scope": True})

    def test_remove_still_reopens_a_member_the_acceptance_holds(self):
        """The control: a member that is inactive only because it is risk accepted comes back active."""
        ra = self._accepted()
        member = ra.accepted_findings.order_by("id").first()
        self.assertTrue(member.risk_accepted, "the control needs a member the acceptance holds")
        status = self._endpoint_status(member, "accepted-member.example.com", mitigated=True, risk_accepted=True)

        ra_helper.remove_finding_from_risk_acceptance(self.get_test_admin(), ra, member)

        member.refresh_from_db()
        self.assertTrue(member.active)
        self.assertFalse(member.risk_accepted)
        if status is None:
            return
        status.refresh_from_db()
        self.assertFalse(status.mitigated)
        self.assertFalse(status.risk_accepted)

    # Regression: a finding closed while it was risk accepted, before the expiry, came back active when its acceptance
    # expired, and its save cleared the close. Bulk Edit and an API PATCH both close one without taking it out.
    @patch("dojo.risk_acceptance.helper.push_to_jira_after_commit")
    @patch("dojo.risk_acceptance.helper.create_notification")
    def _expire_with_a_member_closed_while_accepted(self, closed_fields, notify, push):
        risk_acceptance = self._accepted(name="Accept: closed before the expiry")
        # What an expiry can also do to the findings it gives back. None of it applies to a closed one.
        risk_acceptance.restore_verified_expired = True
        risk_acceptance.restart_sla_expired = True
        risk_acceptance.save()
        closed, held = risk_acceptance.accepted_findings.order_by("id")
        for field, value in closed_fields.items():
            setattr(closed, field, value)
        closed.verified = False
        closed.sla_start_date = timezone.now().date() - datetime.timedelta(days=30)
        closed.save(dedupe_option=False)
        status = self._endpoint_status(closed, "closed-while-accepted.example.com", mitigated=True, risk_accepted=True)
        closed.refresh_from_db()
        self.assertEqual((False, True), (closed.active, closed.risk_accepted), "closed while still risk accepted")
        kept = (*closed_fields, "mitigated", "mitigated_by_id", "verified", "sla_start_date")
        before = {field: getattr(closed, field) for field in kept}
        push.reset_mock()

        ra_helper.expire_now(risk_acceptance)

        self._assert_still_closed(closed, status, before)
        self._assert_reopened([held])
        self.assertEqual(
            {closed.id, held.id}, set(risk_acceptance.accepted_findings.values_list("id", flat=True)),
            "an expiry keeps every member listed",
        )
        self.assertEqual([held], notify.call_args.kwargs["reactivated_findings"])
        self.assertEqual([held], [call.args[0] for call in push.call_args_list])

    def test_expire_keeps_a_member_mitigated_while_accepted_closed(self):
        self._expire_with_a_member_closed_while_accepted({"is_mitigated": True, "mitigated": timezone.now()})

    def test_expire_keeps_a_member_marked_false_positive_while_accepted_closed(self):
        self._expire_with_a_member_closed_while_accepted({"false_p": True})

    def test_expire_keeps_a_member_marked_out_of_scope_while_accepted_closed(self):
        self._expire_with_a_member_closed_while_accepted({"out_of_scope": True})

    def test_expire_reopens_a_member_with_only_a_leftover_mitigated_date(self):
        """The control: an open finding can carry an old mitigated date, and that does not make it closed."""
        risk_acceptance = self._accepted(name="Accept: leftover mitigated date")
        leftover, held = risk_acceptance.accepted_findings.order_by("id")
        Finding.objects.filter(id=leftover.id).update(mitigated=timezone.now(), is_mitigated=False)

        ra_helper.expire_now(risk_acceptance)

        self._assert_reopened([leftover, held])

    def test_expiration_job_keeps_a_member_mitigated_through_bulk_edit_closed(self):
        risk_acceptance = self._accepted(name="Accept: closed through bulk edit")
        risk_acceptance.expiration_date = timezone.now() - datetime.timedelta(days=1)
        risk_acceptance.save()
        closed, held = risk_acceptance.accepted_findings.order_by("id")
        response = self.client.post(reverse("finding_bulk_update_all"), {
            "finding_to_update": [closed.id], "status": "on", "is_mitigated": "on",
        })
        self.assertEqual(302, response.status_code, response.content[:1000])
        closed.refresh_from_db()
        self.assertTrue(closed.is_mitigated, "bulk edit mitigated the member")
        self.assertTrue(risk_acceptance.accepted_findings.filter(id=closed.id).exists(), "it is still a member")
        mitigated = closed.mitigated

        ra_helper.expiration_handler()

        risk_acceptance.refresh_from_db()
        self.assertIsNotNone(risk_acceptance.expiration_date_handled, "the job expired the acceptance")
        closed.refresh_from_db()
        self.assertFalse(closed.active, msg=f"the expiry reopened the mitigated member, active={closed.active}")
        self.assertFalse(closed.risk_accepted, msg=f"risk_accepted={closed.risk_accepted}")
        self.assertTrue(closed.is_mitigated, msg=f"is_mitigated={closed.is_mitigated}")
        self.assertEqual(mitigated, closed.mitigated)
        self._assert_reopened([held])

    # Regression: removing a duplicate the acceptance never accepted, deleting its acceptance, or expiring an
    # acceptance that reactivates its findings set the duplicate active.
    def _with_an_unaccepted_duplicate(self):
        """An acceptance holding two findings, plus a member that is a duplicate it never accepted."""
        risk_acceptance = self._accepted(name="Accept: unaccepted duplicate")
        held = list(risk_acceptance.accepted_findings.order_by("id"))
        original = held[0]
        # As deduplication leaves it: inactive, pointing at the original.
        duplicate = Finding.objects.create(
            title="Unaccepted duplicate", test=original.test, severity="High", reporter=self.get_test_admin(),
            active=False, duplicate=True, duplicate_finding=original,
        )
        # The form and the serializer write the membership before the helper runs, and the helper leaves a duplicate
        # that is not risk accepted as it is.
        risk_acceptance.accepted_findings.add(duplicate)
        ra_helper.add_findings_to_risk_acceptance(self.get_test_admin(), risk_acceptance, [duplicate])
        duplicate.refresh_from_db()
        self.assertEqual((False, False, True), (duplicate.active, duplicate.risk_accepted, duplicate.duplicate))
        status = self._endpoint_status(duplicate, "unaccepted-duplicate.example.com", mitigated=True)
        return risk_acceptance, held, duplicate, status

    def _assert_duplicate_untouched(self, duplicate, status):
        duplicate.refresh_from_db()
        self.assertFalse(duplicate.active, msg=f"the unaccepted duplicate was reactivated, active={duplicate.active}")
        self.assertTrue(duplicate.duplicate, msg=f"duplicate={duplicate.duplicate}")
        self.assertFalse(duplicate.risk_accepted, msg=f"risk_accepted={duplicate.risk_accepted}")
        if status is None:
            return
        status.refresh_from_db()
        self.assertTrue(status.mitigated, msg=f"its endpoint status was unmitigated, mitigated={status.mitigated}")
        self.assertFalse(status.risk_accepted, msg=f"endpoint status risk_accepted={status.risk_accepted}")

    def _assert_reopened(self, findings):
        for finding in Finding.objects.filter(id__in=[f.id for f in findings]):
            self.assertTrue(finding.active, msg=f"held member {finding.id} active={finding.active}")
            self.assertFalse(finding.risk_accepted, msg=f"held member {finding.id} risk_accepted={finding.risk_accepted}")

    def test_remove_keeps_an_unaccepted_duplicate_inactive(self):
        risk_acceptance, held, duplicate, status = self._with_an_unaccepted_duplicate()

        ra_helper.remove_finding_from_risk_acceptance(self.get_test_admin(), risk_acceptance, duplicate)

        self.assertFalse(risk_acceptance.accepted_findings.filter(id=duplicate.id).exists())
        self._assert_duplicate_untouched(duplicate, status)
        self.assertTrue(duplicate.notes.filter(entry__contains="removed this finding from the risk acceptance").exists())
        self.assertEqual({f.id for f in held}, set(risk_acceptance.accepted_findings.values_list("id", flat=True)))

    def test_delete_keeps_an_unaccepted_duplicate_inactive(self):
        risk_acceptance, held, duplicate, status = self._with_an_unaccepted_duplicate()

        ra_helper.delete(risk_acceptance.engagement, risk_acceptance)

        self.assertFalse(Risk_Acceptance.objects.filter(id=risk_acceptance.id).exists())
        self._assert_duplicate_untouched(duplicate, status)
        self._assert_reopened(held)

    @patch("dojo.risk_acceptance.helper.create_notification")
    def test_expire_keeps_an_unaccepted_duplicate_inactive(self, notify):
        risk_acceptance, held, duplicate, status = self._with_an_unaccepted_duplicate()

        ra_helper.expire_now(risk_acceptance)

        self._assert_duplicate_untouched(duplicate, status)
        self._assert_reopened(held)
        self.assertTrue(risk_acceptance.accepted_findings.filter(id=duplicate.id).exists(), "it stays a member")
        reactivated = notify.call_args.kwargs["reactivated_findings"]
        self.assertEqual({f.id for f in held}, {f.id for f in reactivated})

    def test_reinstate_leaves_out_an_unaccepted_duplicate_the_expiry_left_inactive(self):
        """
        Reinstating leaves out a duplicate the acceptance never accepted, as it leaves out a member closed since.

        The expiry left the duplicate inactive, so it is not accepted again: it leaves the acceptance and keeps its
        status, while the held members are accepted again.
        """
        risk_acceptance, held, duplicate, status = self._with_an_unaccepted_duplicate()
        ra_helper.expire_now(risk_acceptance)

        ra_helper.reinstate(risk_acceptance, risk_acceptance.expiration_date)

        members = set(risk_acceptance.accepted_findings.values_list("id", flat=True))
        self.assertEqual({f.id for f in held}, members, f"only the held members are reinstated, members={members}")
        self._assert_duplicate_untouched(duplicate, status)
        for finding in Finding.objects.filter(id__in=members):
            self.assertFalse(finding.active, msg=f"held member {finding.id} active={finding.active}")
            self.assertTrue(finding.risk_accepted, msg=f"held member {finding.id} risk_accepted={finding.risk_accepted}")

    def test_remove_reopens_a_duplicate_the_acceptance_accepted(self):
        """The control: a finding accepted and then marked a duplicate is held by the acceptance, so it comes back."""
        risk_acceptance = self._accepted(name="Accept: accepted duplicate")
        member, original = risk_acceptance.accepted_findings.order_by("-id")[:2]
        Finding.objects.filter(id=member.id).update(duplicate=True, duplicate_finding=original)
        member.refresh_from_db()

        ra_helper.remove_finding_from_risk_acceptance(self.get_test_admin(), risk_acceptance, member)

        self._assert_reopened([member])

    def test_reinstate_locks_the_members_before_deciding_which_to_leave_out(self):
        """
        Reinstate reads its members under a lock, in its own transaction.

        Another write accepting one of them at the same moment then waits for the reinstate (or the
        reinstate for it), so the member is either left out or re-accepted, never both.
        """
        self.test_expire_risk_acceptance_findings_active()
        expired = Risk_Acceptance.objects.last()
        members = set(expired.accepted_findings.values_list("id", flat=True))

        with CaptureQueriesContext(connection) as queries:
            ra_helper.reinstate(expired, expired.expiration_date)

        locked = set()
        for query in queries.captured_queries:
            sql = query["sql"]
            if "FOR UPDATE" in sql and sql.startswith('SELECT "dojo_finding"'):
                for ids in re.findall(r'"dojo_finding"\."id" IN \(([^)]*)\)', sql):
                    locked.update(int(value) for value in ids.split(",") if value.strip())
        self.assertEqual(members, locked)

    @patch("dojo.risk_acceptance.helper.post_jira_comments")
    @patch("dojo.risk_acceptance.helper.jira_services")
    def test_jira_hears_about_an_added_finding_only_after_the_commit(self, jira, comments):
        """
        The push and the comment go out once the acceptance is committed, not from inside its transaction.

        The push task re-reads the finding, so sent earlier it could sync the status from before the
        acceptance; and a caller holding row locks would hold them for every JIRA call.
        """
        self.test_add_risk_acceptance_multiple_findings_accepted()
        ra = Risk_Acceptance.objects.last()
        finding = Finding.objects.filter(active=True, risk_accepted=False, duplicate=False).exclude(
            id__in=ra.accepted_findings.values_list("id", flat=True)).first()
        jira.is_push_all_issues.return_value = True
        jira.push.reset_mock()
        comments.reset_mock()

        with self.captureOnCommitCallbacks(execute=False) as callbacks:
            ra_helper.add_findings_to_risk_acceptance(None, ra, [finding])
            jira.push.assert_not_called()
            comments.assert_not_called()
        for callback in callbacks:
            callback()

        jira.push.assert_called_once_with(finding)
        comments.assert_called_once()

    @patch("dojo.risk_acceptance.helper.post_jira_comments")
    @patch("dojo.risk_acceptance.helper.jira_services")
    def test_jira_hears_about_a_reinstate_only_after_the_commit(self, jira, comments):
        """Reinstating pushes the re-accepted members and comments once the reinstate is committed."""
        self.test_expire_risk_acceptance_findings_active()
        expired = Risk_Acceptance.objects.last()
        jira.is_push_all_issues.return_value = True
        jira.push.reset_mock()
        comments.reset_mock()

        with self.captureOnCommitCallbacks(execute=False) as callbacks:
            ra_helper.reinstate(expired, expired.expiration_date)
            jira.push.assert_not_called()
            comments.assert_not_called()
        for callback in callbacks:
            callback()

        self.assertEqual(jira.push.call_count, expired.accepted_findings.count())
        comments.assert_called_once()

    def test_audit_note_links_to_the_risk_acceptance(self):
        """The note written when a finding is accepted carries a usable link, not empty parens."""
        self.test_add_risk_acceptance_multiple_findings_accepted()
        ra = Risk_Acceptance.objects.last()
        finding = ra.accepted_findings.first()

        entries = [note.entry for note in finding.notes.all()]
        self.assertTrue(entries, "accepting a finding should leave a note")
        self.assertTrue(
            any(f"/engagement/1/risk_acceptance/{ra.id}" in entry for entry in entries),
            f"no note links to the risk acceptance: {entries}",
        )
        self.assertFalse(any("()" in entry for entry in entries), f"empty link in note: {entries}")

    def test_get_view_risk_acceptance_without_an_engagement_link(self):
        """A risk acceptance reachable only through its findings still resolves a URL."""
        self.test_add_risk_acceptance_multiple_findings_accepted()
        ra = Risk_Acceptance.objects.last()
        for engagement in ra.engagement_set.all():
            engagement.risk_acceptance.remove(ra)

        self.assertIn(f"/engagement/1/risk_acceptance/{ra.id}", ra_helper.get_view_risk_acceptance(ra))

    def test_get_view_risk_acceptance_with_nothing_to_link_to(self):
        ra = Risk_Acceptance.objects.create(name="empty", owner=self.get_test_admin())

        self.assertEqual("", ra_helper.get_view_risk_acceptance(ra))

    def test_breadcrumbs_use_the_engagement(self):
        self.test_add_risk_acceptance_multiple_findings_accepted()
        ra = Risk_Acceptance.objects.last()

        crumbs = ra.get_breadcrumbs()

        self.assertEqual(f"/engagement/1/risk_acceptance/{ra.id}", crumbs[-1]["url"])

    def test_breadcrumbs_without_an_engagement(self):
        ra = Risk_Acceptance.objects.create(name="empty", owner=self.get_test_admin())

        self.assertEqual([{"title": str(ra), "url": None}], ra.get_breadcrumbs())

    def test_download_proof_without_a_proof_is_not_found(self):
        self.test_add_risk_acceptance_multiple_findings_accepted()
        ra = Risk_Acceptance.objects.last()
        self.assertFalse(ra.path, "this risk acceptance is expected to have no proof")

        response = self.client.get(reverse("download_risk_acceptance", args=(1, ra.id)))

        self.assertEqual(404, response.status_code)

    def test_expiration_days_falls_back_when_setting_is_cleared(self):
        """The setting is nullable and get_system_setting() passes None straight through."""
        system_settings = System_Settings.objects.get(no_cache=True)
        system_settings.risk_acceptance_form_default_days = None
        system_settings.save()

        self.assertEqual(ra_helper.expiration_days(), ra_helper.DEFAULT_RISK_ACCEPTANCE_EXPIRATION_DAYS)
        # and the derived date is a real datetime rather than an arithmetic error
        self.assertGreater(ra_helper.default_expiration_date(), timezone.now())

    def create_multiple_ras(self):
        ra_data = copy.copy(self.data_risk_accceptance)
        ra_data["accepted_findings"] = [2]
        ra_data["return_url"] = reverse("view_finding", args=(2, ))
        self.add_risk_acceptance(1, ra_data, 2)
        ra1 = Risk_Acceptance.objects.last()

        ra_data = copy.copy(self.data_risk_accceptance)
        ra_data["accepted_findings"] = [7]
        ra_data["return_url"] = reverse("view_finding", args=(7, ))
        self.add_risk_acceptance(1, ra_data, 7)
        ra2 = Risk_Acceptance.objects.last()

        ra_data = copy.copy(self.data_risk_accceptance)
        ra_data["accepted_findings"] = [22]
        ra_data["return_url"] = reverse("view_finding", args=(22, ))
        self.add_risk_acceptance(3, ra_data, 22)
        ra3 = Risk_Acceptance.objects.last()

        return ra1, ra2, ra3

    def test_expiration_handler(self):
        ra1, ra2, ra3 = self.create_multiple_ras()
        system_settings = System_Settings.objects.get(no_cache=True)
        system_settings.risk_acceptance_notify_before_expiration = 10
        system_settings.save()
        heads_up_days = system_settings.risk_acceptance_notify_before_expiration

        # ra1: expire in 9 days -> warn:yes, expire:no
        # ra2: expire in 11 days -> warn:no, expire:no
        # ra3: expire 5 days ago -> warn:no, expire:yes (expiration not handled yet, so expire)
        ra1.expiration_date = datetime.datetime.now(datetime.UTC) + relativedelta(days=heads_up_days - 1)
        ra2.expiration_date = datetime.datetime.now(datetime.UTC) + relativedelta(days=heads_up_days + 1)
        ra3.expiration_date = datetime.datetime.now(datetime.UTC) - relativedelta(days=5)
        ra1.save()
        ra2.save()
        ra3.save()

        to_warn = ra_helper.get_almost_expired_risk_acceptances_to_handle(heads_up_days=heads_up_days)
        to_expire = ra_helper.get_expired_risk_acceptances_to_handle()

        self.assertIn(ra1, to_warn)
        self.assertNotIn(ra2, to_warn)
        self.assertNotIn(ra3, to_warn)

        self.assertNotIn(ra1, to_expire)
        self.assertNotIn(ra2, to_expire)
        self.assertIn(ra3, to_expire)

        # run job
        ra_helper.expiration_handler()

        ra1.refresh_from_db()
        ra2.refresh_from_db()
        ra3.refresh_from_db()

        self.assertIsNotNone(ra1.expiration_date_warned)
        self.assertIsNone(ra2.expiration_date_warned)
        self.assertIsNone(ra3.expiration_date_warned)

        self.assertIsNone(ra1.expiration_date_handled)
        self.assertIsNone(ra2.expiration_date_handled)
        self.assertIsNotNone(ra3.expiration_date_handled)

        to_warn = ra_helper.get_almost_expired_risk_acceptances_to_handle(heads_up_days=heads_up_days)
        to_expire = ra_helper.get_expired_risk_acceptances_to_handle()

        # after handling no ra should be select for anything
        self.assertFalse(any(ra in to_warn for ra in [ra1, ra2, ra3]))
        self.assertFalse(any(ra in to_expire for ra in [ra1, ra2, ra3]))

    def detach_from_engagements(self, ra):
        """
        Leave a risk acceptance without an engagement.

        Not corrupt data: `RiskAcceptanceSerializer.create` only attaches an engagement when
        the risk acceptance already has findings, and the Pro plugin tracks the association on
        its own model rather than on `Engagement.risk_acceptance`.
        """
        for engagement in ra.engagement_set.all():
            engagement.risk_acceptance.remove(ra)
        ra.refresh_from_db()
        self.assertIsNone(ra.engagement, msg="setup failed: risk acceptance is still attached to an engagement")

    def notified_risk_acceptances(self, mock_create_notification):
        """Every risk acceptance a run notified about, whether alone or in a product's digest (risk_acceptances)."""
        notified = []
        for call in mock_create_notification.call_args_list:
            notified.extend(call.kwargs.get("risk_acceptances") or [call.kwargs.get("risk_acceptance")])
        return notified

    def notification_about(self, mock_create_notification, ra):
        return next(
            call for call in mock_create_notification.call_args_list
            if call.kwargs.get("risk_acceptance") == ra or ra in (call.kwargs.get("risk_acceptances") or [])
        )

    # Regression: expiration_handler aborted the entire run with
    # "AttributeError: 'NoneType' object has no attribute 'product'" as soon as it reached a
    # risk acceptance not attached to any engagement, so every remaining risk acceptance in the
    # batch was left unhandled and the job failed again on every subsequent run.
    def test_expiration_handler_warns_via_findings_when_engagement_link_is_missing(self):
        ra1, ra2, ra3 = self.create_multiple_ras()
        system_settings = System_Settings.objects.get(no_cache=True)
        system_settings.risk_acceptance_notify_before_expiration = 10
        system_settings.save()
        heads_up_days = system_settings.risk_acceptance_notify_before_expiration

        # both are inside the heads-up window, ra1 (created first, so handled first) has no engagement
        ra1.expiration_date = datetime.datetime.now(datetime.UTC) + relativedelta(days=heads_up_days - 1)
        ra2.expiration_date = datetime.datetime.now(datetime.UTC) + relativedelta(days=heads_up_days - 1)
        ra3.expiration_date = datetime.datetime.now(datetime.UTC) + relativedelta(days=heads_up_days + 1)
        ra1.save()
        ra2.save()
        ra3.save()
        expected_engagement = ra1.accepted_findings.first().test.engagement
        self.detach_from_engagements(ra1)

        with patch("dojo.risk_acceptance.helper.create_notification") as mock_create_notification:
            ra_helper.expiration_handler()

        ra1.refresh_from_db()
        ra2.refresh_from_db()

        # the missing link is recovered from the accepted findings rather than dropping the notification
        notified = self.notified_risk_acceptances(mock_create_notification)
        self.assertIn(ra1, notified, msg=f"risk acceptance with findings but no engagement was not notified about, got {notified}")
        self.assertIn(ra2, notified, msg=f"expected a notification for the attached risk acceptance, got {notified}")

        # ra1 and ra2 share a product, so they arrive in one digest, addressed to that product
        ra1_call = self.notification_about(mock_create_notification, ra1)
        self.assertEqual(sorted(ra.id for ra in ra1_call.kwargs.get("risk_acceptances")), sorted([ra1.id, ra2.id]))
        self.assertEqual(
            ra1_call.kwargs.get("product"), expected_engagement.product,
            msg=f"expected product={expected_engagement.product}, notified with {ra1_call.kwargs.get('product')}",
        )

        self.assertIsNotNone(ra1.expiration_date_warned, msg="risk acceptance with no engagement link was never warned")
        self.assertIsNotNone(ra2.expiration_date_warned, msg="attached risk acceptance was never warned")

    # Regression: the shape produced by the Pro standalone "New Risk Acceptance" page, which
    # pre-fills an expiration date and posts no findings, so the risk acceptance is selected by
    # the heads-up query while having neither an engagement nor anything to derive one from.
    def test_expiration_handler_skips_risk_acceptance_with_no_engagement_and_no_findings(self):
        ra1, ra2, ra3 = self.create_multiple_ras()
        system_settings = System_Settings.objects.get(no_cache=True)
        system_settings.risk_acceptance_notify_before_expiration = 10
        system_settings.save()
        heads_up_days = system_settings.risk_acceptance_notify_before_expiration

        for ra in (ra1, ra2, ra3):
            ra.expiration_date = datetime.datetime.now(datetime.UTC) + relativedelta(days=heads_up_days + 1)
            ra.save()

        empty_ra = Risk_Acceptance.objects.create(
            name="Accept: no findings, no engagement",
            owner=self.get_test_admin(),
            expiration_date=datetime.datetime.now(datetime.UTC) + relativedelta(days=heads_up_days - 1),
        )
        attached_ra = ra1
        attached_ra.expiration_date = datetime.datetime.now(datetime.UTC) + relativedelta(days=heads_up_days - 1)
        attached_ra.save()
        self.assertIsNone(empty_ra.engagement, msg="setup failed: expected no engagement")
        self.assertFalse(empty_ra.accepted_findings.exists(), msg="setup failed: expected no accepted findings")
        self.assertIn(
            empty_ra, ra_helper.get_almost_expired_risk_acceptances_to_handle(heads_up_days=heads_up_days),
            msg="setup failed: the empty risk acceptance is not selected by the heads-up query",
        )

        with patch("dojo.risk_acceptance.helper.create_notification") as mock_create_notification:
            ra_helper.expiration_handler()

        empty_ra.refresh_from_db()
        attached_ra.refresh_from_db()

        # nothing to name a product with, so no notification - but the job must not die over it
        notified = self.notified_risk_acceptances(mock_create_notification)
        self.assertNotIn(empty_ra, notified, msg="a risk acceptance with no findings has no product to notify about")
        self.assertIn(attached_ra, notified, msg=f"the rest of the batch was abandoned, notified: {notified}")

        self.assertIsNotNone(
            empty_ra.expiration_date_warned,
            msg="empty risk acceptance stays unwarned and is re-selected, failing the job again on every run",
        )
        self.assertIsNotNone(attached_ra.expiration_date_warned, msg="attached risk acceptance was never warned")

    # Regression: same root cause, on the expiry half of the job.
    def test_expiration_handler_expires_risk_acceptance_without_engagement_link(self):
        ra1, ra2, ra3 = self.create_multiple_ras()
        system_settings = System_Settings.objects.get(no_cache=True)
        system_settings.risk_acceptance_notify_before_expiration = 10
        system_settings.save()
        heads_up_days = system_settings.risk_acceptance_notify_before_expiration

        # ra3 is past its expiration date and has no engagement, ra1 is only due a heads-up
        ra1.expiration_date = datetime.datetime.now(datetime.UTC) + relativedelta(days=heads_up_days - 1)
        ra2.expiration_date = datetime.datetime.now(datetime.UTC) + relativedelta(days=heads_up_days + 1)
        ra3.expiration_date = datetime.datetime.now(datetime.UTC) - relativedelta(days=5)
        ra1.save()
        ra2.save()
        ra3.save()
        findings = list(ra3.accepted_findings.all())
        expected_engagement = ra3.accepted_findings.first().test.engagement
        self.detach_from_engagements(ra3)

        with patch("dojo.risk_acceptance.helper.create_notification") as mock_create_notification:
            ra_helper.expiration_handler()

        ra1.refresh_from_db()
        ra3.refresh_from_db()

        # the expiry happens and the notification still goes out, addressed via the findings
        self.assertIsNotNone(ra3.expiration_date_handled, msg="risk acceptance with no engagement link was never expired")
        self.assert_all_active_not_risk_accepted(findings)

        notified = self.notified_risk_acceptances(mock_create_notification)
        self.assertIn(ra3, notified, msg=f"expired risk acceptance with findings was not notified about, got {notified}")
        ra3_call = self.notification_about(mock_create_notification, ra3)
        self.assertEqual(
            ra3_call.kwargs.get("engagement"), expected_engagement,
            msg=f"expected engagement={expected_engagement}, notified with {ra3_call.kwargs.get('engagement')}",
        )

        # the rest of the batch is still processed instead of being abandoned mid-run
        self.assertIsNotNone(ra1.expiration_date_warned, msg="the run stopped at the risk acceptance with no engagement link")
