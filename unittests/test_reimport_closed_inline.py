# Regression: a reimport that closed a matched finding as risk accepted closed it again as missing from the report.
import json

from django.core.files.uploadedfile import SimpleUploadedFile

from dojo.models import IMPORT_CLOSED_FINDING, Finding, Test, Test_Import_Finding_Action, User

from .dojo_test_case import DojoAPITestCase, versioned_fixtures


def _report(**status):
    finding = {
        "title": "Reported finding",
        "severity": "High",
        "description": "Seen in every run.",
        "unique_id_from_tool": "reported-1",
        **status,
    }
    return SimpleUploadedFile(
        "report.json", json.dumps({"findings": [finding]}).encode(), content_type="application/json",
    )


@versioned_fixtures
class ReimportClosedInlineTest(DojoAPITestCase):
    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        admin = User.objects.get(username="admin")
        admin.usercontactinfo.block_execution = True
        admin.usercontactinfo.save()
        self.login_as_admin()
        response = self.import_scan(
            {"scan_type": "Generic Findings Import", "engagement": 1, "file": _report(), "minimum_severity": "Info"},
            201,
        )
        self.test = Test.objects.get(id=response["test"])
        self.finding = Finding.objects.get(test=self.test)
        self.assertTrue(self.finding.active)

    def _reimport(self, **status):
        return self.reimport_scan(
            {
                "test": self.test.id,
                "scan_type": "Generic Findings Import",
                "file": _report(**status),
                "minimum_severity": "Info",
                "close_old_findings": True,
            },
            201,
        )

    def _closed_actions(self):
        return Test_Import_Finding_Action.objects.filter(finding=self.finding, action=IMPORT_CLOSED_FINDING).count()

    def test_reported_risk_accepted_stays_risk_accepted_and_is_closed_once(self):
        self._reimport(risk_accepted=True, active=False)
        finding = Finding.objects.get(id=self.finding.id)
        state = {
            "active": finding.active,
            "risk_accepted": finding.risk_accepted,
            "notes": finding.notes.count(),
            "closed_actions": self._closed_actions(),
        }
        self.assertEqual(
            {"active": False, "risk_accepted": True, "notes": 1, "closed_actions": 1}, state, msg=f"persisted={state}",
        )

    def test_reported_false_positive_stays_false_positive_and_is_closed_once(self):
        self._reimport(false_p=True, active=False)
        finding = Finding.objects.get(id=self.finding.id)
        state = {
            "active": finding.active,
            "false_p": finding.false_p,
            "notes": finding.notes.count(),
            "closed_actions": self._closed_actions(),
        }
        self.assertEqual(
            {"active": False, "false_p": True, "notes": 1, "closed_actions": 1}, state, msg=f"persisted={state}",
        )
