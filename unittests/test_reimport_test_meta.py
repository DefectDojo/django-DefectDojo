# Regression: a reimport that left out version, branch_tag, build_id or commit_hash blanked them on the test.
from django.test import Client
from django.urls import reverse

from dojo.models import Test, User

from .dojo_test_case import DojoAPITestCase, get_unit_tests_scans_path

FIELDS = ("version", "branch_tag", "build_id", "commit_hash")
STORED = {"version": "1.0.0", "branch_tag": "main", "build_id": "build-7", "commit_hash": "abc123"}


class ReimportTestMetaTest(DojoAPITestCase):
    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        admin = User.objects.get(username="admin")
        admin.usercontactinfo.block_execution = True
        admin.usercontactinfo.save()
        self.login_as_admin()
        self.scan = get_unit_tests_scans_path("zap") / "0_zap_sample.xml"
        with self.scan.open(encoding="utf-8") as report:
            response = self.import_scan(
                {"scan_type": "ZAP Scan", "engagement": 1, "file": report, "minimum_severity": "Low"},
                201,
            )
        self.test = Test.objects.get(id=response["test"])
        Test.objects.filter(id=self.test.id).update(**STORED)

    def _reimport(self, **fields):
        with self.scan.open(encoding="utf-8") as report:
            self.reimport_scan(
                {"test": self.test.id, "scan_type": "ZAP Scan", "file": report, "minimum_severity": "Low", **fields},
                201,
            )
        return Test.objects.get(id=self.test.id)

    def _stored(self, test):
        return {field: getattr(test, field) for field in FIELDS}

    def test_api_reimport_leaving_the_fields_out_keeps_them(self):
        test = self._reimport()
        self.assertEqual(STORED, self._stored(test), msg=f"persisted={self._stored(test)}")

    def test_api_reimport_with_empty_values_clears_them(self):
        test = self._reimport(**dict.fromkeys(FIELDS, ""))
        self.assertEqual(dict.fromkeys(FIELDS, ""), self._stored(test), msg=f"persisted={self._stored(test)}")

    def test_api_reimport_with_values_writes_them(self):
        sent = {"version": "2.0.0", "branch_tag": "release", "build_id": "build-8", "commit_hash": "def456"}
        test = self._reimport(**sent)
        self.assertEqual(sent, self._stored(test), msg=f"persisted={self._stored(test)}")

    def test_api_reimport_sending_one_field_keeps_the_others(self):
        test = self._reimport(version="")
        self.assertEqual({**STORED, "version": ""}, self._stored(test), msg=f"persisted={self._stored(test)}")


class ReimportTestMetaUITest(DojoAPITestCase):
    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        admin = User.objects.get(username="admin")
        admin.usercontactinfo.block_execution = True
        admin.usercontactinfo.save()
        self.login_as_admin()
        self.client_ui = Client()
        self.client_ui.force_login(self.get_test_admin())
        self.scan = get_unit_tests_scans_path("zap") / "0_zap_sample.xml"
        with self.scan.open(encoding="utf-8") as report:
            response = self.import_scan(
                {"scan_type": "ZAP Scan", "engagement": 1, "file": report, "minimum_severity": "Low"},
                201,
            )
        self.test = Test.objects.get(id=response["test"])
        Test.objects.filter(id=self.test.id).update(**STORED)
        self.url = reverse("re_import_scan_results", args=(self.test.id,))

    def _post(self, **boxes):
        with self.scan.open(encoding="utf-8") as report:
            response = self.client_ui.post(
                self.url,
                {
                    "minimum_severity": "Low",
                    "active": "not_specified",
                    "verified": "not_specified",
                    "scan_type": "ZAP Scan",
                    "file": report,
                    "close_old_findings": False,
                    **boxes,
                },
            )
        self.assertEqual(302, response.status_code, response.content[:1000])
        return Test.objects.get(id=self.test.id)

    def test_form_starts_with_the_stored_values(self):
        form = self.client_ui.get(self.url).context["form"]
        shown = {field: form[field].value() for field in ("version", "branch_tag", "commit_hash")}
        self.assertEqual({"version": "1.0.0", "branch_tag": "main", "commit_hash": "abc123"}, shown)

    def test_untouched_boxes_keep_the_stored_values(self):
        test = self._post(version="1.0.0", branch_tag="main", commit_hash="abc123")
        self.assertEqual(STORED, {field: getattr(test, field) for field in FIELDS})

    def test_an_emptied_box_clears_its_value(self):
        test = self._post(version="", branch_tag="main", commit_hash="abc123")
        self.assertEqual({**STORED, "version": ""}, {field: getattr(test, field) for field in FIELDS})
