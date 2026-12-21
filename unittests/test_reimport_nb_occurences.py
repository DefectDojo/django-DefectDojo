"""
Regression test: a reimport refreshes a finding's occurrence count.

Parsers set `nb_occurences` from the report; StackHawk takes it from the finding's
`totalCount`. The field is not part of any hash_code configuration, so a change in the
count does not change the finding's hash and the reimported finding matches the stored
one. The matched finding kept the count from the first import, so the number in the UI
and in the API stayed stale while the report reported a different one.
"""
import json
import tempfile
from pathlib import Path
from unittest.mock import patch

from django.test import override_settings

from dojo.importers.default_reimporter import DefaultReImporter
from dojo.models import Finding, User
from unittests.dojo_test_case import (
    DojoAPITestCase,
    get_unit_tests_scans_path,
    versioned_fixtures,
)

SCAN_TYPE = "StackHawk HawkScan"
SCAN = get_unit_tests_scans_path("stackhawk") / "stackhawk_one_vul.json"


@versioned_fixtures
@override_settings(SECURE_SSL_REDIRECT=False)
class ReimportNbOccurencesTest(DojoAPITestCase):

    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        admin = User.objects.get(username="admin")
        admin.usercontactinfo.block_execution = True
        admin.usercontactinfo.save()
        self.login_as_admin()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def _scan_with_total_count(self, total_count):
        """The one-vuln StackHawk sample with every count replaced by `total_count`."""
        data = json.loads(SCAN.read_text(encoding="utf-8"))
        value = None if total_count is None else str(total_count)
        data["scanCompleted"]["completedScanStats"]["scanResultsStats"]["totalCount"] = value
        for finding in data["scanCompleted"]["findings"]:
            finding["totalCount"] = value
        path = Path(self.tmp.name) / f"stackhawk_total_count_{total_count}.json"
        path.write_text(json.dumps(data), encoding="utf-8")
        return str(path)

    def test_reimport_updates_nb_occurences(self):
        test_id = self.import_scan_with_params(str(SCAN), scan_type=SCAN_TYPE)["test"]
        finding = Finding.objects.get(test_id=test_id)
        self.assertEqual(10, finding.nb_occurences)

        self.reimport_scan_with_params(test_id, self._scan_with_total_count(25), scan_type=SCAN_TYPE)

        finding.refresh_from_db()
        self.assertEqual(25, finding.nb_occurences)

    def test_reimport_without_a_count_keeps_the_stored_one(self):
        test_id = self.import_scan_with_params(str(SCAN), scan_type=SCAN_TYPE)["test"]
        finding = Finding.objects.get(test_id=test_id)
        self.assertEqual(10, finding.nb_occurences)

        self.reimport_scan_with_params(test_id, self._scan_with_total_count(None), scan_type=SCAN_TYPE)

        finding.refresh_from_db()
        self.assertEqual(10, finding.nb_occurences)

    def test_reimport_of_an_unchanged_report_does_not_save_the_finding(self):
        # StackHawk hands the count over as a string ("totalCount": "10"). Comparing that
        # string with the stored int must not count as a change, or every matched finding is
        # rewritten on every reimport of an unchanged report.
        test_id = self.import_scan_with_params(str(SCAN), scan_type=SCAN_TYPE)["test"]
        finding = Finding.objects.get(test_id=test_id)
        self.assertEqual(10, finding.nb_occurences)

        with patch.object(DefaultReImporter, "save_matched_finding", autospec=True, return_value=True) as save:
            self.reimport_scan_with_params(test_id, str(SCAN), scan_type=SCAN_TYPE)

        save.assert_not_called()
        finding.refresh_from_db()
        self.assertEqual(10, finding.nb_occurences)
