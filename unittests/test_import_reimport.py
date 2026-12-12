# from unittest import skip
import logging
import zoneinfo
from datetime import date, datetime
from pathlib import Path
from unittest.mock import patch

from dateutil.relativedelta import relativedelta
from django.conf import settings
from django.test import override_settings
from django.test.client import Client
from django.urls import reverse
from django.utils import timezone
from parameterized import parameterized

from dojo.models import Engagement, Finding, Product, Product_Type, Test, Test_Type, User

from .dojo_test_case import DojoAPITestCase, get_unit_tests_scans_path, versioned_fixtures
from .test_utils import assertTestImportModelsCreated

logger = logging.getLogger(__name__)


ENGAGEMENT_NAME_DEFAULT = "Engagement 1"
PRODUCT_NAME_DEFAULT = "Product A"
PRODUCT_TYPE_NAME_DEFAULT = "Type type"


# 0_zap_sample.xml: basic file with 4 out of 5 findings reported, zap4 absent
# 1 active
# 2 active
# 3 active
# 4 absent
# 5 active

# 1_zap_sample_0_and_new_absent: based on 0, but zap1 absent, zap4 reported
# 1 absent
# 2 active
# 3 active
# 4 active
# 5 active

# 2_zap_sample_0_and_new_endpoint: bases on 0: just adding an endpoint to zap1
# 1 active, extra endpoint
# 2 active
# 3 active
# 4 absent
# 5 active

# 3_zap_sampl_0_and_different_severities
# 1 active
# 2 active sev medium
# 3 active
# 4 absent
# 5 active sev medium

# test methods to be used both by API Test and UI Test
class ImportReimportMixin:
    def __init__(self, *args, **kwargs):

        self.zap_sample0_filename = get_unit_tests_scans_path("zap") / "0_zap_sample.xml"
        self.zap_sample1_filename = get_unit_tests_scans_path("zap") / "1_zap_sample_0_and_new_absent.xml"
        self.zap_sample2_filename = get_unit_tests_scans_path("zap") / "2_zap_sample_0_and_new_endpoint.xml"
        self.zap_sample3_filename = get_unit_tests_scans_path("zap") / "3_zap_sampl_0_and_different_severities.xml"
        self.zap_sample_without_zap3_filename = get_unit_tests_scans_path("zap") / "0_zap_sample_without_zap3.xml"

        self.anchore_file_name = get_unit_tests_scans_path("anchore_engine") / "one_vuln_many_files.json"
        self.scan_type_anchore = "Anchore Engine Scan"

        self.acunetix_file_name = get_unit_tests_scans_path("acunetix") / "one_finding.xml"
        self.scan_type_acunetix = "Acunetix Scan"

        self.gitlab_dep_scan_components_filename = get_unit_tests_scans_path("gitlab_dep_scan") / "gl-dependency-scanning-report-many-vuln_v15.json"
        self.scan_type_gtlab_dep_scan = "GitLab Dependency Scanning Report"

        self.sonarqube_file_name1 = get_unit_tests_scans_path("sonarqube") / "sonar-6-findings.html"
        self.sonarqube_file_name2 = get_unit_tests_scans_path("sonarqube") / "sonar-6-findings-1-unique_id_changed.html"
        self.scan_type_sonarqube_detailed = "SonarQube Scan detailed"

        self.veracode_many_findings = get_unit_tests_scans_path("veracode") / "many_findings.xml"
        self.veracode_same_hash_code_different_unique_id = get_unit_tests_scans_path("veracode") / "many_findings_same_hash_code_different_unique_id.xml"
        self.veracode_same_unique_id_different_hash_code = get_unit_tests_scans_path("veracode") / "many_findings_same_unique_id_different_hash_code.xml"
        self.veracode_different_hash_code_different_unique_id = get_unit_tests_scans_path("veracode") / "many_findings_different_hash_code_different_unique_id.xml"
        self.veracode_mitigated_findings = get_unit_tests_scans_path("veracode") / "mitigated_finding.xml"
        self.scan_type_veracode = "Veracode Scan"

        self.clair_few_findings = get_unit_tests_scans_path("clair") / "clair_few_vuln.json"
        self.clair_empty = get_unit_tests_scans_path("clair") / "clair_empty.json"
        self.scan_type_clair = "Clair Scan"

        self.scan_type_generic = "Generic Findings Import"
        self.generic_filename_with_file = get_unit_tests_scans_path("generic") / "test_with_image.json"
        self.generic_import_1 = get_unit_tests_scans_path("generic") / "test_import_report1.json"
        self.generic_import_2 = get_unit_tests_scans_path("generic") / "test_import_report2.json"

        self.aws_prowler_file_name = get_unit_tests_scans_path("aws_prowler") / "many_vuln.json"
        self.aws_prowler_file_name_plus_one = get_unit_tests_scans_path("aws_prowler") / "many_vuln_plus_one.json"
        self.scan_type_aws_prowler = "AWS Prowler Scan"

        self.nuclei_empty = get_unit_tests_scans_path("nuclei") / "empty.jsonl"

        self.gitlab_dast_file_name = get_unit_tests_scans_path("gitlab_dast") / "gitlab_dast_one_vul_v15.json"
        self.scan_type_gitlab_dast = "GitLab DAST Report"

        self.anchore_grype_file_name = get_unit_tests_scans_path("anchore_grype") / "check_all_fields.json"
        self.anchore_grype_file_name_fix_not_available = get_unit_tests_scans_path("anchore_grype") / "fix_not_available.json"
        self.anchore_grype_file_name_fix_available = get_unit_tests_scans_path("anchore_grype") / "fix_available.json"
        self.anchore_grype_file_name_with_ids_fabricated = get_unit_tests_scans_path("anchore_grype") / "check_all_fields_with_ids_fabricated.json"
        self.anchore_grype_file_name_no_ids_fabricated = get_unit_tests_scans_path("anchore_grype") / "check_all_fields_no_ids_fabricated.json"
        self.anchore_grype_file_name_different_ids_fabricated = get_unit_tests_scans_path("anchore_grype") / "check_all_fields_different_ids_fabricated.json"
        self.anchore_grype_scan_type = "Anchore Grype"

        self.checkmarx_one_open_and_false_positive = get_unit_tests_scans_path("checkmarx_one") / "one-open-one-false-positive.json"
        self.checkmarx_one_two_false_positive = get_unit_tests_scans_path("checkmarx_one") / "two-false-positive.json"
        self.checkmarx_one_same_unique_id_3 = get_unit_tests_scans_path("checkmarx_one") / "many_findings_same_unique_id_3.json"
        self.checkmarx_one_same_unique_id_4 = get_unit_tests_scans_path("checkmarx_one") / "many_findings_same_unique_id_4.json"
        self.checkmarx_one_format_two = get_unit_tests_scans_path("checkmarx_one") / "checkmarx_one_format_two.json"
        self.scan_type_checkmarx_one = "Checkmarx One Scan"

        self.bandit_large_file = get_unit_tests_scans_path("bandit") / "many_vulns.json"
        self.scan_type_bandit = "Bandit Scan"

    # import zap scan, testing:
    # - import
    # - active/verifed = True
    def test_zap_scan_base_active_verified(self):
        logger.debug("importing original zap xml report")
        endpoint_count_before = self.db_endpoint_count()
        endpoint_status_count_before_active = self.db_endpoint_status_count(mitigated=False)
        endpoint_status_count_before_mitigated = self.db_endpoint_status_count(mitigated=True)
        notes_count_before = self.db_notes_count()

        with assertTestImportModelsCreated(self, imports=1, affected_findings=4, created=4):
            import0 = self.import_scan_with_params(self.zap_sample0_filename)

        # 0_zap_sample.xml: basic file with 4 out of 5 findings reported, zap4 absent
        # 1 active
        # 2 active
        # 3 active
        # 4 absent
        # 5 active

        test_id = import0["test"]
        findings = self.get_test_findings_api(test_id)
        self.log_finding_summary_json_api(findings)

        # imported count must match count in xml report
        self.assert_finding_count_json(4, findings)

        # the zap scan contains 2 endpoints (uris from findings)
        self.assertEqual(endpoint_count_before + 2, self.db_endpoint_count())
        # 4 findings, total 7 endpoint statuses (1 + 2 + 2 + 2)
        # finding 1 have 1 endpoints => 1 status
        # finding 2 have 2 endpoints => 2 status
        # finding 3 have 2 endpoints => 2 status
        # finding 5 have 2 endpoints => 2 status
        self.assertEqual(endpoint_status_count_before_active + 7, self.db_endpoint_status_count(mitigated=False))
        self.assertEqual(endpoint_status_count_before_mitigated, self.db_endpoint_status_count(mitigated=True))

        # no notes expected
        self.assertEqual(notes_count_before, self.db_notes_count())

    # import zap scan, testing:
    # - import
    # - active/verifed = False
    def test_zap_scan_base_not_active_not_verified(self):
        logger.debug("importing original zap xml report")
        endpoint_count_before = self.db_endpoint_count()
        endpoint_status_count_before_active = self.db_endpoint_status_count(mitigated=False)
        endpoint_status_count_before_mitigated = self.db_endpoint_status_count(mitigated=True)
        notes_count_before = self.db_notes_count()

        with assertTestImportModelsCreated(self, imports=1, affected_findings=4, created=4):
            import0 = self.import_scan_with_params(self.zap_sample0_filename, active=False, verified=False)

        # 0_zap_sample.xml: basic file with 4 out of 5 findings reported, zap4 absent
        # 1 inactive
        # 2 inactive
        # 3 inactive
        # 4 absent
        # 5 inactive

        test_id = import0["test"]
        findings = self.get_test_findings_api(test_id, active=False, verified=False)
        self.log_finding_summary_json_api(findings)

        # imported count must match count in xml report
        self.assert_finding_count_json(4, findings)

        # the zap scan contains 2 endpoints (uris from findings)
        self.assertEqual(endpoint_count_before + 2, self.db_endpoint_count())
        # 4 findings, total 7 endpoint statuses (1 + 2 + 2 + 2)
        # finding 1 have 1 endpoints => 1 status
        # finding 2 have 2 endpoints => 2 status
        # finding 3 have 2 endpoints => 2 status
        # finding 5 have 2 endpoints => 2 status
        self.assertEqual(endpoint_status_count_before_active + 7, self.db_endpoint_status_count(mitigated=False))
        self.assertEqual(endpoint_status_count_before_mitigated, self.db_endpoint_status_count(mitigated=True))

        # no notes expected
        self.assertEqual(notes_count_before, self.db_notes_count())

    # Test Scan_Date logic for Import. Reimport without a test_id cannot work for UI, so those tests are only in the API class below.

    # import zap scan without dates
    # - import
    # - no scan_date and date not set by parser leads to today as date
    def test_import_default_scan_date_parser_not_sets_date(self):
        logger.debug("importing zap xml report with date set by parser")
        with assertTestImportModelsCreated(self, imports=1, affected_findings=4, created=4):
            import0 = self.import_scan_with_params(self.zap_sample0_filename, active=False, verified=False)

        test_id = import0["test"]
        findings = self.get_test_findings_api(test_id, active=False, verified=False)
        self.log_finding_summary_json_api(findings)

        # Get the date
        date = findings["results"][0]["date"]
        self.assertEqual(date, str(timezone.localtime(timezone.now()).date()))

    # import acunetix scan with dates
    # - import
    # - no scan scan_date does not overrides date set by parser
    def test_import_default_scan_date_parser_sets_date(self):
        logger.debug("importing original acunetix xml report")
        with assertTestImportModelsCreated(self, imports=1, affected_findings=1, created=1):
            import0 = self.import_scan_with_params(self.acunetix_file_name, scan_type=self.scan_type_acunetix, active=False, verified=False)

        test_id = import0["test"]
        findings = self.get_test_findings_api(test_id, active=False, verified=False)
        self.log_finding_summary_json_api(findings)

        # Get the date
        date = findings["results"][0]["date"]
        self.assertEqual(date, "2018-09-24")

    # import zap scan without dates
    # - import
    # - set scan_date overrides date not set by parser
    def test_import_set_scan_date_parser_not_sets_date(self):
        logger.debug("importing original zap xml report")
        with assertTestImportModelsCreated(self, imports=1, affected_findings=4, created=4):
            import0 = self.import_scan_with_params(self.zap_sample0_filename, active=False, verified=False, scan_date="2006-12-26")

        test_id = import0["test"]
        findings = self.get_test_findings_api(test_id, active=False, verified=False)
        self.log_finding_summary_json_api(findings)

        # Get the date
        date = findings["results"][0]["date"]
        self.assertEqual(date, "2006-12-26")

    # import acunetix scan with dates
    # - import
    # - set scan_date overrides date set by parser
    def test_import_set_scan_date_parser_sets_date(self):
        logger.debug("importing acunetix xml report with date set by parser")
        with assertTestImportModelsCreated(self, imports=1, affected_findings=1, created=1):
            import0 = self.import_scan_with_params(self.acunetix_file_name, scan_type=self.scan_type_acunetix, active=False, verified=False, scan_date="2006-12-26")

        test_id = import0["test"]
        findings = self.get_test_findings_api(test_id, active=False, verified=False)
        self.log_finding_summary_json_api(findings)

        # Get the date
        date = findings["results"][0]["date"]
        self.assertEqual(date, "2006-12-26")

    # Test Scan_Date for reimport in UI. UI can only rupload for existing tests, non UI tests are in API class below

    def test_import_reimport_no_scan_date_parser_no_date(self):
        import0 = self.import_scan_with_params(self.zap_sample0_filename)

        test_id = import0["test"]

        # reimport report with 1 extra finding
        reimport0 = self.reimport_scan_with_params(test_id, self.zap_sample1_filename)

        test_id = reimport0["test"]

        # 1 new finding imported
        findings = self.get_test_findings_api(test_id)
        self.assert_finding_count_json(5, findings)
        # no scan_date, so date should be today
        self.assertEqual(findings["results"][4]["date"], str(timezone.localtime(timezone.now()).date()))

    def test_import_reimport_scan_date_parser_no_date(self):
        import0 = self.import_scan_with_params(self.zap_sample0_filename)

        test_id = import0["test"]

        # reimport report with 1 extra finding
        reimport0 = self.reimport_scan_with_params(test_id, self.zap_sample1_filename, scan_date="2020-02-02")

        test_id = reimport0["test"]

        # 1 new finding imported
        findings = self.get_test_findings_api(test_id)
        self.assert_finding_count_json(5, findings)
        # scan_date provided, so date should be equal to that
        self.assertEqual(findings["results"][4]["date"], "2020-02-02")

    def test_import_reimport_no_scan_date_parser_date(self):
        import0 = self.import_scan_with_params(self.aws_prowler_file_name, scan_type=self.scan_type_aws_prowler)

        test_id = import0["test"]

        # reimport report with 1 extra finding
        reimport0 = self.reimport_scan_with_params(test_id, self.aws_prowler_file_name_plus_one, scan_type=self.scan_type_aws_prowler)

        test_id = reimport0["test"]

        # 1 new finding imported
        findings = self.get_test_findings_api(test_id)
        self.assert_finding_count_json(5, findings)
        self.log_finding_summary_json_api(findings)
        # no scan_date, so date should be date from parser
        # findings order by priority, third finding is the new one
        self.assertEqual(findings["results"][2]["date"], "2021-08-23")

    def test_import_reimport_scan_date_parser_date(self):
        import0 = self.import_scan_with_params(self.aws_prowler_file_name, scan_type=self.scan_type_aws_prowler)

        test_id = import0["test"]

        # reimport report with 1 extra finding
        reimport0 = self.reimport_scan_with_params(test_id, self.aws_prowler_file_name_plus_one, scan_type=self.scan_type_aws_prowler, scan_date="2020-02-02")

        test_id = reimport0["test"]

        # 1 new finding imported
        findings = self.get_test_findings_api(test_id)
        self.assert_finding_count_json(5, findings)
        # scan_date provided, so date should be equal to that overriding that from the parser
        self.log_finding_summary_json_api(findings)
        self.assertEqual(findings["results"][4]["date"], "2020-02-02")

    # Test re-import with unique_id_from_tool algorithm
    # import sonar scan with detailed parser, testing:
    # - import
    # - active/verifed = True
    def test_sonar_detailed_scan_base_active_verified(self):
        logger.debug("importing original sonar report")
        notes_count_before = self.db_notes_count()

        with assertTestImportModelsCreated(self, imports=1, affected_findings=6, created=6):
            import0 = self.import_scan_with_params(self.sonarqube_file_name1, scan_type=self.scan_type_sonarqube_detailed)

        test_id = import0["test"]
        findings = self.get_test_findings_api(test_id)
        self.log_finding_summary_json_api(findings)

        # imported count must match count in the report
        self.assert_finding_count_json(6, findings)

        # no notes expected
        self.assertEqual(notes_count_before, self.db_notes_count())

    # Test re-import with unique_id_from_tool_or_hash_code algorithm
    # import veracode scan, testing:
    # - import
    # - active/verifed = True
    def test_veracode_scan_base_active_verified(self):
        logger.debug("importing original veracode report")
        notes_count_before = self.db_notes_count()

        with assertTestImportModelsCreated(self, imports=1, affected_findings=4, created=4):
            import0 = self.import_scan_with_params(self.veracode_many_findings, scan_type=self.scan_type_veracode)

        test_id = import0["test"]
        findings = self.get_test_findings_api(test_id)
        self.log_finding_summary_json_api(findings)

        # imported count must match count in the report
        self.assert_finding_count_json(4, findings)

        # no notes expected
        self.assertEqual(notes_count_before, self.db_notes_count())

    # import veracode and then reimport veracode again
    # - reimport, findings stay the same, stay active
    # - active = True, verified = True
    # - existing findings with verified is true should stay verified
    def test_import_veracode_reimport_veracode_active_verified_mitigated(self):
        logger.debug("reimporting exact same original veracode mitigated xml report again")

        import_veracode_many_findings = self.import_scan_with_params(self.veracode_mitigated_findings, scan_type=self.scan_type_veracode,
                                                                     verified=True, force_active=True, force_verified=True)

        test_id = import_veracode_many_findings["test"]

        notes_count_before = self.db_notes_count()

        # reimport exact same report
        with assertTestImportModelsCreated(self, reimports=1, affected_findings=1, created=0, closed=1, reactivated=0, untouched=0):
            reimport_veracode_mitigated_findings = self.reimport_scan_with_params(test_id, self.veracode_mitigated_findings, scan_type=self.scan_type_veracode)

        test_id = reimport_veracode_mitigated_findings["test"]
        self.assertEqual(test_id, test_id)

        findings = self.get_test_findings_api(test_id)
        self.log_finding_summary_json_api(findings)

        # reimport_scan_with_params() defaults verified=False, and this reimport does not
        # override it, so the finding this reimport matches-and-closes inline picks up that
        # explicit False (see process_matched_active_finding's `if self.verified is not
        # None:`) rather than keeping the True it had from the initial import.
        findings = self.get_test_findings_api(test_id, verified=False)
        self.assert_finding_count_json(1, findings)

        # inversely, we should see no findings with verified=True
        findings = self.get_test_findings_api(test_id, verified=True)
        self.assert_finding_count_json(0, findings)

        # reimporting the exact same scan shouldn't create any notes, but there will be a new mitigated note
        self.assertEqual(notes_count_before, self.db_notes_count() - 1)
        mitigated_findings = self.get_test_findings_api(test_id, is_mitigated=True)
        self.assert_finding_count_json(1, mitigated_findings)

    # import 0 and then reimport 0 again
    # - reimport, findings stay the same, stay active
    # - active = True, verified = Trie
    # - existing findings with verified is true should stay verified
    def test_import_0_reimport_0_active_verified(self):
        logger.debug("reimporting exact same original zap xml report again")

        import0 = self.import_scan_with_params(self.zap_sample0_filename)

        test_id = import0["test"]

        endpoint_count_before = self.db_endpoint_count()
        endpoint_status_count_before_active = self.db_endpoint_status_count(mitigated=False)
        endpoint_status_count_before_mitigated = self.db_endpoint_status_count(mitigated=True)
        notes_count_before = self.db_notes_count()

        # reimport exact same report
        with assertTestImportModelsCreated(self, reimports=1, untouched=4):
            reimport0 = self.reimport_scan_with_params(test_id, self.zap_sample0_filename)

        test_id = reimport0["test"]
        self.assertEqual(test_id, test_id)

        findings = self.get_test_findings_api(test_id)
        self.log_finding_summary_json_api(findings)

        # reimported count must match count in xml report
        findings = self.get_test_findings_api(test_id)
        self.assert_finding_count_json(4, findings)

        # reimporting the exact same scan shouldn't modify the number of endpoints and statuses
        self.assertEqual(endpoint_count_before, self.db_endpoint_count())
        self.assertEqual(endpoint_status_count_before_active, self.db_endpoint_status_count(mitigated=False))
        self.assertEqual(endpoint_status_count_before_mitigated, self.db_endpoint_status_count(mitigated=True))

        # reimporting the exact same scan shouldn't create any notes
        self.assertEqual(notes_count_before, self.db_notes_count())

    # import 0 and then reimport 0 again with verified is false
    # - reimport, findings stay the same, stay active
    # - active = True, verified = False
    # - existing findings with verified is true should stay verified
    def test_import_0_reimport_0_active_not_verified(self):
        logger.debug("reimporting exact same original zap xml report again, verified=False")

        import0 = self.import_scan_with_params(self.zap_sample0_filename)

        test_id = import0["test"]

        endpoint_count_before = self.db_endpoint_count()
        endpoint_status_count_before_active = self.db_endpoint_status_count(mitigated=False)
        endpoint_status_count_before_mitigated = self.db_endpoint_status_count(mitigated=True)
        notes_count_before = self.db_notes_count()

        # reimport exact same report
        with assertTestImportModelsCreated(self, reimports=1, untouched=4):
            reimport0 = self.reimport_scan_with_params(test_id, self.zap_sample0_filename, verified=False)

        test_id = reimport0["test"]
        self.assertEqual(test_id, test_id)

        findings = self.get_test_findings_api(test_id)
        self.log_finding_summary_json_api(findings)

        # reimported count must match count in xml report
        # we set verified=False in this reimport, but currently DD does not update this flag, so it's still True from previous import
        findings = self.get_test_findings_api(test_id, verified=True)
        self.assert_finding_count_json(0, findings)

        # inversely, we should see no findings with verified=False
        findings = self.get_test_findings_api(test_id, verified=False)
        self.assert_finding_count_json(4, findings)

        # reimporting the exact same scan shouldn't modify the number of endpoints
        self.assertEqual(endpoint_count_before, self.db_endpoint_count())
        self.assertEqual(endpoint_status_count_before_active, self.db_endpoint_status_count(mitigated=False))
        self.assertEqual(endpoint_status_count_before_mitigated, self.db_endpoint_status_count(mitigated=True))

        # reimporting the exact same scan shouldn't create any notes
        self.assertEqual(notes_count_before, self.db_notes_count())

    # Test re-import with unique_id_from_tool algorithm
    # import sonar1 and then reimport sonar1 again with verified is false
    # - reimport, findings stay the same, stay active
    # - active = True, verified = False
    # - existing findings with verified is true should stay verified
    def test_import_sonar1_reimport_sonar1_active_not_verified(self):
        logger.debug("reimporting exact same original sonar report again, verified=False")

        importsonar1 = self.import_scan_with_params(self.sonarqube_file_name1, scan_type=self.scan_type_sonarqube_detailed)

        test_id = importsonar1["test"]

        notes_count_before = self.db_notes_count()

        # reimport exact same report
        with assertTestImportModelsCreated(self, reimports=1, untouched=6):
            reimportsonar1 = self.reimport_scan_with_params(test_id, self.sonarqube_file_name1, scan_type=self.scan_type_sonarqube_detailed, verified=False)

        test_id = reimportsonar1["test"]
        self.assertEqual(test_id, test_id)

        findings = self.get_test_findings_api(test_id)
        self.log_finding_summary_json_api(findings)

        # reimported count must match count in sonar report
        # we set verified=False in this reimport but DD keeps true as per the previous import (reimport doesn't "unverify" findings)
        findings = self.get_test_findings_api(test_id, verified=True)
        self.assert_finding_count_json(0, findings)

        # inversely, we should see no findings with verified=False
        findings = self.get_test_findings_api(test_id, verified=False)
        self.assert_finding_count_json(6, findings)

        # reimporting the exact same scan shouldn't create any notes
        self.assertEqual(notes_count_before, self.db_notes_count())

    # Test the minimum severity flag
    def test_import_sonar1_measure_minimum_severity_counts(self):
        # Critical
        response_json = self.import_scan_with_params(self.sonarqube_file_name1, scan_type=self.scan_type_sonarqube_detailed, minimum_severity="Critical")
        test_id = response_json["test"]
        # Count all findings
        self.assert_finding_count_json(3, self.get_test_findings_api(test_id))
        self.assert_finding_count_json(3, self.get_test_findings_api(test_id, severity="Critical"))

        # High
        response_json = self.import_scan_with_params(self.sonarqube_file_name1, scan_type=self.scan_type_sonarqube_detailed, minimum_severity="High")
        test_id = response_json["test"]
        # Count all findings
        self.assert_finding_count_json(4, self.get_test_findings_api(test_id))
        self.assert_finding_count_json(1, self.get_test_findings_api(test_id, severity="High"))

        # Low
        response_json = self.import_scan_with_params(self.sonarqube_file_name1, scan_type=self.scan_type_sonarqube_detailed, minimum_severity="Low")
        test_id = response_json["test"]
        # Count all findings
        self.assert_finding_count_json(6, self.get_test_findings_api(test_id))
        self.assert_finding_count_json(2, self.get_test_findings_api(test_id, severity="Low"))

    # Test re-import with unique_id_from_tool_or_hash_code algorithm
    # import veracode_many_findings and then reimport veracode_many_findings again with verified is false
    # - reimport, findings stay the same, stay active
    # - existing findings with verified is true should stay verified
    def test_import_veracode_reimport_veracode_active_not_verified(self):
        logger.debug("reimporting exact same original veracode report again, verified=False")

        import_veracode_many_findings = self.import_scan_with_params(self.veracode_many_findings, scan_type=self.scan_type_veracode)

        test_id = import_veracode_many_findings["test"]

        notes_count_before = self.db_notes_count()

        # reimport exact same report
        with assertTestImportModelsCreated(self, reimports=1, untouched=4):
            reimport_veracode_many_findings = self.reimport_scan_with_params(test_id, self.veracode_many_findings, scan_type=self.scan_type_veracode, verified=False)

        test_id = reimport_veracode_many_findings["test"]
        self.assertEqual(test_id, test_id)

        findings = self.get_test_findings_api(test_id)
        self.log_finding_summary_json_api(findings)

        # reimported count must match count in sonar report
        # we set verified=False in this reimport but DD keeps true as per the previous import (reimport doesn't "unverify" findings)
        findings = self.get_test_findings_api(test_id, verified=True)
        self.assert_finding_count_json(0, findings)

        # inversely, we should see no findings with verified=False
        findings = self.get_test_findings_api(test_id, verified=False)
        self.assert_finding_count_json(4, findings)

        # reimporting the exact same scan shouldn't create any notes
        self.assertEqual(notes_count_before, self.db_notes_count())

    # import sonar1 and then reimport sonar2 which has 1 different unique_id_from_tool
    # - 5 findings stay the same and active
    # - 1 finding is mitigated
    # - 1 finding is added
    def test_import_sonar1_reimport_sonar2(self):
        logger.debug("reimporting same findings except one with a different unique_id_from_tool")

        importsonar1 = self.import_scan_with_params(self.sonarqube_file_name1, scan_type=self.scan_type_sonarqube_detailed)

        test_id = importsonar1["test"]

        notes_count_before = self.db_notes_count()

        # reimport other report
        with assertTestImportModelsCreated(self, reimports=1, affected_findings=2, created=1, closed=1, untouched=5):
            reimportsonar1 = self.reimport_scan_with_params(test_id, self.sonarqube_file_name2, scan_type=self.scan_type_sonarqube_detailed, verified=False)

        test_id = reimportsonar1["test"]
        self.assertEqual(test_id, test_id)

        findings = self.get_test_findings_api(test_id)
        self.log_finding_summary_json_api(findings)

        # reimported count must match count in sonar report
        # (reimport doesn't unverify findings that ware previously verified)
        # (the mitigated finding stays verified)
        findings = self.get_test_findings_api(test_id, verified=True)
        self.assert_finding_count_json(0, findings)

        # one mitigated (the one previously imported which has changed unique_id_from_tool)
        findings = self.get_test_findings_api(test_id, is_mitigated=True)
        self.assert_finding_count_json(1, findings)

        # one verified False (the new one, as reimport was done with verified false)
        findings = self.get_test_findings_api(test_id, verified=False)
        self.assert_finding_count_json(7, findings)

        # one added note for mitigated finding
        self.assertEqual(notes_count_before + 1, self.db_notes_count())

    # Test re-import with unique_id_from_tool_or_hash_code algorithm
    # import veracode_many_findings and then reimport veracode_same_hash_code_different_unique_id with verified is false
    # - reimport, all findings stay the same, stay active
    # - existing findings with verified is true should stay verified
    def test_import_veracode_reimport_veracode_same_hash_code_different_unique_id(self):
        logger.debug("reimporting report with one finding having same hash_code but different unique_id_from_tool, verified=False")

        import_veracode_many_findings = self.import_scan_with_params(self.veracode_many_findings, scan_type=self.scan_type_veracode)

        test_id = import_veracode_many_findings["test"]

        notes_count_before = self.db_notes_count()

        # reimport
        with assertTestImportModelsCreated(self, reimports=1, untouched=4):
            reimport_veracode_many_findings = self.reimport_scan_with_params(test_id, self.veracode_same_hash_code_different_unique_id, scan_type=self.scan_type_veracode, verified=False)

        test_id = reimport_veracode_many_findings["test"]
        self.assertEqual(test_id, test_id)

        findings = self.get_test_findings_api(test_id)
        self.log_finding_summary_json_api(findings)

        # we set verified=False in this reimport but DD keeps true as per the previous import (reimport doesn't "unverify" findings)
        findings = self.get_test_findings_api(test_id, verified=True)
        self.assert_finding_count_json(0, findings)

        # inversely, we should see no findings with verified=False
        findings = self.get_test_findings_api(test_id, verified=False)
        self.assert_finding_count_json(4, findings)

        # reimporting the exact same scan shouldn't create any notes
        self.assertEqual(notes_count_before, self.db_notes_count())

    # Test re-import with unique_id_from_tool_or_hash_code algorithm
    # import veracode_many_findings and then reimport veracode_same_unique_id_different_hash_code with verified is false
    # - reimport, all findings stay the same, stay active
    # - existing findings with verified is true should stay verified
    def test_import_veracode_reimport_veracode_same_unique_id_different_hash_code(self):
        logger.debug("reimporting report with one finding having same unique_id_from_tool but different hash_code, verified=False")

        with assertTestImportModelsCreated(self, imports=1, created=4, affected_findings=4, closed=0, reactivated=0, untouched=0):
            import_veracode_many_findings = self.import_scan_with_params(self.veracode_many_findings, scan_type=self.scan_type_veracode)

        test_id = import_veracode_many_findings["test"]

        notes_count_before = self.db_notes_count()

        # reimport
        with assertTestImportModelsCreated(self, reimports=1, untouched=4):
            reimport_veracode_many_findings = self.reimport_scan_with_params(test_id, self.veracode_same_unique_id_different_hash_code, scan_type=self.scan_type_veracode, verified=False)

        test_id = reimport_veracode_many_findings["test"]
        self.assertEqual(test_id, test_id)

        findings = self.get_test_findings_api(test_id)
        self.log_finding_summary_json_api(findings)

        # we set verified=False in this reimport but DD keeps true as per the previous import (reimport doesn't "unverify" findings)
        findings = self.get_test_findings_api(test_id, verified=True)
        self.assert_finding_count_json(0, findings)

        # inversely, we should see no findings with verified=False
        findings = self.get_test_findings_api(test_id, verified=False)
        self.assert_finding_count_json(4, findings)

        # reimporting the exact same scan shouldn't create any notes
        self.assertEqual(notes_count_before, self.db_notes_count())

    # Test re-import with unique_id_from_tool_or_hash_code algorithm
    # import veracode_many_findings and then reimport veracode_different_hash_code_different_unique_id with verified is false
    # - reimport, existing findings stay active and the same
    # - 1 added finding, 1 mitigated finding
    # - existing findings with verified is true should stay verified
    def test_import_veracode_reimport_veracode_different_hash_code_different_unique_id(self):
        logger.debug("reimporting report with one finding having different hash_code and different unique_id_from_tool, verified=False")

        import_veracode_many_findings = self.import_scan_with_params(self.veracode_many_findings, scan_type=self.scan_type_veracode)

        test_id = import_veracode_many_findings["test"]

        notes_count_before = self.db_notes_count()

        # reimport
        with assertTestImportModelsCreated(self, reimports=1, affected_findings=2, created=1, closed=1, untouched=3):
            reimport_veracode_many_findings = self.reimport_scan_with_params(test_id, self.veracode_different_hash_code_different_unique_id, scan_type=self.scan_type_veracode, verified=False)

        test_id = reimport_veracode_many_findings["test"]
        self.assertEqual(test_id, test_id)

        findings = self.get_test_findings_api(test_id)
        self.log_finding_summary_json_api(findings)

        # we set verified=False in this reimport but DD keeps true as per the previous import (reimport doesn't "unverify" findings)
        findings = self.get_test_findings_api(test_id, verified=True)
        self.assert_finding_count_json(0, findings)

        # The new finding has verified=false
        findings = self.get_test_findings_api(test_id, verified=False)
        self.assert_finding_count_json(5, findings)

        # 1 added note for the migitated finding
        self.assertEqual(notes_count_before + 1, self.db_notes_count())

    def test_deduplication_continues_to_next_candidate_when_regression_detected_unique_id(self):
        """
        Test that deduplication continues to try the next candidate match when
        the first candidate triggers a regression exception (mitigated finding).

        Real-world scenario:
        1. Import scan → finding A (active)
        2. Mitigate finding A
        3. Reimport/import again → tries to deduplicate against A (mitigated),
           exception is raised, finding B is created as new active (not duplicate)
        4. Import again → should find both A (mitigated) and B (active) as candidates,
           and deduplicate against B (active), not A (mitigated)

        Related to: https://github.com/DefectDojo/django-DefectDojo/issues/14010
        """
        logger.debug("testing deduplication with mitigated finding - should continue to next candidate")

        product = Product.objects.get(id=1)

        # Step 1: Import scan into engagement 1 → finding A (active)
        eng1 = Engagement.objects.create(
            name="Engagement 1",
            product=product,
            target_start=date.today(),
            target_end=date.today(),
            deduplication_on_engagement=False,  # Product-level deduplication
        )

        with assertTestImportModelsCreated(self, imports=1, affected_findings=1, created=1):
            import1 = self.import_scan_with_params(
                self.checkmarx_one_format_two,
                scan_type=self.scan_type_checkmarx_one,
                engagement=eng1.id,
                verified=True,
                force_active=True,
                force_verified=True,
            )

        # Get finding A
        test1_id = import1["test"]
        findings1 = self.get_test_findings_api(test1_id)
        self.assert_finding_count_json(1, findings1)
        finding1_id = findings1["results"][0]["id"]
        finding1 = Finding.objects.get(id=finding1_id)
        self.assertTrue(finding1.active, "Finding 1 should be active")

        # Step 2: Mitigate finding A
        finding1.active = False
        finding1.is_mitigated = True
        finding1.mitigated = timezone.now()
        finding1.out_of_scope = False
        finding1.false_p = False
        finding1.save(dedupe_option=False)

        # Step 3: Import again into engagement 2 → tries to deduplicate against A (mitigated),
        # exception is raised, finding B is created as new active (not duplicate)
        eng2 = Engagement.objects.create(
            name="Engagement 2",
            product=product,
            target_start=date.today(),
            target_end=date.today(),
            deduplication_on_engagement=False,  # Product-level deduplication
        )

        # The exception will be caught and logged, but finding B will be created as new
        with assertTestImportModelsCreated(self, imports=1, affected_findings=1, created=1):
            import2 = self.import_scan_with_params(
                self.checkmarx_one_format_two,
                scan_type=self.scan_type_checkmarx_one,
                engagement=eng2.id,
                verified=True,
                force_active=True,
                force_verified=True,
            )

        # Get finding B (should be active, not a duplicate because exception was raised)
        test2_id = import2["test"]
        findings2 = self.get_test_findings_api(test2_id)
        self.assert_finding_count_json(1, findings2)
        finding2_id = findings2["results"][0]["id"]
        finding2 = Finding.objects.get(id=finding2_id)
        self.assertTrue(finding2.active, "Finding 2 should be active")
        self.assertFalse(finding2.duplicate, "Finding 2 should NOT be a duplicate (exception was raised)")

        # Step 4: Import again into engagement 3 → should find both A (mitigated) and B (active)
        # as candidates, and deduplicate against B (active), not A (mitigated)
        eng3 = Engagement.objects.create(
            name="Engagement 3",
            product=product,
            target_start=date.today(),
            target_end=date.today(),
            deduplication_on_engagement=False,  # Product-level deduplication
        )

        # The finding is created first, then deduplicated, so created=1 is expected
        with assertTestImportModelsCreated(self, imports=1, affected_findings=1, created=1):
            import3 = self.import_scan_with_params(
                self.checkmarx_one_format_two,
                scan_type=self.scan_type_checkmarx_one,
                engagement=eng3.id,
                verified=True,
                force_active=True,
                force_verified=True,
            )

        # Get finding from engagement 3
        test3_id = import3["test"]
        findings3 = self.get_test_findings_api(test3_id)
        self.assert_finding_count_json(1, findings3)
        finding3_id = findings3["results"][0]["id"]
        finding3 = Finding.objects.get(id=finding3_id)

        # Verify that finding3 is a duplicate of finding2 (active), not finding1 (mitigated)
        self.assertTrue(finding3.duplicate, "Finding 3 should be a duplicate")
        self.assertIsNotNone(finding3.duplicate_finding, "Finding 3 should have a duplicate_finding")
        self.assertEqual(
            finding3.duplicate_finding.id,
            finding2.id,
            "Finding 3 should be duplicate of finding 2 (active), not finding 1 (mitigated)",
        )
        self.assertNotEqual(
            finding3.duplicate_finding.id,
            finding1.id,
            "Finding 3 should NOT be duplicate of finding 1 (mitigated)",
        )

    def test_deduplication_multiple_candidates_mixed_states_unique_id(self):
        """
        Test deduplication with multiple findings having the same unique_id,
        where some are mitigated and some are active. The deduplication should
        skip mitigated ones and use the first active one.

        Real-world scenario:
        1. Import scan → finding A (active)
        2. Mitigate finding A
        3. Import again → exception, finding B created as new active
        4. Import again → exception, finding C created as new active
        5. Mitigate finding B
        6. Import again → should find A (mitigated), B (mitigated), C (active) as candidates,
           and deduplicate against C (active), not A or B (mitigated)

        Related to: https://github.com/DefectDojo/django-DefectDojo/issues/14010
        """
        logger.debug("testing deduplication with multiple candidates in mixed states")

        product = Product.objects.get(id=1)

        # Step 1: Import scan into engagement 1 → finding A (active)
        eng1 = Engagement.objects.create(
            name="Engagement 1",
            product=product,
            target_start=date.today(),
            target_end=date.today(),
            deduplication_on_engagement=False,
        )

        with assertTestImportModelsCreated(self, imports=1, affected_findings=1, created=1):
            import1 = self.import_scan_with_params(
                self.checkmarx_one_format_two,
                scan_type=self.scan_type_checkmarx_one,
                engagement=eng1.id,
                verified=True,
                force_active=True,
                force_verified=True,
            )

        test1_id = import1["test"]
        findings1 = self.get_test_findings_api(test1_id)
        finding1_id = findings1["results"][0]["id"]
        finding1 = Finding.objects.get(id=finding1_id)

        # Step 2: Mitigate finding A
        finding1.active = False
        finding1.is_mitigated = True
        finding1.mitigated = timezone.now()
        finding1.out_of_scope = False
        finding1.false_p = False
        finding1.save(dedupe_option=False)

        # Step 3: Import again into engagement 2 → exception, finding B created as new active
        eng2 = Engagement.objects.create(
            name="Engagement 2",
            product=product,
            target_start=date.today(),
            target_end=date.today(),
            deduplication_on_engagement=False,
        )

        with assertTestImportModelsCreated(self, imports=1, affected_findings=1, created=1):
            import2 = self.import_scan_with_params(
                self.checkmarx_one_format_two,
                scan_type=self.scan_type_checkmarx_one,
                engagement=eng2.id,
                verified=True,
                force_active=True,
                force_verified=True,
            )

        test2_id = import2["test"]
        findings2 = self.get_test_findings_api(test2_id)
        finding2_id = findings2["results"][0]["id"]
        finding2 = Finding.objects.get(id=finding2_id)
        self.assertTrue(finding2.active, "Finding 2 should be active")
        self.assertFalse(finding2.duplicate, "Finding 2 should NOT be a duplicate")

        # Step 4: Import again into engagement 3 → should skip finding1 (mitigated, exception),
        # then deduplicate against finding2 (active), so finding C becomes a duplicate
        eng3 = Engagement.objects.create(
            name="Engagement 3",
            product=product,
            target_start=date.today(),
            target_end=date.today(),
            deduplication_on_engagement=False,
        )

        # The finding is created first, then deduplicated, so created=1 is expected
        with assertTestImportModelsCreated(self, imports=1, affected_findings=1, created=1):
            import3 = self.import_scan_with_params(
                self.checkmarx_one_format_two,
                scan_type=self.scan_type_checkmarx_one,
                engagement=eng3.id,
                verified=True,
                force_active=True,
                force_verified=True,
            )

        test3_id = import3["test"]
        findings3 = self.get_test_findings_api(test3_id)
        finding3_id = findings3["results"][0]["id"]
        finding3 = Finding.objects.get(id=finding3_id)
        # Finding 3 should be a duplicate of finding 2 (active), not finding 1 (mitigated)
        self.assertTrue(finding3.duplicate, "Finding 3 should be a duplicate")
        self.assertEqual(finding3.duplicate_finding.id, finding2.id, "Finding 3 should be duplicate of finding 2 (active)")

        # Step 5: Mitigate finding B
        finding2.active = False
        finding2.is_mitigated = True
        finding2.mitigated = timezone.now()
        finding2.out_of_scope = False
        finding2.false_p = False
        finding2.save(dedupe_option=False)

        # Step 6: Import again into engagement 4 → should find A (mitigated, exception), B (mitigated, exception),
        # C (duplicate, skipped), so finding D is created as new active
        eng4 = Engagement.objects.create(
            name="Engagement 4",
            product=product,
            target_start=date.today(),
            target_end=date.today(),
            deduplication_on_engagement=False,
        )

        # The finding is created first, then deduplicated, so created=1 is expected
        with assertTestImportModelsCreated(self, imports=1, affected_findings=1, created=1):
            import4 = self.import_scan_with_params(
                self.checkmarx_one_format_two,
                scan_type=self.scan_type_checkmarx_one,
                engagement=eng4.id,
                verified=True,
                force_active=True,
                force_verified=True,
            )

        test4_id = import4["test"]
        findings4 = self.get_test_findings_api(test4_id)
        finding4_id = findings4["results"][0]["id"]
        finding4 = Finding.objects.get(id=finding4_id)

        # Since finding3 is a duplicate (excluded from candidates), and finding1 and finding2 are mitigated (exceptions),
        # finding4 should be created as new active (not a duplicate)
        self.assertTrue(finding4.active, "Finding 4 should be active")
        self.assertFalse(finding4.duplicate, "Finding 4 should NOT be a duplicate (all candidates raised exceptions or are duplicates)")

        # Finding4 is not a duplicate because:
        # - finding1 and finding2 are mitigated (exceptions raised)
        # - finding3 is a duplicate (excluded from candidates)
        # So finding4 is created as new active finding

    # import 0 and then reimport 1 with zap4 as extra finding, zap1 closed.
    # - active findings count should be 4
    # - total  findings count should be 5
    # - zap1 is closed, so endpoints should be mitigated
    # - verified is false, so zap4 should not be verified.
    # - existing findings with verified is true should stay verified
    def test_import_0_reimport_1_active_not_verified(self):
        logger.debug("reimporting updated zap xml report, 1 new finding and 1 no longer present, verified=False")

        import0 = self.import_scan_with_params(self.zap_sample0_filename)

        test_id = import0["test"]
        findings = self.get_test_findings_api(test_id)
        self.log_finding_summary_json_api(findings)

        finding_count_before = self.db_finding_count()
        endpoint_count_before = self.db_endpoint_count()
        endpoint_status_count_before_active = self.db_endpoint_status_count(mitigated=False)
        endpoint_status_count_before_mitigated = self.db_endpoint_status_count(mitigated=True)
        notes_count_before = self.db_notes_count()

        # reimport updated report
        with assertTestImportModelsCreated(self, reimports=1, affected_findings=2, created=1, closed=1, untouched=3):
            reimport1 = self.reimport_scan_with_params(test_id, self.zap_sample1_filename, verified=False)

        test_id = reimport1["test"]
        self.assertEqual(test_id, test_id)

        self.get_test_api(test_id)
        findings = self.get_test_findings_api(test_id)
        self.log_finding_summary_json_api(findings)

        # active findings must be equal to those in both reports
        findings = self.get_test_findings_api(test_id)
        self.assert_finding_count_json(4 + 1, findings)

        # verified findings must be equal to those in report 0
        findings = self.get_test_findings_api(test_id, verified=True)
        self.assert_finding_count_json(0, findings)

        findings = self.get_test_findings_api(test_id, verified=False)
        self.assert_finding_count_json(5, findings)

        # the updated scan report has
        # - 1 new finding
        self.assertEqual(finding_count_before + 1, self.db_finding_count())
        # zap4 only uses 2 endpoints that already exist
        self.assertEqual(endpoint_count_before, self.db_endpoint_count())
        # but 2 statuses should be created for those endpoints, 2 statuses for zap1 closed
        self.assertEqual(endpoint_status_count_before_active + 2 - 3, self.db_endpoint_status_count(mitigated=False))
        self.assertEqual(endpoint_status_count_before_mitigated + 2, self.db_endpoint_status_count(mitigated=True))

        # - 1 new note for zap1 being closed now
        self.assertEqual(notes_count_before + 1, self.db_notes_count())

    # import 0 and then reimport 1 with zap4 as extra finding, zap1 closed and then reimport 0 again
    # - active findings count should be 4
    # - total  findings count should be 5
    # - zap1 active, zap4 inactive
    # - zap1 is reactivated but should not have a new sla start date and expiration date
    def test_import_0_reimport_1_active_verified_reimport_0_active_verified_sla_no_restart(self):
        logger.debug("reimporting updated zap xml report, 1 new finding and 1 no longer present, verified=True and then 0 again")

        import0 = self.import_scan_with_params(self.zap_sample0_filename)

        test_id = import0["test"]
        findings = self.get_test_findings_api(test_id)

        for finding in findings["results"]:
            if "Zap1" in finding["title"]:
                zap1_initial_sla_start_date = finding["sla_start_date"]
                zap1_initial_sla_expiration_date = finding["sla_expiration_date"]

        self.log_finding_summary_json_api(findings)

        self.db_finding_count()
        endpoint_count_before = self.db_endpoint_count()
        endpoint_status_count_before_active = self.db_endpoint_status_count(mitigated=False)
        endpoint_status_count_before_mitigated = self.db_endpoint_status_count(mitigated=True)
        notes_count_before = self.db_notes_count()

        reimport1 = self.reimport_scan_with_params(test_id, self.zap_sample1_filename)

        # zap1 should be closed 2 endpoint statuses less, but 2 extra for zap4
        self.assertEqual(endpoint_status_count_before_active - 3 + 2, self.db_endpoint_status_count(mitigated=False))
        self.assertEqual(endpoint_status_count_before_mitigated + 2, self.db_endpoint_status_count(mitigated=True))

        endpoint_status_count_before_active = self.db_endpoint_status_count(mitigated=False)
        endpoint_status_count_before_mitigated = self.db_endpoint_status_count(mitigated=True)

        with assertTestImportModelsCreated(self, reimports=1, affected_findings=2, closed=1, reactivated=1, untouched=3):
            self.reimport_scan_with_params(test_id, self.zap_sample0_filename)

        test_id = reimport1["test"]
        self.assertEqual(test_id, test_id)

        self.get_test_api(test_id)
        findings = self.get_test_findings_api(test_id)
        self.log_finding_summary_json_api(findings)

        # active findings must be equal to those in both reports
        findings = self.get_test_findings_api(test_id)
        self.assert_finding_count_json(4 + 1, findings)

        zap1_ok = False
        zap4_ok = False
        for finding in findings["results"]:
            if "Zap1" in finding["title"]:
                self.assertTrue(finding["active"])
                self.assertEqual(finding["sla_start_date"], zap1_initial_sla_start_date)
                self.assertEqual(finding["sla_expiration_date"], zap1_initial_sla_expiration_date)
                zap1_ok = True
            if "Zap4" in finding["title"]:
                self.assertFalse(finding["active"])
                zap4_ok = True

        self.assertTrue(zap1_ok)
        self.assertTrue(zap4_ok)

        # verified findings must be equal to those in report 0
        findings = self.get_test_findings_api(test_id, verified=True)
        self.assert_finding_count_json(0, findings)

        findings = self.get_test_findings_api(test_id, verified=False)
        self.assert_finding_count_json(5, findings)

        self.assertEqual(endpoint_count_before, self.db_endpoint_count())

        # zap4 should be closed again so 2 mitigated eps, zap1 should be open again so 3 active extra
        self.assertEqual(endpoint_status_count_before_active + 3 - 2, self.db_endpoint_status_count(mitigated=False))
        self.assertEqual(endpoint_status_count_before_mitigated - 3 + 2, self.db_endpoint_status_count(mitigated=True))

        # zap1 was closed and then opened -> 2 notes
        # zap4 was created and then closed -> only 1 note
        self.assertEqual(notes_count_before + 2 + 1, self.db_notes_count())

    # import 0 and then reimport 1 with zap4 as extra finding, zap1 closed and then reimport 0 again
    # - active findings count should be 4
    # - total  findings count should be 5
    # - zap1 active, zap4 inactive
    # - zap1 is reactivated and should have a new sla start date and expiration date since we enabled that flag in the test case
    @patch("django.utils.timezone.now")
    def test_import_0_reimport_1_active_verified_reimport_0_active_verified_sla_restart(self, mock_now):
        fake_now = datetime(2025, 7, 1, tzinfo=zoneinfo.ZoneInfo("UTC"))
        mock_now.return_value = fake_now
        logger.debug("reimporting updated zap xml report, 1 new finding and 1 no longer present, verified=True and then 0 again")

        import0 = self.import_scan_with_params(self.zap_sample0_filename)

        test_id = import0["test"]
        findings = self.get_test_findings_api(test_id)

        for finding in findings["results"]:
            if "Zap1" in finding["title"]:
                finding["sla_start_date"]
                finding["sla_expiration_date"]
                zap1 = Finding.objects.get(id=finding["id"])
                sla_configuration = zap1.get_sla_configuration()
                sla_configuration.restart_sla_on_reactivation = True
                sla_configuration.save()

        self.log_finding_summary_json_api(findings)

        self.db_finding_count()
        endpoint_count_before = self.db_endpoint_count()
        endpoint_status_count_before_active = self.db_endpoint_status_count(mitigated=False)
        endpoint_status_count_before_mitigated = self.db_endpoint_status_count(mitigated=True)
        notes_count_before = self.db_notes_count()

        reimport1 = self.reimport_scan_with_params(test_id, self.zap_sample1_filename)

        # zap1 should be closed 2 endpoint statuses less, but 2 extra for zap4
        self.assertEqual(endpoint_status_count_before_active - 3 + 2, self.db_endpoint_status_count(mitigated=False))
        self.assertEqual(endpoint_status_count_before_mitigated + 2, self.db_endpoint_status_count(mitigated=True))

        endpoint_status_count_before_active = self.db_endpoint_status_count(mitigated=False)
        endpoint_status_count_before_mitigated = self.db_endpoint_status_count(mitigated=True)

        with assertTestImportModelsCreated(self, reimports=1, affected_findings=2, closed=1, reactivated=1, untouched=3):
            self.reimport_scan_with_params(test_id, self.zap_sample0_filename)

        test_id = reimport1["test"]
        self.assertEqual(test_id, test_id)

        self.get_test_api(test_id)
        findings = self.get_test_findings_api(test_id)
        self.log_finding_summary_json_api(findings)

        # active findings must be equal to those in both reports
        findings = self.get_test_findings_api(test_id)
        self.assert_finding_count_json(4 + 1, findings)

        for finding in findings["results"]:
            if "Zap1" in finding["title"]:
                self.assertTrue(finding["active"])
                self.assertEqual(finding["sla_start_date"], fake_now.date().isoformat())
                sla_days = finding["severity"].lower()
                sla_config = Finding.objects.get(id=finding["id"]).test.engagement.product.sla_configuration
                sla_expiration_date = fake_now.date() + relativedelta(days=getattr(sla_config, sla_days))
                self.assertEqual(finding["sla_expiration_date"], sla_expiration_date.isoformat())
            else:
                self.assertIsNone(finding["sla_start_date"])

        # verified findings must be equal to those in report 0
        findings = self.get_test_findings_api(test_id, verified=True)
        self.assert_finding_count_json(0, findings)

        findings = self.get_test_findings_api(test_id, verified=False)
        self.assert_finding_count_json(5, findings)

        self.assertEqual(endpoint_count_before, self.db_endpoint_count())

        # zap4 should be closed again so 2 mitigated eps, zap1 should be open again so 3 active extra
        self.assertEqual(endpoint_status_count_before_active + 3 - 2, self.db_endpoint_status_count(mitigated=False))
        self.assertEqual(endpoint_status_count_before_mitigated - 3 + 2, self.db_endpoint_status_count(mitigated=True))

        # zap1 was closed and then opened -> 2 notes
        # zap4 was created and then closed -> only 1 note
        self.assertEqual(notes_count_before + 2 + 1, self.db_notes_count())

    # import 0 and then reimport 2 with an extra endpoint for zap1
    # - extra endpoint should be present in db
    # - reimport doesn't look at endpoints to match against existing findings
    def test_import_0_reimport_2_extra_endpoint(self):
        logger.debug("reimporting exact same original zap xml report again, with an extra endpoint for zap1")

        import0 = self.import_scan_with_params(self.zap_sample0_filename)

        test_id = import0["test"]
        findings = self.get_test_findings_api(test_id)
        self.log_finding_summary_json_api(findings)

        finding_count_before = self.db_finding_count()
        endpoint_count_before = self.db_endpoint_count()
        endpoint_status_count_before_active = self.db_endpoint_status_count(mitigated=False)
        endpoint_status_count_before_mitigated = self.db_endpoint_status_count(mitigated=True)
        notes_count_before = self.db_notes_count()

        with assertTestImportModelsCreated(self, reimports=1, affected_findings=0, untouched=4):
            reimport2 = self.reimport_scan_with_params(test_id, self.zap_sample2_filename)

        test_id = reimport2["test"]
        self.assertEqual(test_id, test_id)

        findings = self.get_test_findings_api(test_id)
        self.log_finding_summary_json_api(findings)

        # reimported count must match count in xml report
        findings = self.get_test_findings_api(test_id)
        self.assert_finding_count_json(4, findings)

        self.assertEqual(endpoint_count_before + 1, self.db_endpoint_count())
        self.assertEqual(endpoint_status_count_before_active + 1, self.db_endpoint_status_count(mitigated=False))
        self.assertEqual(endpoint_status_count_before_mitigated, self.db_endpoint_status_count(mitigated=True))

        # reimporting the exact same scan shouldn't create any notes
        self.assertEqual(notes_count_before, self.db_notes_count())
        self.assertEqual(finding_count_before, self.db_finding_count())

    # import 0 and then reimport 2 with an extra endpoint for zap1 and then 0 again to remove the extra endpoint again
    # - extra endpoint should no long be present in db
    # - reimport doesn't look at endpoints to match against existing findings
    def test_import_0_reimport_2_extra_endpoint_reimport_0(self):
        logger.debug("reimporting exact same original zap xml report again, with an extra endpoint for zap1")

        # self.log_finding_summary_json_api()

        import0 = self.import_scan_with_params(self.zap_sample0_filename)
        test_id = import0["test"]
        findings = self.get_test_findings_api(test_id)
        self.log_finding_summary_json_api(findings)

        with assertTestImportModelsCreated(self, reimports=1, affected_findings=0, untouched=4):
            reimport2 = self.reimport_scan_with_params(test_id, self.zap_sample2_filename)

        test_id = reimport2["test"]
        self.assertEqual(test_id, test_id)

        findings = self.get_test_findings_api(test_id)
        self.log_finding_summary_json_api(findings)

        finding_count_before = self.db_finding_count()
        endpoint_count_before = self.db_endpoint_count()
        endpoint_status_count_before_active = self.db_endpoint_status_count(mitigated=False)
        endpoint_status_count_before_mitigated = self.db_endpoint_status_count(mitigated=True)
        notes_count_before = self.db_notes_count()

        reimport0 = self.reimport_scan_with_params(test_id, self.zap_sample0_filename)

        test_id = reimport0["test"]
        self.assertEqual(test_id, test_id)

        findings = self.get_test_findings_api(test_id)
        self.log_finding_summary_json_api(findings)

        # reimported count must match count in xml report
        findings = self.get_test_findings_api(test_id)
        self.assert_finding_count_json(4, findings)

        self.assertEqual(endpoint_count_before, self.db_endpoint_count())
        # 1 endpoint was marked as mitigated
        self.assertEqual(endpoint_status_count_before_active - 1, self.db_endpoint_status_count(mitigated=False))
        self.assertEqual(endpoint_status_count_before_mitigated + 1, self.db_endpoint_status_count(mitigated=True))

        # reimporting the exact same scan shouldn't create any notes
        self.assertEqual(notes_count_before, self.db_notes_count())
        self.assertEqual(finding_count_before, self.db_finding_count())

    # import 0 and then reimport 3 with severities changed for zap1 and zap2
    # - reimport will match on severity, so now should create 2 new findings
    # - and close the 2 old findings because they have a different severity
    # - so zap1 + zap2 closed
    # - 2 new findings zap1' and zap2'
    def test_import_0_reimport_3_active_verified(self):
        logger.debug("reimporting updated zap xml report, with different severities for zap2 and zap5")

        import0 = self.import_scan_with_params(self.zap_sample0_filename)

        test_id = import0["test"]
        findings = self.get_test_findings_api(test_id)
        self.log_finding_summary_json_api(findings)

        finding_count_before = self.db_finding_count()
        endpoint_count_before = self.db_endpoint_count()
        endpoint_status_count_before_active = self.db_endpoint_status_count(mitigated=False)
        endpoint_status_count_before_mitigated = self.db_endpoint_status_count(mitigated=True)
        notes_count_before = self.db_notes_count()

        # reimport updated report
        with assertTestImportModelsCreated(self, reimports=1, affected_findings=4, created=2, closed=2, untouched=2):
            reimport1 = self.reimport_scan_with_params(test_id, self.zap_sample3_filename)

        test_id = reimport1["test"]
        self.assertEqual(test_id, test_id)

        self.get_test_api(test_id)
        findings = self.get_test_findings_api(test_id)
        self.log_finding_summary_json_api(findings)
        self.assert_finding_count_json(4 + 2, findings)

        zap2_ok = False
        zap5_ok = False
        for finding in findings["results"]:
            if "Zap2" in finding["title"]:
                self.assertTrue(finding["active"] or finding["severity"] == "Low")
                self.assertTrue(not finding["active"] or finding["severity"] == "Medium")
                zap2_ok = True
            if "Zap5" in finding["title"]:
                self.assertTrue(finding["active"] or finding["severity"] == "Low")
                self.assertTrue(not finding["active"] or finding["severity"] == "Medium")
                zap5_ok = True

        self.assertTrue(zap2_ok)
        self.assertTrue(zap5_ok)

        # verified findings must be equal to those in report 0
        findings = self.get_test_findings_api(test_id, verified=True)
        self.assert_finding_count_json(0 + 0, findings)

        # unverified findings must be equal to those in report 0
        findings = self.get_test_findings_api(test_id, verified=False)
        self.assert_finding_count_json(4 + 2, findings)

        # the updated scan report has
        # - 2 new findings, 2 new endpoints, 2 + 2 new endpoint statuses active, 3 + 3 endpoint statues mitigated due to zap1+2 closed
        self.assertEqual(finding_count_before + 2, self.db_finding_count())
        self.assertEqual(endpoint_count_before, self.db_endpoint_count())
        self.assertEqual(endpoint_status_count_before_active + 3 + 3 - 3 - 3, self.db_endpoint_status_count(mitigated=False))
        self.assertEqual(endpoint_status_count_before_mitigated + 2 + 2, self.db_endpoint_status_count(mitigated=True))

        # - zap2 and zap5 closed
        self.assertEqual(notes_count_before + 2, self.db_notes_count())

    # import 1 and then reimport 2 without closing old findings should result in old findings being closed as the default is True in serializers.py
    # for the UI tests this also works as the default is True in the (re)import methods in this test class
    # - reimport should mitigate the zap1
    def test_import_reimport_without_close_old_findings(self):
        # https://github.com/DefectDojo/django-DefectDojo/pull/12837
        logger.debug("reimporting updated zap xml report and using default value for close_old_findings (True)")

        import1 = self.import_scan_with_params(self.zap_sample1_filename)

        test_id = import1["test"]
        findings = self.get_test_findings_api(test_id)
        self.assert_finding_count_json(4, findings)

        with assertTestImportModelsCreated(self, reimports=1, affected_findings=2, closed=1, created=1, untouched=3):
            reimport1 = self.reimport_scan_with_params(test_id, self.zap_sample2_filename)

        test_id = reimport1["test"]
        self.assertEqual(test_id, test_id)

        findings = self.get_test_findings_api(test_id)
        self.assert_finding_count_json(5, findings)

        mitigated = 0
        not_mitigated = 0
        for finding in findings["results"]:
            logger.debug(finding)
            if finding["is_mitigated"]:
                mitigated += 1
            else:
                not_mitigated += 1
        self.assertEqual(mitigated, 1)
        self.assertEqual(not_mitigated, 4)

    # import 1 and then reimport 2 without closing old findings
    # - reimport should not mitigate the zap1
    def test_import_reimport_with_close_old_findings_false(self):
        logger.debug("reimporting updated zap xml report and keep old findings open")

        import1 = self.import_scan_with_params(self.zap_sample1_filename)

        test_id = import1["test"]
        findings = self.get_test_findings_api(test_id)
        self.assert_finding_count_json(4, findings)

        with assertTestImportModelsCreated(self, reimports=1, affected_findings=1, created=1, untouched=3):
            reimport1 = self.reimport_scan_with_params(test_id, self.zap_sample2_filename, close_old_findings=False)

        test_id = reimport1["test"]
        self.assertEqual(test_id, test_id)

        findings = self.get_test_findings_api(test_id)
        self.assert_finding_count_json(5, findings)

        mitigated = 0
        not_mitigated = 0
        for finding in findings["results"]:
            logger.debug(finding)
            if finding["is_mitigated"]:
                mitigated += 1
            else:
                not_mitigated += 1
        self.assertEqual(mitigated, 0)
        self.assertEqual(not_mitigated, 5)

    # some parsers generate 1 finding for each vulnerable file for each vulnerability
    # i.e
    # #: title                     : sev : file_path
    # 1: CVE-2020-1234 jquery      : 1   : /file1.jar
    # 2: CVE-2020-1234 jquery      : 1   : /file2.jar
    #
    # if we don't filter on file_path, we would find 2 existing findings
    # and the logic below will get confused and just create a new finding
    # and close the two existing ones. including and duplicates.
    #
    def test_import_0_reimport_0_anchore_file_path(self):
        import0 = self.import_scan_with_params(self.anchore_file_name, scan_type=self.scan_type_anchore)

        test_id = import0["test"]

        active_findings_before = self.get_test_findings_api(test_id, active=True)
        self.log_finding_summary_json_api(active_findings_before)

        active_findings_count_before = active_findings_before["count"]
        notes_count_before = self.db_notes_count()

        # reimport exact same report
        with assertTestImportModelsCreated(self, reimports=1, affected_findings=0, untouched=4):
            self.reimport_scan_with_params(test_id, self.anchore_file_name, scan_type=self.scan_type_anchore)

        active_findings_after = self.get_test_findings_api(test_id, active=True)
        self.log_finding_summary_json_api(active_findings_after)
        self.assert_finding_count_json(active_findings_count_before, active_findings_after)

        # reimporting the exact same scan shouldn't create any notes
        self.assertEqual(notes_count_before, self.db_notes_count())

    # import Zap0 with 4 findings
    # set 1 finding to active=False and false_positve=True
    # set 1 finding to active=False and out_of_scope=True
    # set 1 finding to active=False and risk_accepted=True
    # delete 1 finding
    # reimport Zap0 and only 1 finding must be active
    # the other 3 findings manually set to active=False must remain False
    def test_import_reimport_keep_false_positive_and_out_of_scope(self):
        logger.debug("importing zap0 with 4 findings, manually setting 3 findings to active=False, reimporting zap0 must return only 1 finding active=True")

        import0 = self.import_scan_with_params(self.zap_sample0_filename)
        test_id = import0["test"]

        test_api_response = self.get_test_api(test_id)
        product_api_response = self.get_engagement_api(test_api_response["engagement"])
        product_id = product_api_response["product"]

        self.patch_product_api(product_id, {"enable_simple_risk_acceptance": True})

        active_findings_before = self.get_test_findings_api(test_id, active=True)
        self.assert_finding_count_json(4, active_findings_before)

        for finding in active_findings_before["results"]:
            if "Zap1" in finding["title"]:
                self.patch_finding_api(finding["id"], {"active": False,
                                                       "verified": False,
                                                       "false_p": True,
                                                       "out_of_scope": False,
                                                       "risk_accepted": False,
                                                       "is_mitigated": True})
            elif "Zap2" in finding["title"]:
                self.patch_finding_api(finding["id"], {"active": False,
                                                       "verified": False,
                                                       "false_p": False,
                                                       "out_of_scope": True,
                                                       "risk_accepted": False,
                                                       "is_mitigated": True})
            elif "Zap3" in finding["title"]:
                self.patch_finding_api(finding["id"], {"active": False,
                                                       "verified": False,
                                                       "false_p": False,
                                                       "out_of_scope": False,
                                                       "risk_accepted": True,
                                                       "is_mitigated": True})

        active_findings_before = self.get_test_findings_api(test_id, active=True)
        self.assert_finding_count_json(1, active_findings_before)

        for finding in active_findings_before["results"]:
            if "Zap5" in finding["title"]:
                self.delete_finding_api(finding["id"])

        active_findings_before = self.get_test_findings_api(test_id, active=True)
        self.assert_finding_count_json(0, active_findings_before)

        # Zap1, Zap2 and Zap3 are still in the report, so all three are untouched (none is closed).
        with assertTestImportModelsCreated(self, reimports=1, affected_findings=1, created=1, untouched=3):
            reimport0 = self.reimport_scan_with_params(test_id, self.zap_sample0_filename)

        self.assertEqual(reimport0["test"], test_id)

        active_findings_after = self.get_test_findings_api(test_id, active=True)
        self.assert_finding_count_json(1, active_findings_after)

        active_findings_after = self.get_test_findings_api(test_id, active=False)
        self.assert_finding_count_json(3, active_findings_after)

        for finding in active_findings_after["results"]:
            if "Zap1" in finding["title"]:
                self.assertFalse(finding["active"])
                self.assertFalse(finding["verified"])
                self.assertTrue(finding["false_p"])
                self.assertFalse(finding["out_of_scope"])
                self.assertFalse(finding["risk_accepted"])
                self.assertTrue(finding["is_mitigated"])
            elif "Zap2" in finding["title"]:
                self.assertFalse(finding["active"])
                self.assertFalse(finding["verified"])
                self.assertFalse(finding["false_p"])
                self.assertTrue(finding["out_of_scope"])
                self.assertFalse(finding["risk_accepted"])
                self.assertTrue(finding["is_mitigated"])
            elif "Zap3" in finding["title"]:
                self.assertFalse(finding["active"])
                self.assertFalse(finding["verified"])
                self.assertFalse(finding["false_p"])
                self.assertFalse(finding["out_of_scope"])
                self.assertTrue(finding["risk_accepted"])
                self.assertTrue(finding["is_mitigated"])
            elif "Zap5" in finding["title"]:
                self.assertTrue(finding["active"])
                self.assertTrue(finding["verified"])
                self.assertFalse(finding["false_p"])
                self.assertFalse(finding["out_of_scope"])
                self.assertFalse(finding["risk_accepted"])
                self.assertFalse(finding["is_mitigated"])

    def test_reimport_closes_risk_accepted_when_vulnerability_fixed(self):
        """Test that risk-accepted findings are closed when vulnerability no longer in scan"""
        logger.debug("importing zap0, risk accepting zap3, reimporting without zap3, expecting zap3 to be closed")

        # Import Zap0 with 4 findings (Zap1, Zap2, Zap3, Zap5)
        import0 = self.import_scan_with_params(self.zap_sample0_filename)
        test_id = import0["test"]

        # Enable simple risk acceptance
        test_api_response = self.get_test_api(test_id)
        product_api_response = self.get_engagement_api(test_api_response["engagement"])
        product_id = product_api_response["product"]
        self.patch_product_api(product_id, {"enable_simple_risk_acceptance": True})

        # Get all findings and risk accept Zap3
        findings = self.get_test_findings_api(test_id, active=True)
        self.assert_finding_count_json(4, findings)

        zap3_id = None
        for finding in findings["results"]:
            if "Zap3" in finding["title"]:
                # Risk accept via API (sets active=False, risk_accepted=True)
                self.patch_finding_api(finding["id"], {
                    "risk_accepted": True,
                    "active": False,
                })
                zap3_id = finding["id"]
                break

        self.assertIsNotNone(zap3_id, "Zap3 finding should exist")

        # Verify risk acceptance was applied
        finding = self.get_finding_api(zap3_id)
        self.assertTrue(finding["risk_accepted"])
        self.assertFalse(finding["active"])
        self.assertFalse(finding["is_mitigated"])

        # Reimport scan WITHOUT Zap3 (vulnerability is fixed)
        # This should close the risk-accepted finding and remove risk acceptance
        # Zap1, Zap2, and Zap5 are still in the scan, so they are untouched
        with assertTestImportModelsCreated(self, reimports=1, affected_findings=1, closed=1, untouched=3):
            reimport0 = self.reimport_scan_with_params(test_id, self.zap_sample_without_zap3_filename)

        self.assertEqual(reimport0["test"], test_id)

        # Verify Zap3 is now mitigated and risk acceptance removed
        finding = self.get_finding_api(zap3_id)
        self.assertTrue(finding["is_mitigated"], "Finding should be mitigated when vulnerability is fixed")
        self.assertFalse(finding["active"], "Finding should remain inactive")
        self.assertFalse(finding["risk_accepted"], "Risk acceptance should be removed when vulnerability is fixed")

        # Verify note was added explaining the closure
        self.assertIsNotNone(finding.get("notes"))

    def test_reimport_keeps_risk_accepted_when_still_in_scan(self):
        """Test that risk-accepted findings remain risk-accepted when still in scan (Scenario A)"""
        logger.debug("importing zap0, risk accepting zap3, reimporting same scan, expecting zap3 to remain risk-accepted")

        # Import Zap0 with 4 findings (Zap1, Zap2, Zap3, Zap5)
        import0 = self.import_scan_with_params(self.zap_sample0_filename)
        test_id = import0["test"]

        # Enable simple risk acceptance
        test_api_response = self.get_test_api(test_id)
        product_api_response = self.get_engagement_api(test_api_response["engagement"])
        product_id = product_api_response["product"]
        self.patch_product_api(product_id, {"enable_simple_risk_acceptance": True})

        # Get all findings and risk accept Zap3
        findings = self.get_test_findings_api(test_id, active=True)
        self.assert_finding_count_json(4, findings)

        zap3_id = None
        for finding in findings["results"]:
            if "Zap3" in finding["title"]:
                # Risk accept via API (sets active=False, risk_accepted=True)
                self.patch_finding_api(finding["id"], {
                    "risk_accepted": True,
                    "active": False,
                })
                zap3_id = finding["id"]
                break

        self.assertIsNotNone(zap3_id, "Zap3 finding should exist")

        # Verify risk acceptance was applied
        finding = self.get_finding_api(zap3_id)
        self.assertTrue(finding["risk_accepted"])
        self.assertFalse(finding["active"])
        self.assertFalse(finding["is_mitigated"])

        # Reimport SAME scan (Zap3 is still present in scan)
        # The risk-accepted finding should remain risk-accepted (NOT closed)
        with assertTestImportModelsCreated(self, reimports=1, untouched=4):
            reimport0 = self.reimport_scan_with_params(test_id, self.zap_sample0_filename)

        self.assertEqual(reimport0["test"], test_id)

        # Verify Zap3 is still risk-accepted (NOT closed)
        finding = self.get_finding_api(zap3_id)
        self.assertTrue(finding["risk_accepted"], "Finding should remain risk-accepted when still in scan")
        self.assertFalse(finding["active"], "Finding should remain inactive")
        self.assertFalse(finding["is_mitigated"], "Finding should NOT be mitigated when still risk-accepted and present in scan")

    # import gitlab_dep_scan_components_filename with 6 findings
    # findings 1, 2 and 3 have the same component_name (golang.org/x/crypto) and the same CVE (CVE-2020-29652), but different component_version
    # findings 4 and 5 have the same component_name (golang.org/x/text) and the same CVE (CVE-2020-14040), but different component_version
    # finding 6 is different ("unique") from the others
    #
    # reimport gitlab_dep_scan_components_filename and the same 6 finding must be active
    #
    # the previous hashcode calculation for GitLab Dependency Scanning would ignore component_name and component_version,
    # which during the reimport would close findings 2, 3 and 5, because it would only check the finding's title and CVE
    #
    # since a project can have multiples versions (component_version) of the same dependency (component_name),
    # we must consider each finding unique, otherwise we would lose valid information
    def test_import_6_reimport_6_gitlab_dep_scan_component_name_and_version(self):

        import0 = self.import_scan_with_params(self.gitlab_dep_scan_components_filename,
                                               scan_type=self.scan_type_gtlab_dep_scan,
                                               minimum_severity="Info")
        test_id = import0["test"]
        active_findings_before = self.get_test_findings_api(test_id, active=True)
        self.assert_finding_count_json(6, active_findings_before)

        with assertTestImportModelsCreated(self, reimports=1, affected_findings=0, created=0, untouched=6):
            self.reimport_scan_with_params(test_id,
                                                       self.gitlab_dep_scan_components_filename,
                                                       scan_type=self.scan_type_gtlab_dep_scan,
                                                       minimum_severity="Info")

        active_findings_after = self.get_test_findings_api(test_id, active=True)
        self.assert_finding_count_json(6, active_findings_after)

        count = 0
        for finding in active_findings_after["results"]:
            if finding["component_version"] == "v0.0.0-20190219172222-a4c6cb3142f2" or finding["component_version"] == "v0.0.0-20190308221718-c2843e01d9a2" or finding["component_version"] == "v0.0.0-20200302210943-78000ba7a073":
                self.assertEqual("CVE-2020-29652: Nil Pointer Dereference", finding["title"])
                self.assertEqual("CVE-2020-29652", finding["vulnerability_ids"][0]["vulnerability_id"])
                self.assertEqual("golang.org/x/crypto", finding["component_name"])
                count += 1
            elif finding["component_version"] == "v0.3.0" or finding["component_version"] == "v0.3.2":
                self.assertEqual("CVE-2020-14040: Loop With Unreachable Exit Condition (Infinite Loop)", finding["title"])
                self.assertEqual("CVE-2020-14040", finding["vulnerability_ids"][0]["vulnerability_id"])
                self.assertEqual("golang.org/x/text", finding["component_name"])
                count += 1

        self.assertEqual(5, count)

    # import clair scan, testing:
    # parameter endpoint_to_add: each imported finding should be related to endpoint with id=1
    # close_old_findings functionality: secony (empty) import should close all findings from the first import
    def test_import_param_close_old_findings_with_additional_endpoint(self):
        logger.debug("importing clair report with additional endpoint")
        with assertTestImportModelsCreated(self, imports=1, affected_findings=4, created=4):
            import0 = self.import_scan_with_params(self.clair_few_findings, scan_type=self.scan_type_clair, endpoint_to_add=1)

        test_id = import0["test"]
        test = self.get_test(test_id)
        findings = self.get_test_findings_api(test_id)
        self.log_finding_summary_json_api(findings)
        # imported count must match count in the report
        self.assert_finding_count_json(4, findings)

        # imported findings should be active in the engagement
        engagement_findings = Finding.objects.filter(test__engagement_id=1, test__test_type=test.test_type, active=True, is_mitigated=False)
        self.assertEqual(engagement_findings.count(), 4)

        self.check_endpoints(engagement_findings)

        # reimport empty report to close old findings
        with assertTestImportModelsCreated(self, imports=1, affected_findings=4, closed=4):
            self.import_scan_with_params(self.clair_empty, scan_type=self.scan_type_clair, close_old_findings=True, endpoint_to_add=1)

        # all findings from import0 should be closed now
        engagement_findings_count = Finding.objects.filter(test__engagement_id=1, test__test_type=test.test_type, active=True, is_mitigated=False).count()
        self.assertEqual(engagement_findings_count, 0)

    # import clair scan, testing:
    # parameter endpoint_to_add: each imported finding should be related to endpoint with id=1
    # close_old_findings functionality: secony (empty) import should not close all findings from the first import as we rely on the default value of close_old_findings=False
    def test_import_param_close_old_findings_default_with_additional_endpoint(self):
        logger.debug("importing clair report with additional endpoint")
        with assertTestImportModelsCreated(self, imports=1, affected_findings=4, created=4):
            import0 = self.import_scan_with_params(self.clair_few_findings, scan_type=self.scan_type_clair, endpoint_to_add=1)

        test_id = import0["test"]
        test = self.get_test(test_id)
        findings = self.get_test_findings_api(test_id)
        self.log_finding_summary_json_api(findings)
        # imported count must match count in the report
        self.assert_finding_count_json(4, findings)

        # imported findings should be active in the engagement
        engagement_findings = Finding.objects.filter(test__engagement_id=1, test__test_type=test.test_type, active=True, is_mitigated=False)
        self.assertEqual(engagement_findings.count(), 4)

        # findings should have only one endpoint, added with endpoint_to_add
        self.check_endpoints(engagement_findings)

        # reimport empty report with no explicit close_old_findings parameter should not close old findings
        with assertTestImportModelsCreated(self, imports=1, affected_findings=0, closed=0):
            self.import_scan_with_params(self.clair_empty, scan_type=self.scan_type_clair, endpoint_to_add=1)

        # all findings from import0 should be closed now
        engagement_findings_count = Finding.objects.filter(test__engagement_id=1, test__test_type=test.test_type, active=True, is_mitigated=False).count()
        self.assertEqual(engagement_findings_count, 4)

    # close_old_findings functionality: second (empty) import should close all findings from the first import when setting the same service
    def test_import_param_close_old_findings_with_same_service(self):
        logger.debug("importing clair report with same service")
        with assertTestImportModelsCreated(self, imports=1, affected_findings=4, created=4):
            import0 = self.import_scan_with_params(self.clair_few_findings, scan_type=self.scan_type_clair, service="service_1")

        test_id = import0["test"]
        test = self.get_test(test_id)
        findings = self.get_test_findings_api(test_id)
        self.log_finding_summary_json_api(findings)
        # imported count must match count in the report
        self.assert_finding_count_json(4, findings)

        # imported findings should be active in the engagement
        engagement_findings = Finding.objects.filter(test__engagement_id=1, test__test_type=test.test_type, active=True, is_mitigated=False)
        self.assertEqual(engagement_findings.count(), 4)

        # reimport empty report to close old findings
        with assertTestImportModelsCreated(self, imports=1, affected_findings=4, closed=4):
            self.import_scan_with_params(self.clair_empty, scan_type=self.scan_type_clair, close_old_findings=True, service="service_1")

        # all findings from import0 should be closed now
        engagement_findings_count = Finding.objects.filter(test__engagement_id=1, test__test_type=test.test_type, active=True, is_mitigated=False).count()
        self.assertEqual(engagement_findings_count, 0)

    # close_old_findings functionality: second (empty) import should not close findings from the first import when setting different services
    def test_import_param_close_old_findings_with_different_services(self):
        logger.debug("importing clair report with different services")
        with assertTestImportModelsCreated(self, imports=1, affected_findings=4, created=4):
            import0 = self.import_scan_with_params(self.clair_few_findings, scan_type=self.scan_type_clair, service="service_1")

        test_id = import0["test"]
        test = self.get_test(test_id)
        findings = self.get_test_findings_api(test_id)
        self.log_finding_summary_json_api(findings)
        # imported count must match count in the report
        self.assert_finding_count_json(4, findings)

        # imported findings should be active in the engagement
        engagement_findings = Finding.objects.filter(test__engagement_id=1, test__test_type=test.test_type, active=True, is_mitigated=False)
        self.assertEqual(engagement_findings.count(), 4)

        # reimport empty report to close old findings
        with assertTestImportModelsCreated(self, imports=1, affected_findings=0, closed=0):
            self.import_scan_with_params(self.clair_empty, scan_type=self.scan_type_clair, close_old_findings=True, service="service_2")

        # no findings from import0 should be closed now
        engagement_findings_count = Finding.objects.filter(test__engagement_id=1, test__test_type=test.test_type, active=True, is_mitigated=False).count()
        self.assertEqual(engagement_findings_count, 4)

    # close_old_findings functionality: second (empty) import should not close findings from the first import when setting a service in the first import but none in the second import
    def test_import_param_close_old_findings_with_and_without_service_1(self):
        with assertTestImportModelsCreated(self, imports=1, affected_findings=4, created=4):
            import0 = self.import_scan_with_params(self.clair_few_findings, scan_type=self.scan_type_clair, service="service_1")

        test_id = import0["test"]
        test = self.get_test(test_id)
        findings = self.get_test_findings_api(test_id)
        self.log_finding_summary_json_api(findings)
        # imported count must match count in the report
        self.assert_finding_count_json(4, findings)

        # imported findings should be active in the engagement
        engagement_findings = Finding.objects.filter(test__engagement_id=1, test__test_type=test.test_type, active=True, is_mitigated=False)
        self.assertEqual(engagement_findings.count(), 4)

        # reimport empty report to close old findings
        with assertTestImportModelsCreated(self, imports=1, affected_findings=0, closed=0):
            self.import_scan_with_params(self.clair_empty, scan_type=self.scan_type_clair, close_old_findings=True, service=None)

        # no findings from import0 should be closed now
        engagement_findings_count = Finding.objects.filter(test__engagement_id=1, test__test_type=test.test_type, active=True, is_mitigated=False).count()
        self.assertEqual(engagement_findings_count, 4)

    # close_old_findings functionality: second (empty) import should not close findings from the first import when setting no service in the first import but one in the second import
    def test_import_param_close_old_findings_with_and_without_service_2(self):
        with assertTestImportModelsCreated(self, imports=1, affected_findings=4, created=4):
            import0 = self.import_scan_with_params(self.clair_few_findings, scan_type=self.scan_type_clair, close_old_findings=True, service=None)

        test_id = import0["test"]
        test = self.get_test(test_id)
        findings = self.get_test_findings_api(test_id)
        self.log_finding_summary_json_api(findings)
        # imported count must match count in the report
        self.assert_finding_count_json(4, findings)

        # imported findings should be active in the engagement
        engagement_findings = Finding.objects.filter(test__engagement_id=1, test__test_type=test.test_type, active=True, is_mitigated=False)
        self.assertEqual(engagement_findings.count(), 4)

        # reimport empty report
        with assertTestImportModelsCreated(self, imports=1, affected_findings=0, closed=0):
            self.import_scan_with_params(self.clair_empty, scan_type=self.scan_type_clair, close_old_findings=True, service="service_2")

        # no findings from import0 should be closed now
        engagement_findings_count = Finding.objects.filter(test__engagement_id=1, test__test_type=test.test_type, active=True, is_mitigated=False).count()
        self.assertEqual(engagement_findings_count, 4)

    # close_old_findings functionality: second import to different engagement with different service should not close findings from the first engagement
    def test_reimport_close_old_findings_different_engagements_different_services(self):
        logger.debug("importing clair report with service A into engagement 1")
        with assertTestImportModelsCreated(self, imports=1, affected_findings=4, created=4):
            import1 = self.import_scan_with_params(self.clair_few_findings, scan_type=self.scan_type_clair, engagement=1, service="service_A")

        test_id = import1["test"]
        test = self.get_test(test_id)
        findings = self.get_test_findings_api(test_id)
        self.log_finding_summary_json_api(findings)
        # imported count must match count in the report
        self.assert_finding_count_json(4, findings)

        # imported findings should be active in engagement 1
        engagement1_findings = Finding.objects.filter(test__engagement_id=1, test__test_type=test.test_type, active=True, is_mitigated=False)
        self.assertEqual(engagement1_findings.count(), 4)

        # reimporting the same report into the same test with a different service should not close any findings and create 4 new findings
        self.reimport_scan_with_params(test_id, self.clair_few_findings, scan_type=self.scan_type_clair, service="service_B")

        engagement1_active_finding_count = Finding.objects.filter(test__engagement_id=1, test__test_type=test.test_type, active=True, is_mitigated=False)
        self.assertEqual(engagement1_active_finding_count.count(), 8)
        engagement1_mitigated_finding_count = Finding.objects.filter(test__engagement_id=1, test__test_type=test.test_type, active=False, is_mitigated=True)
        self.assertEqual(engagement1_mitigated_finding_count.count(), 0)
        # verify findings from engagement 1 are still the same (not mitigated/closed)
        for finding in engagement1_active_finding_count:
            self.assertTrue(finding.active)
            self.assertFalse(finding.is_mitigated)

        # reimporting an empty report with service A should close all findings from the first import, but not the reimported ones with service B
        self.reimport_scan_with_params(test_id, self.clair_empty, scan_type=self.scan_type_clair, service="service_A")

        engagement1_active_finding_count = Finding.objects.filter(test__engagement_id=1, test__test_type=test.test_type, active=True, is_mitigated=False)
        self.assertEqual(engagement1_active_finding_count.count(), 4)
        engagement1_mitigated_finding_count = Finding.objects.filter(test__engagement_id=1, test__test_type=test.test_type, active=False, is_mitigated=True)
        self.assertEqual(engagement1_mitigated_finding_count.count(), 4)

        for finding in engagement1_active_finding_count:
            self.assertTrue(finding.active)
            self.assertFalse(finding.is_mitigated)
            self.assertEqual(finding.service, "service_B")

        for finding in engagement1_mitigated_finding_count:
            self.assertFalse(finding.active)
            self.assertTrue(finding.is_mitigated)
            self.assertEqual(finding.service, "service_A")

        # reimporting an empty report with service B should close all findings from the second  import, and not reopen any findings
        self.reimport_scan_with_params(test_id, self.clair_empty, scan_type=self.scan_type_clair, service="service_B")

        engagement1_active_finding_count = Finding.objects.filter(test__engagement_id=1, test__test_type=test.test_type, active=True, is_mitigated=False)
        self.assertEqual(engagement1_active_finding_count.count(), 0)
        engagement1_mitigated_finding_count = Finding.objects.filter(test__engagement_id=1, test__test_type=test.test_type, active=False, is_mitigated=True)
        self.assertEqual(engagement1_mitigated_finding_count.count(), 8)

        for finding in engagement1_mitigated_finding_count:
            self.assertFalse(finding.active)
            self.assertTrue(finding.is_mitigated)

        # reimporting a report with findings and service A should reopen the 4findings with service_A but leave the findings with service_B closed.
        self.reimport_scan_with_params(test_id, self.clair_few_findings, scan_type=self.scan_type_clair, service="service_A")

        engagement1_active_finding_count = Finding.objects.filter(test__engagement_id=1, test__test_type=test.test_type, active=True, is_mitigated=False)
        self.assertEqual(engagement1_active_finding_count.count(), 4)
        engagement1_mitigated_finding_count = Finding.objects.filter(test__engagement_id=1, test__test_type=test.test_type, active=False, is_mitigated=True)
        self.assertEqual(engagement1_mitigated_finding_count.count(), 4)

        for finding in engagement1_active_finding_count:
            self.assertTrue(finding.active)
            self.assertFalse(finding.is_mitigated)
            self.assertEqual(finding.service, "service_A")

        for finding in engagement1_mitigated_finding_count:
            self.assertFalse(finding.active)
            self.assertTrue(finding.is_mitigated)
            self.assertEqual(finding.service, "service_B")

    def test_import_reimport_generic(self):
        """
        This test do a basic import and re-import of a generic JSON report

        This test is useful because some features are only activated in generic JSON format
        """
        import0 = self.import_scan_with_params(self.generic_filename_with_file, scan_type="Generic Findings Import")

        test_id = import0["test"]

        # reimport exact same report
        with assertTestImportModelsCreated(self, reimports=1, untouched=1):
            reimport0 = self.reimport_scan_with_params(test_id, self.generic_filename_with_file, scan_type="Generic Findings Import")

        test_id2 = reimport0["test"]
        self.assertEqual(test_id, test_id2)

        findings = self.get_test_findings_api(test_id)
        self.log_finding_summary_json_api(findings)

        # reimported count must match count in xml report
        # we set verified=False in this reimport, but currently DD does not update this flag, so it's still True from previous import
        findings = self.get_test_findings_api(test_id, verified=True)
        self.assert_finding_count_json(0, findings)

        # inversely, we should see no findings with verified=False
        findings = self.get_test_findings_api(test_id, verified=False)
        self.assert_finding_count_json(1, findings)

    def test_import_nuclei_emptyc(self):
        """
        This test do a basic import of Nuclei report with no vulnerability

        This test is useful because Nuclei use jsonl for his format so it can generate empty files.
        It tests the condition limit of loading an empty file.
        """
        import0 = self.import_scan_with_params(self.nuclei_empty, scan_type="Nuclei Scan")

        test_id = import0["test"]

        reimport0 = self.reimport_scan_with_params(test_id, self.nuclei_empty, scan_type="Nuclei Scan")

        test_id2 = reimport0["test"]
        self.assertEqual(test_id, test_id2)

    @parameterized.expand(
        [
            ("Test False Positive Status (Endpoint Status)", {"false_positive": True}, "status_finding"),
            ("Test Out of Scope Status (Endpoint Status)", {"out_of_scope": True}, "status_finding"),
            ("Test Risk Accepted Status (Endpoint Status)", {"risk_accepted": True}, "status_finding"),
            ("Test False Positive Status (Locations)", {"status": "FalsePositive"}, "locations"),
            ("Test Out of Scope Status (Locations)", {"status": "OutOfScope"}, "locations"),
            ("Test Risk Accepted Status (Locations)", {"status": "RiskAccepted"}, "locations"),
        ],
    )
    def test_import_reimport_endpoint_where_eps_reactivation_skips_special_status(self, label: str, special_status_fields: dict, m2m_key: str):
        """
        When Findings are set to False Positive, Out of Scope, or Risk Accepted, they are not reactivated
        because these statuses are often set by humans. The same needs to apply for the Endpoint Status as
        they are an extension of the finding being partially mitigated.
        """
        if settings.V3_FEATURE_LOCATIONS:
            # TODO: Delete this after the move to Locations
            if m2m_key == "status_finding":
                # This test will fail for endpoint statuses with locations enabled
                # return early here
                return
            context = {
                "auditor": User.objects.get(username="admin"),
                "audit_time": timezone.now(),
            }
        # TODO: Delete this after the move to Locations
        else:
            if m2m_key == "locations":
                # This test will fail for locations with locations disabled
                # return early here
                return
            context = {
                "mitigated": True,
                "mitigated_by": User.objects.get(username="admin"),
                "mitigated_time": timezone.now(),
            }
        # Now start the test
        with assertTestImportModelsCreated(self, imports=1, affected_findings=1, created=1):
            import0 = self.import_scan_with_params(
                self.gitlab_dast_file_name, self.scan_type_gitlab_dast, active=True, verified=True,
            )
        test_id = import0["test"]
        findings = self.get_test_findings_api(test_id)
        self.assert_finding_count_json(1, findings)
        finding = Finding.objects.get(id=findings["results"][0]["id"])
        # Get the related objects on the finding
        related_obects = getattr(finding, m2m_key).all()
        self.assertEqual(len(related_obects), 1)
        # Update the related objects with the special status fields
        related_objects_context = {**context, **special_status_fields}
        related_obects.update(**related_objects_context)
        # Reimport the same file
        reimport0 = self.reimport_scan_with_params(
            test_id, self.gitlab_dast_file_name, scan_type=self.scan_type_gitlab_dast,
        )
        test_id = reimport0["test"]
        findings = self.get_test_findings_api(test_id)
        self.assert_finding_count_json(1, findings)
        finding = Finding.objects.get(id=findings["results"][0]["id"])
        # Get the related objects on the finding
        related_obects = getattr(finding, m2m_key).all()
        self.assertEqual(len(related_obects), 1)
        related_object = related_obects.first()
        # Ensure the status is the same as the baseline
        for key, value in related_objects_context.items():
            self.assertEqual(getattr(related_object, key), value)

    def test_import_reimport_endpoint_where_eps_date_is_different(self):
        endpoint_count_before = self.db_endpoint_count()
        endpoint_status_count_before_active = self.db_endpoint_status_count(mitigated=False)
        endpoint_status_count_before_mitigated = self.db_endpoint_status_count(mitigated=True)

        with assertTestImportModelsCreated(self, imports=1, affected_findings=1, created=1):
            import0 = self.import_scan_with_params(self.gitlab_dast_file_name,
                                                   self.scan_type_gitlab_dast,
                                                   active=True,
                                                   verified=True)

        test_id = import0["test"]

        findings = self.get_test_findings_api(test_id)
        self.log_finding_summary_json_api(findings)
        self.assert_finding_count_json(1, findings)

        test = self.get_test_api(test_id)["id"]
        finding = Finding.objects.filter(test__engagement_id=1, test=test).first()

        original_date = self.get_first_import_date(finding)
        self.assertTrue(original_date)

        self.assertEqual(endpoint_count_before + 1, self.db_endpoint_count())
        self.assertEqual(endpoint_status_count_before_active + 1, self.db_endpoint_status_count(mitigated=False))
        self.assertEqual(endpoint_status_count_before_mitigated, self.db_endpoint_status_count(mitigated=True))

        reimport0 = self.reimport_scan_with_params(test_id,
                                                   self.gitlab_dast_file_name,
                                                   scan_type=self.scan_type_gitlab_dast)
        test_id = reimport0["test"]

        findings = self.get_test_findings_api(test_id)
        self.log_finding_summary_json_api(findings)
        self.assert_finding_count_json(1, findings)

        finding = Finding.objects.filter(test__engagement_id=1, test=test).first()

        reimported_date = self.get_first_import_date(finding)

        self.assertEqual(original_date, reimported_date)

        self.assertEqual(endpoint_count_before + 1, self.db_endpoint_count())
        self.assertEqual(endpoint_status_count_before_active + 1, self.db_endpoint_status_count(mitigated=False))
        self.assertEqual(endpoint_status_count_before_mitigated, self.db_endpoint_status_count(mitigated=True))

    # test handling of vulnerability ids with import
    def test_import_reimport_vulnerability_ids(self):

        import0 = self.import_scan_with_params(self.anchore_grype_file_name, scan_type=self.anchore_grype_scan_type)

        test_id = import0["test"]
        test = Test.objects.get(id=test_id)
        findings = Finding.objects.filter(test=test)
        self.assertEqual(4, len(findings))
        self.assertEqual("GHSA-v6rh-hp5x-86rv", findings[3].cve)
        self.assertEqual(2, len(findings[3].vulnerability_ids))
        self.assertEqual("GHSA-v6rh-hp5x-86rv", findings[3].vulnerability_ids[0])
        self.assertEqual("CVE-2021-44420", findings[3].vulnerability_ids[1])

        test_type = Test_Type.objects.get(name=self.anchore_grype_scan_type)
        reimport_test = Test(
            engagement=test.engagement,
            test_type=test_type,
            scan_type=self.anchore_grype_scan_type,
            target_start=datetime.now(timezone.get_current_timezone()),
            target_end=datetime.now(timezone.get_current_timezone()),
        )
        reimport_test.save()

        self.reimport_scan_with_params(reimport_test.id, self.anchore_grype_file_name, scan_type=self.anchore_grype_scan_type)
        findings = Finding.objects.filter(test=reimport_test)
        self.assertEqual(4, len(findings))
        self.assertEqual("GHSA-v6rh-hp5x-86rv", findings[3].cve)
        self.assertEqual(2, len(findings[3].vulnerability_ids))
        self.assertEqual("GHSA-v6rh-hp5x-86rv", findings[3].vulnerability_ids[0])
        self.assertEqual("CVE-2021-44420", findings[3].vulnerability_ids[1])

    def test_import_reimport_clear_vulnerability_ids(self):
        """Test that vulnerability IDs are cleared when reimporting with no IDs"""
        # Import scan with vulnerability IDs
        import0 = self.import_scan_with_params(self.anchore_grype_file_name_with_ids_fabricated, scan_type=self.anchore_grype_scan_type)

        test_id = import0["test"]
        test = Test.objects.get(id=test_id)
        findings = Finding.objects.filter(test=test)
        self.assertEqual(1, len(findings))
        finding = findings[0]
        self.assertEqual("GHSA-v6rh-hp5x-86rv", finding.cve)
        self.assertEqual(2, len(finding.vulnerability_ids))
        self.assertEqual("GHSA-v6rh-hp5x-86rv", finding.vulnerability_ids[0])
        self.assertEqual("CVE-2021-44420", finding.vulnerability_ids[1])

        # Reimport with no vulnerability IDs - should clear existing IDs
        test_type = Test_Type.objects.get(name=self.anchore_grype_scan_type)
        reimport_test = Test(
            engagement=test.engagement,
            test_type=test_type,
            scan_type=self.anchore_grype_scan_type,
            target_start=datetime.now(timezone.get_current_timezone()),
            target_end=datetime.now(timezone.get_current_timezone()),
        )
        reimport_test.save()

        self.reimport_scan_with_params(reimport_test.id, self.anchore_grype_file_name_no_ids_fabricated, scan_type=self.anchore_grype_scan_type)
        findings = Finding.objects.filter(test=reimport_test)
        self.assertEqual(1, len(findings))
        finding = findings[0]
        # After clearing, only the primary vuln_id should remain (GHSA-v6rh-hp5x-86rv)
        # because the parser always includes the primary vulnerability.id
        self.assertEqual("GHSA-v6rh-hp5x-86rv", finding.cve)
        self.assertEqual(1, len(finding.vulnerability_ids))
        self.assertEqual("GHSA-v6rh-hp5x-86rv", finding.vulnerability_ids[0])

    def test_import_reimport_change_vulnerability_ids(self):
        """Test that vulnerability IDs are updated when reimporting with different IDs"""
        # Import scan with initial vulnerability IDs
        import0 = self.import_scan_with_params(self.anchore_grype_file_name_with_ids_fabricated, scan_type=self.anchore_grype_scan_type)

        test_id = import0["test"]
        test = Test.objects.get(id=test_id)
        findings = Finding.objects.filter(test=test)
        self.assertEqual(1, len(findings))
        finding = findings[0]
        self.assertEqual("GHSA-v6rh-hp5x-86rv", finding.cve)
        self.assertEqual(2, len(finding.vulnerability_ids))
        self.assertEqual("GHSA-v6rh-hp5x-86rv", finding.vulnerability_ids[0])
        self.assertEqual("CVE-2021-44420", finding.vulnerability_ids[1])

        # Reimport with different vulnerability IDs - should update existing IDs
        test_type = Test_Type.objects.get(name=self.anchore_grype_scan_type)
        reimport_test = Test(
            engagement=test.engagement,
            test_type=test_type,
            scan_type=self.anchore_grype_scan_type,
            target_start=datetime.now(timezone.get_current_timezone()),
            target_end=datetime.now(timezone.get_current_timezone()),
        )
        reimport_test.save()

        self.reimport_scan_with_params(reimport_test.id, self.anchore_grype_file_name_different_ids_fabricated, scan_type=self.anchore_grype_scan_type)
        findings = Finding.objects.filter(test=reimport_test)
        self.assertEqual(1, len(findings))
        finding = findings[0]
        self.assertEqual("GHSA-v6rh-hp5x-86rv", finding.cve)
        self.assertEqual(3, len(finding.vulnerability_ids))
        self.assertEqual("GHSA-v6rh-hp5x-86rv", finding.vulnerability_ids[0])
        self.assertEqual("CVE-2021-1234", finding.vulnerability_ids[1])
        self.assertEqual("CVE-2021-5678", finding.vulnerability_ids[2])

    def test_import_reimport_fix_available(self):
        import0 = self.import_scan_with_params(self.anchore_grype_file_name_fix_not_available, scan_type=self.anchore_grype_scan_type)
        test_id = import0["test"]
        test = Test.objects.get(id=test_id)
        findings = Finding.objects.filter(test=test)
        self.assertEqual(1, len(findings))
        self.assertEqual(False, findings[0].fix_available)
        self.assertEqual(None, findings[0].fix_version)

        test_type = Test_Type.objects.get(name=self.anchore_grype_scan_type)
        reimport_test = Test(
            engagement=test.engagement,
            test_type=test_type,
            scan_type=self.anchore_grype_scan_type,
            target_start=datetime.now(timezone.get_current_timezone()),
            target_end=datetime.now(timezone.get_current_timezone()),
        )
        reimport_test.save()
        self.reimport_scan_with_params(reimport_test.id, self.anchore_grype_file_name_fix_available, scan_type=self.anchore_grype_scan_type)
        findings = Finding.objects.filter(test=reimport_test)
        self.assertEqual(1, len(findings))
        self.assertEqual(True, findings[0].fix_available)
        self.assertEqual("1.2.3", findings[0].fix_version)

    def test_reimport_sets_fix_available_since_on_matched_finding(self):
        import0 = self.import_scan_with_params(self.anchore_grype_file_name_fix_not_available, scan_type=self.anchore_grype_scan_type)
        test_id = import0["test"]
        finding = Finding.objects.get(test_id=test_id)
        self.assertFalse(finding.fix_available)
        self.assertIsNone(finding.fix_available_since)

        self.reimport_scan_with_params(test_id, self.anchore_grype_file_name_fix_available, scan_type=self.anchore_grype_scan_type)
        finding = Finding.objects.get(test_id=test_id)
        self.assertTrue(finding.fix_available)
        self.assertIsNotNone(finding.fix_available_since)
        since = finding.fix_available_since

        # Reimporting the same report again leaves the timestamp alone.
        self.reimport_scan_with_params(test_id, self.anchore_grype_file_name_fix_available, scan_type=self.anchore_grype_scan_type)
        self.assertEqual(since, Finding.objects.get(test_id=test_id).fix_available_since)

        # A report without the fix clears it again.
        self.reimport_scan_with_params(test_id, self.anchore_grype_file_name_fix_not_available, scan_type=self.anchore_grype_scan_type)
        self.assertIsNone(Finding.objects.get(test_id=test_id).fix_available_since)

    def test_import_history_reactivated_and_untouched_findings_do_not_mix(self):
        import0 = self.import_scan_with_params(self.generic_import_1, scan_type=self.scan_type_generic)
        test_id = import0["test"]
        # reimport the second report
        self.reimport_scan_with_params(test_id, self.generic_import_2, scan_type=self.scan_type_generic)
        # reimport the first report again
        self.reimport_scan_with_params(test_id, self.generic_import_1, scan_type=self.scan_type_generic)
        # Passing this test means an exception does not occur

    def test_dynamic_parsing_field_set_to_true(self):
        # Test that a generic finding import creates a new test type
        # with the dynamically_generated field set to True
        import0 = self.import_scan_with_params(self.generic_import_1, scan_type=self.scan_type_generic)
        test_id = import0["test"]
        # Fetch the test from the DB to access the test type
        test = Test.objects.get(id=test_id)
        self.assertTrue(test.test_type.dynamically_generated)

    def test_dynamic_parsing_field_set_to_false(self):
        # Test that a ZAP import does not create a new test type
        # and that the dynamically_generated field set to False
        import0 = self.import_scan_with_params(self.zap_sample0_filename)
        test_id = import0["test"]
        # Fetch the test from the DB to access the test type
        test = Test.objects.get(id=test_id)
        self.assertFalse(test.test_type.dynamically_generated)

    def test_false_positive_status_applied_after_reimport(self):
        # Test that checkmarx one with a file that has one open finding, and one false positive finding
        import0 = self.import_scan_with_params(self.checkmarx_one_open_and_false_positive, scan_type=self.scan_type_checkmarx_one, active=None, verified=None)
        test_id = import0["test"]
        active_finding_before = self.get_test_findings_api(test_id, active=True)
        false_p_finding_before = self.get_test_findings_api(test_id, false_p=True)
        # Make sure we get the expeceted results
        self.assertEqual(1, active_finding_before.get("count", 0))
        self.assertEqual(1, false_p_finding_before.get("count", 0))
        # reimport the next report that sets the active finding to false positive
        self.reimport_scan_with_params(test_id, self.checkmarx_one_two_false_positive, scan_type=self.scan_type_checkmarx_one)
        active_finding_after = self.get_test_findings_api(test_id, active=True)
        false_p_finding_after = self.get_test_findings_api(test_id, false_p=True)
        # Make sure we get the expeceted results
        self.assertEqual(0, active_finding_after.get("count", 0))
        self.assertEqual(2, false_p_finding_after.get("count", 0))

    def check_endpoints(self, engagement_findings):
        # findings should have only one location, added with endpoint_to_add
        if settings.V3_FEATURE_LOCATIONS:
            for finding in engagement_findings:
                self.assertEqual(finding.locations.count(), 1)
                self.assertEqual(finding.locations.first().location.id, 1)
        else:
            # TODO: Delete this after the move to Locations
            for finding in engagement_findings:
                self.assertEqual(finding.endpoints.count(), 1)
                self.assertEqual(finding.endpoints.first().id, 1)

    def get_first_import_date(self, finding):
        # TODO: Delete this after the move to Locations
        if not settings.V3_FEATURE_LOCATIONS:
            self.assertEqual(finding.status_finding.count(), 1)
            return finding.status_finding.first().date
        self.assertEqual(finding.locations.count(), 1)
        return finding.locations.first().created


@versioned_fixtures
class ImportReimportTestAPI(DojoAPITestCase, ImportReimportMixin):
    fixtures = ["dojo_testdata.json"]

    def __init__(self, *args, **kwargs):
        # super(ImportReimportMixin, self).__init__(*args, **kwargs)
        ImportReimportMixin.__init__(self, *args, **kwargs)
        # DojoAPITestCase.__init__(*args, **kwargs)
        super().__init__(*args, **kwargs)

    def setUp(self):
        testuser = User.objects.get(username="admin")
        testuser.usercontactinfo.block_execution = True
        testuser.usercontactinfo.save()
        self.login_as_admin()
        # self.url = reverse(self.viewname + '-list')

    # Statistics only available in API Response
    # One testcase covering intial import, closing during reimport and reactivating during reimport

    # import 0 and then reimport 1 with zap4 as extra finding, zap1 closed and then reimport 0 again
    # - active findings count should be 4
    # - total  findings count should be 5
    # - zap1 active, zap4 inactive
    def test_import_0_reimport_1_active_verified_reimport_0_active_verified_statistics(self):
        logger.debug("reimporting updated zap xml report, 1 new finding and 1 no longer present, verified=True and then 0 again")

        import0 = self.import_scan_with_params(self.zap_sample0_filename)

        self.assertEqual(import0["statistics"], {
            "after": {
                "info": {"active": 0, "verified": 0, "duplicate": 0, "false_p": 0, "out_of_scope": 0, "is_mitigated": 0, "risk_accepted": 0, "total": 0},
                "low": {"active": 3, "verified": 0, "duplicate": 0, "false_p": 0, "out_of_scope": 0, "is_mitigated": 0, "risk_accepted": 0, "total": 3},
                "medium": {"active": 1, "verified": 0, "duplicate": 0, "false_p": 0, "out_of_scope": 0, "is_mitigated": 0, "risk_accepted": 0, "total": 1},
                "high": {"active": 0, "verified": 0, "duplicate": 0, "false_p": 0, "out_of_scope": 0, "is_mitigated": 0, "risk_accepted": 0, "total": 0},
                "critical": {"active": 0, "verified": 0, "duplicate": 0, "false_p": 0, "out_of_scope": 0, "is_mitigated": 0, "risk_accepted": 0, "total": 0},
                "total": {"active": 4, "verified": 0, "duplicate": 0, "false_p": 0, "out_of_scope": 0, "is_mitigated": 0, "risk_accepted": 0, "total": 4},
            },
        })

        test_id = import0["test"]
        reimport1 = self.reimport_scan_with_params(test_id, self.zap_sample1_filename)

        self.assertEqual(reimport1["statistics"], {
            "after": {
                "critical": {"active": 0, "duplicate": 0, "false_p": 0, "is_mitigated": 0, "out_of_scope": 0, "risk_accepted": 0, "total": 0, "verified": 0},
                "high": {"active": 0, "duplicate": 0, "false_p": 0, "is_mitigated": 0, "out_of_scope": 0, "risk_accepted": 0, "total": 0, "verified": 0},
                "info": {"active": 0, "duplicate": 0, "false_p": 0, "is_mitigated": 0, "out_of_scope": 0, "risk_accepted": 0, "total": 0, "verified": 0},
                "low": {"active": 3, "duplicate": 0, "false_p": 0, "is_mitigated": 1, "out_of_scope": 0, "risk_accepted": 0, "total": 4, "verified": 0},
                "medium": {"active": 1, "duplicate": 0, "false_p": 0, "is_mitigated": 0, "out_of_scope": 0, "risk_accepted": 0, "total": 1, "verified": 0},
                "total": {"active": 4, "duplicate": 0, "false_p": 0, "is_mitigated": 1, "out_of_scope": 0, "risk_accepted": 0, "total": 5, "verified": 0}},
            "before": {
                "critical": {"active": 0, "duplicate": 0, "false_p": 0, "is_mitigated": 0, "out_of_scope": 0, "risk_accepted": 0, "total": 0, "verified": 0},
                "high": {"active": 0, "duplicate": 0, "false_p": 0, "is_mitigated": 0, "out_of_scope": 0, "risk_accepted": 0, "total": 0, "verified": 0},
                "info": {"active": 0, "duplicate": 0, "false_p": 0, "is_mitigated": 0, "out_of_scope": 0, "risk_accepted": 0, "total": 0, "verified": 0},
                "low": {"active": 3, "duplicate": 0, "false_p": 0, "is_mitigated": 0, "out_of_scope": 0, "risk_accepted": 0, "total": 3, "verified": 0},
                "medium": {"active": 1, "duplicate": 0, "false_p": 0, "is_mitigated": 0, "out_of_scope": 0, "risk_accepted": 0, "total": 1, "verified": 0},
                "total": {"active": 4, "duplicate": 0, "false_p": 0, "is_mitigated": 0, "out_of_scope": 0, "risk_accepted": 0, "total": 4, "verified": 0}},
            "delta": {
                "closed": {
                    "critical": {"active": 0, "duplicate": 0, "false_p": 0, "is_mitigated": 0, "out_of_scope": 0, "risk_accepted": 0, "total": 0, "verified": 0},
                    "high": {"active": 0, "duplicate": 0, "false_p": 0, "is_mitigated": 0, "out_of_scope": 0, "risk_accepted": 0, "total": 0, "verified": 0},
                    "info": {"active": 0, "duplicate": 0, "false_p": 0, "is_mitigated": 0, "out_of_scope": 0, "risk_accepted": 0, "total": 0, "verified": 0},
                    "low": {"active": 0, "duplicate": 0, "false_p": 0, "is_mitigated": 1, "out_of_scope": 0, "risk_accepted": 0, "total": 1, "verified": 0},
                    "medium": {"active": 0, "duplicate": 0, "false_p": 0, "is_mitigated": 0, "out_of_scope": 0, "risk_accepted": 0, "total": 0, "verified": 0},
                    "total": {"active": 0, "duplicate": 0, "false_p": 0, "is_mitigated": 1, "out_of_scope": 0, "risk_accepted": 0, "total": 1, "verified": 0}},
                "created": {
                    "critical": {"active": 0, "duplicate": 0, "false_p": 0, "is_mitigated": 0, "out_of_scope": 0, "risk_accepted": 0, "total": 0, "verified": 0},
                    "high": {"active": 0, "duplicate": 0, "false_p": 0, "is_mitigated": 0, "out_of_scope": 0, "risk_accepted": 0, "total": 0, "verified": 0},
                    "info": {"active": 0, "duplicate": 0, "false_p": 0, "is_mitigated": 0, "out_of_scope": 0, "risk_accepted": 0, "total": 0, "verified": 0},
                    "low": {"active": 1, "duplicate": 0, "false_p": 0, "is_mitigated": 0, "out_of_scope": 0, "risk_accepted": 0, "total": 1, "verified": 0},
                    "medium": {"active": 0, "duplicate": 0, "false_p": 0, "is_mitigated": 0, "out_of_scope": 0, "risk_accepted": 0, "total": 0, "verified": 0},
                    "total": {"active": 1, "duplicate": 0, "false_p": 0, "is_mitigated": 0, "out_of_scope": 0, "risk_accepted": 0, "total": 1, "verified": 0}},
                "untouched": {
                    "critical": {"active": 0, "duplicate": 0, "false_p": 0, "is_mitigated": 0, "out_of_scope": 0, "risk_accepted": 0, "total": 0, "verified": 0},
                    "high": {"active": 0, "duplicate": 0, "false_p": 0, "is_mitigated": 0, "out_of_scope": 0, "risk_accepted": 0, "total": 0, "verified": 0},
                    "info": {"active": 0, "duplicate": 0, "false_p": 0, "is_mitigated": 0, "out_of_scope": 0, "risk_accepted": 0, "total": 0, "verified": 0},
                    "low": {"active": 2, "duplicate": 0, "false_p": 0, "is_mitigated": 0, "out_of_scope": 0, "risk_accepted": 0, "total": 2, "verified": 0},
                    "medium": {"active": 1, "duplicate": 0, "false_p": 0, "is_mitigated": 0, "out_of_scope": 0, "risk_accepted": 0, "total": 1, "verified": 0},
                    "total": {"active": 3, "duplicate": 0, "false_p": 0, "is_mitigated": 0, "out_of_scope": 0, "risk_accepted": 0, "total": 3, "verified": 0}},
                "reactivated": {
                    "critical": {"active": 0, "duplicate": 0, "false_p": 0, "is_mitigated": 0, "out_of_scope": 0, "risk_accepted": 0, "total": 0, "verified": 0},
                    "high": {"active": 0, "duplicate": 0, "false_p": 0, "is_mitigated": 0, "out_of_scope": 0, "risk_accepted": 0, "total": 0, "verified": 0},
                    "info": {"active": 0, "duplicate": 0, "false_p": 0, "is_mitigated": 0, "out_of_scope": 0, "risk_accepted": 0, "total": 0, "verified": 0},
                    "low": {"active": 0, "duplicate": 0, "false_p": 0, "is_mitigated": 0, "out_of_scope": 0, "risk_accepted": 0, "total": 0, "verified": 0},
                    "medium": {"active": 0, "duplicate": 0, "false_p": 0, "is_mitigated": 0, "out_of_scope": 0, "risk_accepted": 0, "total": 0, "verified": 0},
                    "total": {"active": 0, "duplicate": 0, "false_p": 0, "is_mitigated": 0, "out_of_scope": 0, "risk_accepted": 0, "total": 0, "verified": 0}},
            },
        })

        with assertTestImportModelsCreated(self, reimports=1, affected_findings=2, closed=1, reactivated=1, untouched=3):
            reimport0 = self.reimport_scan_with_params(test_id, self.zap_sample0_filename)

        self.assertEqual(reimport0["statistics"], {
            "after": {
                "critical": {"active": 0, "duplicate": 0, "false_p": 0, "is_mitigated": 0, "out_of_scope": 0, "risk_accepted": 0, "total": 0, "verified": 0},
                "high": {"active": 0, "duplicate": 0, "false_p": 0, "is_mitigated": 0, "out_of_scope": 0, "risk_accepted": 0, "total": 0, "verified": 0},
                "info": {"active": 0, "duplicate": 0, "false_p": 0, "is_mitigated": 0, "out_of_scope": 0, "risk_accepted": 0, "total": 0, "verified": 0},
                "low": {"active": 3, "duplicate": 0, "false_p": 0, "is_mitigated": 1, "out_of_scope": 0, "risk_accepted": 0, "total": 4, "verified": 0},
                "medium": {"active": 1, "duplicate": 0, "false_p": 0, "is_mitigated": 0, "out_of_scope": 0, "risk_accepted": 0, "total": 1, "verified": 0},
                "total": {"active": 4, "duplicate": 0, "false_p": 0, "is_mitigated": 1, "out_of_scope": 0, "risk_accepted": 0, "total": 5, "verified": 0}},
            "before": {
                "critical": {"active": 0, "duplicate": 0, "false_p": 0, "is_mitigated": 0, "out_of_scope": 0, "risk_accepted": 0, "total": 0, "verified": 0},
                "high": {"active": 0, "duplicate": 0, "false_p": 0, "is_mitigated": 0, "out_of_scope": 0, "risk_accepted": 0, "total": 0, "verified": 0},
                "info": {"active": 0, "duplicate": 0, "false_p": 0, "is_mitigated": 0, "out_of_scope": 0, "risk_accepted": 0, "total": 0, "verified": 0},
                "low": {"active": 3, "duplicate": 0, "false_p": 0, "is_mitigated": 1, "out_of_scope": 0, "risk_accepted": 0, "total": 4, "verified": 0},
                "medium": {"active": 1, "duplicate": 0, "false_p": 0, "is_mitigated": 0, "out_of_scope": 0, "risk_accepted": 0, "total": 1, "verified": 0},
                "total": {"active": 4, "duplicate": 0, "false_p": 0, "is_mitigated": 1, "out_of_scope": 0, "risk_accepted": 0, "total": 5, "verified": 0}},
            "delta": {
                "closed": {
                    "critical": {"active": 0, "duplicate": 0, "false_p": 0, "is_mitigated": 0, "out_of_scope": 0, "risk_accepted": 0, "total": 0, "verified": 0},
                    "high": {"active": 0, "duplicate": 0, "false_p": 0, "is_mitigated": 0, "out_of_scope": 0, "risk_accepted": 0, "total": 0, "verified": 0},
                    "info": {"active": 0, "duplicate": 0, "false_p": 0, "is_mitigated": 0, "out_of_scope": 0, "risk_accepted": 0, "total": 0, "verified": 0},
                    "low": {"active": 0, "duplicate": 0, "false_p": 0, "is_mitigated": 1, "out_of_scope": 0, "risk_accepted": 0, "total": 1, "verified": 0},
                    "medium": {"active": 0, "duplicate": 0, "false_p": 0, "is_mitigated": 0, "out_of_scope": 0, "risk_accepted": 0, "total": 0, "verified": 0},
                    "total": {"active": 0, "duplicate": 0, "false_p": 0, "is_mitigated": 1, "out_of_scope": 0, "risk_accepted": 0, "total": 1, "verified": 0}},
                "created": {
                    "critical": {"active": 0, "duplicate": 0, "false_p": 0, "is_mitigated": 0, "out_of_scope": 0, "risk_accepted": 0, "total": 0, "verified": 0},
                    "high": {"active": 0, "duplicate": 0, "false_p": 0, "is_mitigated": 0, "out_of_scope": 0, "risk_accepted": 0, "total": 0, "verified": 0},
                    "info": {"active": 0, "duplicate": 0, "false_p": 0, "is_mitigated": 0, "out_of_scope": 0, "risk_accepted": 0, "total": 0, "verified": 0},
                    "low": {"active": 0, "duplicate": 0, "false_p": 0, "is_mitigated": 0, "out_of_scope": 0, "risk_accepted": 0, "total": 0, "verified": 0},
                    "medium": {"active": 0, "duplicate": 0, "false_p": 0, "is_mitigated": 0, "out_of_scope": 0, "risk_accepted": 0, "total": 0, "verified": 0},
                    "total": {"active": 0, "duplicate": 0, "false_p": 0, "is_mitigated": 0, "out_of_scope": 0, "risk_accepted": 0, "total": 0, "verified": 0}},
                "untouched": {
                    "critical": {"active": 0, "duplicate": 0, "false_p": 0, "is_mitigated": 0, "out_of_scope": 0, "risk_accepted": 0, "total": 0, "verified": 0},
                    "high": {"active": 0, "duplicate": 0, "false_p": 0, "is_mitigated": 0, "out_of_scope": 0, "risk_accepted": 0, "total": 0, "verified": 0},
                    "info": {"active": 0, "duplicate": 0, "false_p": 0, "is_mitigated": 0, "out_of_scope": 0, "risk_accepted": 0, "total": 0, "verified": 0},
                    "low": {"active": 2, "duplicate": 0, "false_p": 0, "is_mitigated": 0, "out_of_scope": 0, "risk_accepted": 0, "total": 2, "verified": 0},
                    "medium": {"active": 1, "duplicate": 0, "false_p": 0, "is_mitigated": 0, "out_of_scope": 0, "risk_accepted": 0, "total": 1, "verified": 0},
                    "total": {"active": 3, "duplicate": 0, "false_p": 0, "is_mitigated": 0, "out_of_scope": 0, "risk_accepted": 0, "total": 3, "verified": 0}},
                "reactivated": {
                    "critical": {"active": 0, "duplicate": 0, "false_p": 0, "is_mitigated": 0, "out_of_scope": 0, "risk_accepted": 0, "total": 0, "verified": 0},
                    "high": {"active": 0, "duplicate": 0, "false_p": 0, "is_mitigated": 0, "out_of_scope": 0, "risk_accepted": 0, "total": 0, "verified": 0},
                    "info": {"active": 0, "duplicate": 0, "false_p": 0, "is_mitigated": 0, "out_of_scope": 0, "risk_accepted": 0, "total": 0, "verified": 0},
                    "low": {"active": 1, "duplicate": 0, "false_p": 0, "is_mitigated": 0, "out_of_scope": 0, "risk_accepted": 0, "total": 1, "verified": 0},
                    "medium": {"active": 0, "duplicate": 0, "false_p": 0, "is_mitigated": 0, "out_of_scope": 0, "risk_accepted": 0, "total": 0, "verified": 0},
                    "total": {"active": 1, "duplicate": 0, "false_p": 0, "is_mitigated": 0, "out_of_scope": 0, "risk_accepted": 0, "total": 1, "verified": 0}},
            },
        })

    # without import history, there are no delta statistics
    @override_settings(TRACK_IMPORT_HISTORY=False)
    def test_import_0_reimport_1_active_verified_reimport_0_active_verified_statistics_no_history(self):
        logger.debug("reimporting updated zap xml report, 1 new finding and 1 no longer present, verified=True and then 0 again")

        import0 = self.import_scan_with_params(self.zap_sample0_filename)

        self.assertEqual(import0["statistics"], {
            "after": {
                "info": {"active": 0, "verified": 0, "duplicate": 0, "false_p": 0, "out_of_scope": 0, "is_mitigated": 0, "risk_accepted": 0, "total": 0},
                "low": {"active": 3, "verified": 0, "duplicate": 0, "false_p": 0, "out_of_scope": 0, "is_mitigated": 0, "risk_accepted": 0, "total": 3},
                "medium": {"active": 1, "verified": 0, "duplicate": 0, "false_p": 0, "out_of_scope": 0, "is_mitigated": 0, "risk_accepted": 0, "total": 1},
                "high": {"active": 0, "verified": 0, "duplicate": 0, "false_p": 0, "out_of_scope": 0, "is_mitigated": 0, "risk_accepted": 0, "total": 0},
                "critical": {"active": 0, "verified": 0, "duplicate": 0, "false_p": 0, "out_of_scope": 0, "is_mitigated": 0, "risk_accepted": 0, "total": 0},
                "total": {"active": 4, "verified": 0, "duplicate": 0, "false_p": 0, "out_of_scope": 0, "is_mitigated": 0, "risk_accepted": 0, "total": 4},
            },
        })

        test_id = import0["test"]

        reimport1 = self.reimport_scan_with_params(test_id, self.zap_sample1_filename)

        self.assertEqual(reimport1["statistics"], {
            "before": {
                "info": {"active": 0, "verified": 0, "duplicate": 0, "false_p": 0, "out_of_scope": 0, "is_mitigated": 0, "risk_accepted": 0, "total": 0},
                "low": {"active": 3, "verified": 0, "duplicate": 0, "false_p": 0, "out_of_scope": 0, "is_mitigated": 0, "risk_accepted": 0, "total": 3},
                "medium": {"active": 1, "verified": 0, "duplicate": 0, "false_p": 0, "out_of_scope": 0, "is_mitigated": 0, "risk_accepted": 0, "total": 1},
                "high": {"active": 0, "verified": 0, "duplicate": 0, "false_p": 0, "out_of_scope": 0, "is_mitigated": 0, "risk_accepted": 0, "total": 0},
                "critical": {"active": 0, "verified": 0, "duplicate": 0, "false_p": 0, "out_of_scope": 0, "is_mitigated": 0, "risk_accepted": 0, "total": 0},
                "total": {"active": 4, "verified": 0, "duplicate": 0, "false_p": 0, "out_of_scope": 0, "is_mitigated": 0, "risk_accepted": 0, "total": 4},
            },
            "after": {
                "info": {"active": 0, "verified": 0, "duplicate": 0, "false_p": 0, "out_of_scope": 0, "is_mitigated": 0, "risk_accepted": 0, "total": 0},
                "low": {"active": 3, "verified": 0, "duplicate": 0, "false_p": 0, "out_of_scope": 0, "is_mitigated": 1, "risk_accepted": 0, "total": 4},
                "medium": {"active": 1, "verified": 0, "duplicate": 0, "false_p": 0, "out_of_scope": 0, "is_mitigated": 0, "risk_accepted": 0, "total": 1},
                "high": {"active": 0, "verified": 0, "duplicate": 0, "false_p": 0, "out_of_scope": 0, "is_mitigated": 0, "risk_accepted": 0, "total": 0},
                "critical": {"active": 0, "verified": 0, "duplicate": 0, "false_p": 0, "out_of_scope": 0, "is_mitigated": 0, "risk_accepted": 0, "total": 0},
                "total": {"active": 4, "verified": 0, "duplicate": 0, "false_p": 0, "out_of_scope": 0, "is_mitigated": 1, "risk_accepted": 0, "total": 5},
            },
        })

        with assertTestImportModelsCreated(self, reimports=0, affected_findings=0, closed=0, reactivated=0, untouched=0):
            reimport0 = self.reimport_scan_with_params(test_id, self.zap_sample0_filename)

        self.assertEqual(reimport0["statistics"], {
            "before": {
                "info": {"active": 0, "verified": 0, "duplicate": 0, "false_p": 0, "out_of_scope": 0, "is_mitigated": 0, "risk_accepted": 0, "total": 0},
                "low": {"active": 3, "verified": 0, "duplicate": 0, "false_p": 0, "out_of_scope": 0, "is_mitigated": 1, "risk_accepted": 0, "total": 4},
                "medium": {"active": 1, "verified": 0, "duplicate": 0, "false_p": 0, "out_of_scope": 0, "is_mitigated": 0, "risk_accepted": 0, "total": 1},
                "high": {"active": 0, "verified": 0, "duplicate": 0, "false_p": 0, "out_of_scope": 0, "is_mitigated": 0, "risk_accepted": 0, "total": 0},
                "critical": {"active": 0, "verified": 0, "duplicate": 0, "false_p": 0, "out_of_scope": 0, "is_mitigated": 0, "risk_accepted": 0, "total": 0},
                "total": {"active": 4, "verified": 0, "duplicate": 0, "false_p": 0, "out_of_scope": 0, "is_mitigated": 1, "risk_accepted": 0, "total": 5},
            },
            "after": {
                "info": {"active": 0, "verified": 0, "duplicate": 0, "false_p": 0, "out_of_scope": 0, "is_mitigated": 0, "risk_accepted": 0, "total": 0},
                "low": {"active": 3, "verified": 0, "duplicate": 0, "false_p": 0, "out_of_scope": 0, "is_mitigated": 1, "risk_accepted": 0, "total": 4},
                "medium": {"active": 1, "verified": 0, "duplicate": 0, "false_p": 0, "out_of_scope": 0, "is_mitigated": 0, "risk_accepted": 0, "total": 1},
                "high": {"active": 0, "verified": 0, "duplicate": 0, "false_p": 0, "out_of_scope": 0, "is_mitigated": 0, "risk_accepted": 0, "total": 0},
                "critical": {"active": 0, "verified": 0, "duplicate": 0, "false_p": 0, "out_of_scope": 0, "is_mitigated": 0, "risk_accepted": 0, "total": 0},
                "total": {"active": 4, "verified": 0, "duplicate": 0, "false_p": 0, "out_of_scope": 0, "is_mitigated": 1, "risk_accepted": 0, "total": 5},
            },
        })
    # Reimport tests to test Scan_Date logic (usecase not supported on UI)

    # reimport zap scan without dates (non existing test, so import is called inside DD)
    # - reimport
    # - no scan_date overrides date not set by parser
    def test_reimport_default_scan_date_parser_not_sets_date(self):
        logger.debug("importing zap xml report with date set by parser")
        with assertTestImportModelsCreated(self, imports=1, affected_findings=4, created=4):
            import0 = self.reimport_scan_with_params(None, self.zap_sample0_filename, active=False, verified=False,
                product_name=PRODUCT_NAME_DEFAULT, engagement=None, engagement_name=ENGAGEMENT_NAME_DEFAULT, product_type_name=PRODUCT_TYPE_NAME_DEFAULT, auto_create_context=True)

        test_id = import0["test"]
        findings = self.get_test_findings_api(test_id, active=False, verified=False)
        self.log_finding_summary_json_api(findings)

        # Get the date
        date = findings["results"][0]["date"]
        self.assertEqual(date, str(timezone.localtime(timezone.now()).date()))

    # reimport acunetix scan with dates (non existing test, so import is called inside DD)
    # - reimport
    # - deafult scan_date (today) does not overrides date set by parser
    def test_reimport_default_scan_date_parser_sets_date(self):
        logger.debug("importing original acunetix xml report")
        with assertTestImportModelsCreated(self, imports=1, affected_findings=1, created=1):
            import0 = self.reimport_scan_with_params(None, self.acunetix_file_name, scan_type=self.scan_type_acunetix, active=False, verified=False,
                product_name=PRODUCT_NAME_DEFAULT, engagement=None, engagement_name=ENGAGEMENT_NAME_DEFAULT, product_type_name=PRODUCT_TYPE_NAME_DEFAULT, auto_create_context=True)

        test_id = import0["test"]
        findings = self.get_test_findings_api(test_id, active=False, verified=False)
        self.log_finding_summary_json_api(findings)

        # Get the date
        date = findings["results"][0]["date"]
        self.assertEqual(date, "2018-09-24")

    # reimport zap scan without dates (non existing test, so import is called inside DD)
    # - reimport
    # - set scan_date overrides date not set by parser
    def test_reimport_set_scan_date_parser_not_sets_date(self):
        logger.debug("importing original zap xml report")
        with assertTestImportModelsCreated(self, imports=1, affected_findings=4, created=4):
            import0 = self.reimport_scan_with_params(None, self.zap_sample0_filename, active=False, verified=False, scan_date="2006-12-26",
                            product_name=PRODUCT_NAME_DEFAULT, engagement=None, engagement_name=ENGAGEMENT_NAME_DEFAULT, product_type_name=PRODUCT_TYPE_NAME_DEFAULT, auto_create_context=True)

        test_id = import0["test"]
        findings = self.get_test_findings_api(test_id, active=False, verified=False)
        self.log_finding_summary_json_api(findings)

        # Get the date
        date = findings["results"][0]["date"]
        self.assertEqual(date, "2006-12-26")

    # reimport acunetix scan with dates (non existing test, so import is called inside DD)
    # - reimport
    # - set scan_date overrides date set by parser
    def test_reimport_set_scan_date_parser_sets_date(self):
        logger.debug("importing acunetix xml report with date set by parser")
        with assertTestImportModelsCreated(self, imports=1, affected_findings=1, created=1):
            import0 = self.reimport_scan_with_params(None, self.acunetix_file_name, scan_type=self.scan_type_acunetix, active=False, verified=False, scan_date="2006-12-26",
                            product_name=PRODUCT_NAME_DEFAULT, engagement=None, engagement_name=ENGAGEMENT_NAME_DEFAULT, product_type_name=PRODUCT_TYPE_NAME_DEFAULT, auto_create_context=True)

        test_id = import0["test"]
        findings = self.get_test_findings_api(test_id, active=False, verified=False)
        self.log_finding_summary_json_api(findings)

        # Get the date
        date = findings["results"][0]["date"]
        self.assertEqual(date, "2006-12-26")

    def test_reimport_auto_create_does_not_close_findings_in_existing_test(self):
        """
        Regression test for #14363: when reimport with auto_create_context=True creates
        a brand new test, close_old_findings must not close findings from other tests in
        the same engagement scope.

        The serializer now forces close_old_findings=False when calling DefaultImporter
        in this path. Without the fix, all 4 findings from the pre-existing test would be
        incorrectly closed.
        """
        product_type, _ = Product_Type.objects.get_or_create(name="PT CloseOld AutoCreate")
        product, _ = Product.objects.get_or_create(
            name="P CloseOld AutoCreate",
            description="test",
            prod_type=product_type,
        )
        engagement = Engagement.objects.create(
            name="E CloseOld AutoCreate",
            product=product,
            target_start=timezone.now(),
            target_end=timezone.now(),
        )

        acunetix_many_findings = get_unit_tests_scans_path("acunetix") / "many_findings.xml"

        # Step 1: import 4 findings into an existing test (test1) in the engagement.
        # minimum_severity="Info" is required to include all 4 findings in the file.
        import1 = self.import_scan_with_params(
            acunetix_many_findings,
            scan_type=self.scan_type_acunetix,
            engagement=engagement.id,
            minimum_severity="Info",
        )
        test1_id = import1["test"]
        self.assert_finding_count_json(4, self.get_test_findings_api(test1_id, active=True))

        # Step 2: call the reimport endpoint with auto_create_context=True and a
        # different test_title so a new test is created.  close_old_findings=True
        # is the value a caller would pass (and the reimport default); the serializer
        # must suppress it when auto-creating a new test.  The scan uses a different
        # file so its hash codes don't overlap with test1's findings, meaning the
        # bug would close all 4 of test1's findings if the fix were reverted.
        self.reimport_scan_with_params(
            None,
            self.acunetix_file_name,
            scan_type=self.scan_type_acunetix,
            test_title="Brand New Test From Reimport",
            product_name="P CloseOld AutoCreate",
            engagement_name="E CloseOld AutoCreate",
            product_type_name="PT CloseOld AutoCreate",
            auto_create_context=True,
            close_old_findings=True,
        )

        # Step 3: test1's 4 findings must all still be active
        self.assert_finding_count_json(4, self.get_test_findings_api(test1_id, active=True))

    @override_settings(
        IMPORT_REIMPORT_DEDUPE_BATCH_SIZE=200,
        IMPORT_REIMPORT_MATCH_BATCH_SIZE=200,
    )
    def test_batch_reimport_large_bandit_file(self):
        """
        Test that batch reimport produces identical results to non-batch mode (which we simulate via large max batch size setting).

        Step 1: Import scan (baseline), assess active count, duplicate count
        Step 2: Reimport scan (same test), assess active count, duplicate count
        Step 3: Import scan in NEW engagement with batch_size=50, assess active and duplicate equal to step 1
        Step 4: Reimport scan in same new engagement (batch_size=50), assess active and duplicate equal to step 2
        """
        # Step 1: Baseline import (default batch size)
        # Create engagement first and set deduplication_on_engagement before import
        product_type1, _ = Product_Type.objects.get_or_create(name="PT Bandit Baseline")
        product1, _ = Product.objects.get_or_create(name="P Bandit Baseline", description="test product", prod_type=product_type1)
        engagement1 = Engagement.objects.create(
            name="E Bandit Baseline",
            product=product1,
            target_start=timezone.now(),
            target_end=timezone.now(),
        )
        engagement1.deduplication_on_engagement = True
        engagement1.save()
        engagement1_id = engagement1.id

        import1 = self.import_scan_with_params(
            self.bandit_large_file,
            scan_type=self.scan_type_bandit,
            engagement=engagement1_id,
            product_type_name=None,
            product_name=None,
            engagement_name=None,
            auto_create_context=False,
        )
        test1_id = import1["test"]

        # Assess step 1: active count, duplicate count
        step1_active = Finding.objects.filter(
            test__engagement_id=engagement1_id,
            active=True,
            duplicate=False,
        ).count()
        step1_duplicate = Finding.objects.filter(
            test__engagement_id=engagement1_id,
            duplicate=True,
        ).count()

        # Assert step 1 specific counts
        # Each assertion is wrapped in its own subTest so that if one fails, the others still run.
        # This allows us to see all count mismatches in a single test run, making it easier to fix
        # all incorrect expected values at once rather than fixing them one at a time.
        with self.subTest(step=1, metric="active"):
            self.assertEqual(step1_active, 213, "Step 1 active count")
        with self.subTest(step=1, metric="duplicate"):
            self.assertEqual(step1_duplicate, 1, "Step 1 duplicate count")

        # Step 2: Reimport scan (same test)
        self.reimport_scan_with_params(
            test1_id,
            self.bandit_large_file,
            scan_type=self.scan_type_bandit,
        )

        # Assess step 2: active count, duplicate count
        step2_active = Finding.objects.filter(
            test__engagement_id=engagement1_id,
            active=True,
            duplicate=False,
        ).count()
        step2_duplicate = Finding.objects.filter(
            test__engagement_id=engagement1_id,
            duplicate=True,
        ).count()

        # Assert step 2 specific counts
        # Each assertion is wrapped in its own subTest so that if one fails, the others still run.
        # This allows us to see all count mismatches in a single test run, making it easier to fix
        # all incorrect expected values at once rather than fixing them one at a time.
        with self.subTest(step=2, metric="active"):
            self.assertEqual(step2_active, 213, "Step 2 active count")
        with self.subTest(step=2, metric="duplicate"):
            self.assertEqual(step2_duplicate, 1, "Step 2 duplicate count")

        # Step 3: Import scan in NEW engagement with batch_size=50
        with override_settings(
            IMPORT_REIMPORT_DEDUPE_BATCH_SIZE=50,
            IMPORT_REIMPORT_MATCH_BATCH_SIZE=50,
        ):
            # Create engagement first and set deduplication_on_engagement before import
            product_type2, _ = Product_Type.objects.get_or_create(name="PT Bandit Batch")
            product2, _ = Product.objects.get_or_create(name="P Bandit Batch", description="test product", prod_type=product_type2)
            engagement2 = Engagement.objects.create(
                name="E Bandit Batch",
                product=product2,
                target_start=timezone.now(),
                target_end=timezone.now(),
            )
            engagement2.deduplication_on_engagement = True
            engagement2.save()
            engagement2_id = engagement2.id

            import2 = self.import_scan_with_params(
                self.bandit_large_file,
                scan_type=self.scan_type_bandit,
                engagement=engagement2_id,
                product_type_name=None,
                product_name=None,
                engagement_name=None,
                auto_create_context=False,
            )
            test2_id = import2["test"]

            # Assess step 3: active and duplicate should equal step 1
            step3_active = Finding.objects.filter(
                test__engagement_id=engagement2_id,
                active=True,
                duplicate=False,
            ).count()
            step3_duplicate = Finding.objects.filter(
                test__engagement_id=engagement2_id,
                duplicate=True,
            ).count()

            # Each assertion is wrapped in its own subTest so that if one fails, the others still run.
            # This allows us to see all count mismatches in a single test run, making it easier to fix
            # all incorrect expected values at once rather than fixing them one at a time.
            with self.subTest(step=3, metric="active"):
                self.assertEqual(
                    step3_active,
                    step1_active,
                    "Step 3 active count should equal step 1 (baseline import)",
                )
            with self.subTest(step=3, metric="duplicate"):
                self.assertEqual(
                    step3_duplicate,
                    step1_duplicate,
                    "Step 3 duplicate count should equal step 1 (baseline import)",
                )

            # Step 4: Reimport scan in same new engagement (batch_size=50)
            self.reimport_scan_with_params(
                test2_id,
                self.bandit_large_file,
                scan_type=self.scan_type_bandit,
            )

            # Assess step 4: active and duplicate should equal step 2
            step4_active = Finding.objects.filter(
                test__engagement_id=engagement2_id,
                active=True,
                duplicate=False,
            ).count()
            step4_duplicate = Finding.objects.filter(
                test__engagement_id=engagement2_id,
                duplicate=True,
            ).count()

            # Each assertion is wrapped in its own subTest so that if one fails, the others still run.
            # This allows us to see all count mismatches in a single test run, making it easier to fix
            # all incorrect expected values at once rather than fixing them one at a time.
            with self.subTest(step=4, metric="active"):
                self.assertEqual(
                    step4_active,
                    step2_active,
                    "Step 4 active count should equal step 2 (baseline reimport)",
                )
            with self.subTest(step=4, metric="duplicate"):
                self.assertEqual(
                    step4_duplicate,
                    step2_duplicate,
                    "Step 4 duplicate count should equal step 2 (baseline reimport)",
                )

    def test_batch_deduplication_large_bandit_file(self):
        """
        Test that batch deduplication produces identical results to non-batch mode (which we simulate via large max batch size setting).

        Step 1: Import scan (baseline), assess active count, duplicate count
        Step 2: Import scan again (same engagement), assess active count, duplicate count
        Step 3: Import scan in NEW engagement with batch_size=50, assess active and duplicate equal to step 1
        Step 4: Import scan again in same new engagement (batch_size=50), assess active and duplicate equal to step 2
        """
        # Step 1: Baseline import (default batch size)
        # Create engagement first and set deduplication_on_engagement before import
        product_type1, _ = Product_Type.objects.get_or_create(name="PT Bandit Baseline Dedupe")
        product1, _ = Product.objects.get_or_create(name="P Bandit Baseline Dedupe", description="test product", prod_type=product_type1)
        engagement1 = Engagement.objects.create(
            name="E Bandit Baseline Dedupe",
            product=product1,
            target_start=timezone.now(),
            target_end=timezone.now(),
        )
        engagement1.deduplication_on_engagement = True
        engagement1.save()
        engagement1_id = engagement1.id

        self.import_scan_with_params(
            self.bandit_large_file,
            scan_type=self.scan_type_bandit,
            engagement=engagement1_id,
            product_type_name=None,
            product_name=None,
            engagement_name=None,
            auto_create_context=False,
        )

        # Assess step 1: active count, duplicate count
        step1_active = Finding.objects.filter(
            test__engagement_id=engagement1_id,
            active=True,
            duplicate=False,
        ).count()
        step1_duplicate = Finding.objects.filter(
            test__engagement_id=engagement1_id,
            duplicate=True,
        ).count()

        # Assert step 1 specific counts
        self.assertEqual(step1_active, 213, "Step 1 active count")
        self.assertEqual(step1_duplicate, 1, "Step 1 duplicate count")

        # Step 2: Import scan again (same engagement)
        self.import_scan_with_params(
            self.bandit_large_file,
            scan_type=self.scan_type_bandit,
            engagement=engagement1_id,
            product_type_name=None,
            product_name=None,
            engagement_name=None,
            auto_create_context=False,
        )

        # Assess step 2: active count, duplicate count
        step2_active = Finding.objects.filter(
            test__engagement_id=engagement1_id,
            active=True,
            duplicate=False,
        ).count()
        step2_duplicate = Finding.objects.filter(
            test__engagement_id=engagement1_id,
            duplicate=True,
        ).count()

        # Assert step 2 specific counts
        self.assertEqual(step2_active, 213, "Step 2 active count")
        self.assertEqual(step2_duplicate, 215, "Step 2 duplicate count")

        # Step 3: Import scan in NEW engagement with batch_size=50
        with override_settings(
            IMPORT_REIMPORT_DEDUPE_BATCH_SIZE=50,
            IMPORT_REIMPORT_MATCH_BATCH_SIZE=50,
        ):
            # Create engagement first and set deduplication_on_engagement before import
            product_type2, _ = Product_Type.objects.get_or_create(name="PT Bandit Batch Dedupe")
            product2, _ = Product.objects.get_or_create(name="P Bandit Batch Dedupe", description="test product", prod_type=product_type2)
            engagement2 = Engagement.objects.create(
                name="E Bandit Batch Dedupe",
                product=product2,
                target_start=timezone.now(),
                target_end=timezone.now(),
            )
            engagement2.deduplication_on_engagement = True
            engagement2.save()
            engagement2_id = engagement2.id

            self.import_scan_with_params(
                self.bandit_large_file,
                scan_type=self.scan_type_bandit,
                engagement=engagement2_id,
                product_type_name=None,
                product_name=None,
                engagement_name=None,
                auto_create_context=False,
            )

            # Assess step 3: active and duplicate should equal step 1
            step3_active = Finding.objects.filter(
                test__engagement_id=engagement2_id,
                active=True,
                duplicate=False,
            ).count()
            step3_duplicate = Finding.objects.filter(
                test__engagement_id=engagement2_id,
                duplicate=True,
            ).count()

            # Each assertion is wrapped in its own subTest so that if one fails, the others still run.
            # This allows us to see all count mismatches in a single test run, making it easier to fix
            # all incorrect expected values at once rather than fixing them one at a time.
            with self.subTest(step=3, metric="active"):
                self.assertEqual(
                    step3_active,
                    step1_active,
                    "Step 3 active count should equal step 1 (baseline import)",
                )
            with self.subTest(step=3, metric="duplicate"):
                self.assertEqual(
                    step3_duplicate,
                    step1_duplicate,
                    "Step 3 duplicate count should equal step 1 (baseline import)",
                )

            # Step 4: Import scan again in same new engagement (batch_size=50)
            self.import_scan_with_params(
                self.bandit_large_file,
                scan_type=self.scan_type_bandit,
                engagement=engagement2_id,
                product_type_name=None,
                product_name=None,
                engagement_name=None,
                auto_create_context=False,
            )

            # Assess step 4: active and duplicate should equal step 2
            step4_active = Finding.objects.filter(
                test__engagement_id=engagement2_id,
                active=True,
                duplicate=False,
            ).count()
            step4_duplicate = Finding.objects.filter(
                test__engagement_id=engagement2_id,
                duplicate=True,
            ).count()

            # Each assertion is wrapped in its own subTest so that if one fails, the others still run.
            # This allows us to see all count mismatches in a single test run, making it easier to fix
            # all incorrect expected values at once rather than fixing them one at a time.
            with self.subTest(step=4, metric="active"):
                self.assertEqual(
                    step4_active,
                    step2_active,
                    "Step 4 active count should equal step 2 (baseline second import)",
                )
            with self.subTest(step=4, metric="duplicate"):
                self.assertEqual(
                    step4_duplicate,
                    step2_duplicate,
                    "Step 4 duplicate count should equal step 2 (baseline second import)",
                )

    @override_settings(
        IMPORT_REIMPORT_DEDUPE_BATCH_SIZE=50,
        IMPORT_REIMPORT_MATCH_BATCH_SIZE=50,
    )
    def test_reimport_with_internal_duplicates_same_batch(self):
        """
        Test that duplicates within the same scan report are detected during reimport
        even when they're processed in the same batch.

        This test mimics the integration test test_import_path_tests in tests/dedupe_test.py,
        which tests the same scenario but uses Selenium UI testing.

        BACKGROUND:
        When reimporting a scan report, the system uses batch processing to optimize
        database queries. Findings are processed in batches (default: 1000), and for
        each batch, candidate matches are fetched from the database once. However, this
        creates a bug: if multiple duplicate findings exist within the same scan report
        and they're processed in the same batch, they cannot match each other because
        the candidate dictionary is built before any findings in the batch are saved.

        THE BUG:
        - Finding #1 in batch: No matches found → Creates new finding
        - Finding #2 in batch: No matches found (Finding #1 not in DB yet) → Creates duplicate
        - Finding #3 in batch: No matches found (Findings #1 and #2 not in DB yet) → Creates duplicate
        Result: 3 findings created instead of 1 unique finding

        THIS TEST:
        This test reproduces the bug by:
        1. Creating an empty test (no existing findings to match against)
        2. Reimporting dedupe_path_1.json which contains 3 duplicate findings:
           - All have same file_path: "/opt/appsecpipeline/source/dojo/cred/views.py"
           - All have same line_number: 524
           - All have same test_id: "B110"
           - All should have the same hash_code and match each other
        3. Using small batch size (50) to ensure all 3 duplicates are in the same batch
        4. Verifying that only 1 finding is created (not 3)

        EXPECTED BEHAVIOR:
        - Total findings: 1 (the 3 duplicates should match to 1 unique finding)
        - Active findings: 1
        - Duplicate findings: 0 (duplicates within report should match, not be marked as duplicates)

        CURRENT BUGGY BEHAVIOR:
        - Total findings: 3 (all duplicates are created because they can't match each other)
        - Active findings: 1 (first one)
        - Duplicate findings: 2 (second and third are marked as duplicates of first)

        This test should fail with the current buggy implementation and pass after
        implementing intra-batch duplicate tracking.
        """
        # Use the dedupe_path_1.json file from integration tests (has 3 duplicate findings)
        # Note: This file is in tests/dedupe_scans, not unittests/scans
        dedupe_path_file = Path(__file__).parent.parent / "tests" / "dedupe_scans" / "dedupe_path_1.json"

        # Create engagement and test
        product_type, _ = Product_Type.objects.get_or_create(name="PT Bandit Internal Dupes")
        product, _ = Product.objects.get_or_create(name="P Bandit Internal Dupes", description="test product", prod_type=product_type)
        engagement = Engagement.objects.create(
            name="E Bandit Internal Dupes",
            product=product,
            target_start=timezone.now(),
            target_end=timezone.now(),
        )
        engagement.deduplication_on_engagement = True
        engagement.save()

        # Create an empty test first
        # Get or create the test type
        test_type, _ = Test_Type.objects.get_or_create(name="Bandit Scan")
        test = Test.objects.create(
            engagement=engagement,
            test_type=test_type,
            title="Path Test 1",
            target_start=timezone.now(),
            target_end=timezone.now(),
        )
        test_id = test.id

        # Now reimport the file with duplicates to the empty test
        # This tests reimport batch matching where duplicates within the same report need to match each other
        reimport_result = self.reimport_scan_with_params(
            test_id,
            dedupe_path_file,
            scan_type="Bandit Scan",
        )

        test_id = reimport_result["test"]

        # Verify findings count
        # dedupe_path_1.json has 3 findings that are duplicates (same file_path, line_number, test_id)
        # They should all match each other, resulting in 1 unique finding
        # However, if intra-batch matching fails, we'll get 3 findings created instead of 1
        total_findings = Finding.objects.filter(test_id=test_id).count()
        active_findings = Finding.objects.filter(test_id=test_id, active=True, duplicate=False).count()
        duplicate_findings = Finding.objects.filter(test_id=test_id, duplicate=True).count()

        # Expected: 1 active finding (the 3 duplicates should match each other)
        # If intra-batch matching fails, we'll get 3 findings instead
        with self.subTest(metric="total_findings"):
            self.assertEqual(total_findings, 1,
                f"Expected 1 total finding (3 duplicates should match to 1), got {total_findings}. "
                f"If this is 3, intra-batch duplicates weren't detected.")

        with self.subTest(metric="active_findings"):
            self.assertEqual(active_findings, 1,
                f"Expected 1 active finding, got {active_findings}. "
                f"If this fails, intra-batch duplicates weren't detected.")

        with self.subTest(metric="duplicate_findings"):
            self.assertEqual(duplicate_findings, 0,
                f"Expected 0 duplicate findings (duplicates within report should match), got {duplicate_findings}")

    def db_endpoint_count(self):
        # TODO: Delete this after the move to Locations
        if not settings.V3_FEATURE_LOCATIONS:
            return super().db_endpoint_count()
        return self.db_location_count()

    def db_endpoint_status_count(self, mitigated=None):
        # TODO: Delete this after the move to Locations
        if not settings.V3_FEATURE_LOCATIONS:
            return super().db_endpoint_status_count(mitigated=mitigated)
        return self.db_location_status_count(mitigated)

    # Regression: a Generic Findings Import whose component_name exceeded the Finding
    # column width answered 500 (DataError: value too long for type character varying(500))
    # instead of a 400 naming the field.
    def test_import_generic_json_field_longer_than_model_max_length_returns_400(self):
        fixture = get_unit_tests_scans_path("generic") / "generic_component_name_too_long.json"
        result = self.import_scan_with_params(fixture, scan_type=self.scan_type_generic, expected_http_status_code=400)
        message = str(result)
        self.assertIn("component_name", message, msg=f"expected the field name in the 400 body, got: {message}")
        persisted = Finding.objects.filter(title="Polyfill Detected").count()
        self.assertEqual(0, persisted, msg=f"expected no finding persisted from a rejected import, persisted={persisted}")


@versioned_fixtures
class ImportReimportTestUI(DojoAPITestCase, ImportReimportMixin):
    fixtures = ["dojo_testdata.json"]
    client_ui = Client()

    def __init__(self, *args, **kwargs):
        # TODO: remove __init__ if it does nothing...
        ImportReimportMixin.__init__(self, *args, **kwargs)
        # super(ImportReimportMixin, self).__init__(*args, **kwargs)
        # super(DojoAPITestCase, self).__init__(*args, **kwargs)
        super().__init__(*args, **kwargs)

    def setUp(self):
        # still using the API to verify results
        testuser = User.objects.get(username="admin")
        testuser.usercontactinfo.block_execution = True
        testuser.usercontactinfo.save()
        self.login_as_admin()
        # self.url = reverse(self.viewname + '-list')

        self.client_ui = Client()
        self.client_ui.force_login(self.get_test_admin())

    # def remove_non_ui_params(self, kwargs):
    #     for param in ['product_type_name', 'product_name', 'engagement_name', 'test_title', 'auto_create_context', 'engagement']:
    #         if param in kwargs:
    #             kwargs.pop(param)
    #     return kwargs

    # override methods to use UI
    def import_scan_with_params(self, *args, **kwargs):
        return self.import_scan_with_params_ui(*args, **kwargs)

    def reimport_scan_with_params(self, *args, **kwargs):
        return self.reimport_scan_with_params_ui(*args, **kwargs)

    def import_scan_ui(self, engagement, payload):
        logger.debug("import_scan payload %s", payload)
        # response = self.client_ui.post(reverse('import_scan_results', args=(engagement, )), urlencode(payload), content_type='application/x-www-form-urlencoded')
        response = self.client_ui.post(reverse("import_scan_results", args=(engagement, )), payload)

        url_split = response.url.split("/")
        self.assertEqual(url_split[1], "test", response.url)
        try:
            test_id = int(url_split[-1])
        except ValueError:
            self.fail(f"'{url_split[-1]}' in {response.url} is not a number")
        test = Test.objects.get(id=test_id)
        # f = Path('response.html').open('w+')
        # f.write(str(response.content, 'utf-8'))
        # f.close()
        self.assertEqual(302, response.status_code, response.content[:1000])
        return {"test": test.id}

    def reimport_scan_ui(self, test, payload):
        response = self.client_ui.post(reverse("re_import_scan_results", args=(test, )), payload)
        self.assertEqual(302, response.status_code, response.content[:1000])
        # If the response URL contains 're_import_scan_results', it means the import failed
        if "re_import_scan_results" in response.url:
            return {"test": test}  # Return the original test ID
        # Otherwise, extract the new test ID from the successful redirect URL
        test = Test.objects.get(id=response.url.split("/")[-1])
        return {"test": test.id}

    def import_scan_with_params_ui(self, filename, scan_type="ZAP Scan", engagement=1, minimum_severity="Low", *, active=True, verified=False,
                                   push_to_jira=None, endpoint_to_add=None, tags=None, close_old_findings=False, scan_date=None, service=None,
                                   force_active=False, force_verified=False):

        activePayload = "not_specified"
        if force_active:
            activePayload = "force_to_true"
        elif active is False:
            activePayload = "force_to_false"

        verifiedPayload = "not_specified"
        if force_verified:
            verifiedPayload = "force_to_true"
        elif verified is False:
            verifiedPayload = "force_to_false"

        with Path(filename).open(encoding="utf-8") as testfile:
            payload = {
                    "minimum_severity": minimum_severity,
                    "active": activePayload,
                    "verified": verifiedPayload,
                    "scan_type": scan_type,
                    "file": testfile,
                    "environment": 1,
                    "version": "1.0.1",
                    "close_old_findings": close_old_findings,
            }

            if push_to_jira is not None:
                payload["push_to_jira"] = push_to_jira

            if endpoint_to_add is not None:
                payload["endpoints"] = [endpoint_to_add]

            if tags is not None:
                payload["tags"] = tags

            if scan_date is not None:
                payload["scan_date"] = scan_date

            if service is not None:
                payload["service"] = service

            return self.import_scan_ui(engagement, payload)

    # For UI tests we cannot rely on the default for close_old_findings True as when we leave out the field in the request,
    # Django (or rathet HTML FORM spec) will interpret that as False. So we explicitly set it to True here.
    def reimport_scan_with_params_ui(self, test_id, filename, scan_type="ZAP Scan", minimum_severity="Low", *, active=True, verified=False, push_to_jira=None, tags=None,
            close_old_findings=True, scan_date=None, service=None):
        # Mimic old functionality for active/verified to avoid breaking tests
        activePayload = "force_to_true"
        if not active:
            activePayload = "force_to_false"
        verifiedPayload = "force_to_true"
        if not verified:
            verifiedPayload = "force_to_false"

        with Path(filename).open(encoding="utf-8") as testfile:
            payload = {
                    "minimum_severity": minimum_severity,
                    "active": activePayload,
                    "verified": verifiedPayload,
                    "scan_type": scan_type,
                    "file": testfile,
                    "version": "1.0.1",
                    "close_old_findings": close_old_findings,
            }

            if push_to_jira is not None:
                payload["push_to_jira"] = push_to_jira

            if tags is not None:
                payload["tags"] = tags

            if scan_date is not None:
                payload["scan_date"] = scan_date

            if service is not None:
                payload["service"] = service

            return self.reimport_scan_ui(test_id, payload)

    def db_endpoint_count(self):
        # TODO: Delete this after the move to Locations
        if not settings.V3_FEATURE_LOCATIONS:
            return super().db_endpoint_count()
        return self.db_location_count()

    def db_endpoint_status_count(self, mitigated=None):
        # TODO: Delete this after the move to Locations
        if not settings.V3_FEATURE_LOCATIONS:
            return super().db_endpoint_status_count(mitigated=mitigated)
        return self.db_location_status_count(mitigated)


# Observations:
# - When reopening a mitigated finding, almost no fields are updated such as title, description, severity, impact, references, ....
# - Basically fields (and req/resp) are only stored on the initial import, reimporting only changes the active/mitigated/verified flags + some dates + notes
# - (Re)Import could provide some more statistics of imported findings (reimport: new, mitigated, reactivated, untouched, ...)
# - Endpoints that are no longer present in the scan that is imported, are still retained by DD, which makes them look "active" in the product view
# - Maybe test severity threshold?
# - Not sure,but I doubt the Endpoint_Status objects are created at all during import/reimport? Or are those not needed?
