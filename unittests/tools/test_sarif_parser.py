import datetime
import io
import json

from dojo.models import Finding, Test
from dojo.tools.sarif.parser import SarifParser, get_fingerprints_hashes, vulnerability_id_from_tag
from dojo.tools.utils import AMBIGUOUS_WHEN_REPEATED, drop_repeated_unique_ids
from unittests.dojo_test_case import DojoTestCase, get_unit_tests_scans_path


class TestSarifParser(DojoTestCase):
    def common_checks(self, finding):
        self.assertLessEqual(len(finding.title), 250)
        self.assertIn(finding.severity, Finding.SEVERITIES)
        if finding.cwe:
            self.assertIsInstance(finding.cwe, int)
        self.assertEqual(True, finding.static_finding)  # by specification
        self.assertEqual(False, finding.dynamic_finding)  # by specification

    def test_example_report(self):
        with (
            get_unit_tests_scans_path("sarif") / "DefectDojo_django-DefectDojo__2020-12-11_13 42 10__export.sarif"
        ).open(encoding="utf-8") as testfile:
            parser = SarifParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(510, len(findings))
            for finding in findings:
                self.common_checks(finding)

    def test_suppression_report(self):
        """Test report file having different suppression definitions"""
        with (get_unit_tests_scans_path("sarif") / "suppression_test.sarif").open(encoding="utf-8") as testfile:
            parser = SarifParser()
            findings = parser.get_findings(testfile, Test())
            for finding in findings:
                if finding.title == "Suppressed":
                    self.assertEqual(True, finding.false_p)
                    self.assertEqual(False, finding.active)
                else:
                    self.assertEqual(False, finding.false_p)
                    self.assertEqual(True, finding.active)

    def test_example2_report(self):
        with (get_unit_tests_scans_path("sarif") / "appendix_k.sarif").open(encoding="utf-8") as testfile:
            parser = SarifParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(1, len(findings))
            item = findings[0]
            self.assertEqual("collections/list.h", item.file_path)
            self.assertEqual(15, item.line)
            self.assertEqual("High", item.severity)
            description = """**Result message:** Variable "ptr" was used without being initialized. It was declared [here](0).
**Snippet:**
```
add_core(ptr, offset, val);
    return;
```
**Rule short description:** A variable was used without being initialized.
**Rule full description:** A variable was used without being initialized. This can result in runtime errors such as null reference exceptions.
**Code flow:**
1. collections/list.h:L15\t-\tint *ptr;
\tVariable `ptr` declared.
2. collections/list.h:L15\t-\toffset = (y + z) * q + 1;
3. collections/list.h:L25\t-\tadd_core(ptr, offset, val)
\tUninitialized variable `ptr` passed to method `add_core`."""
            self.assertEqual(description, item.description)
            self.assertEqual(datetime.datetime(2016, 7, 16, 14, 19, 1, tzinfo=datetime.UTC), item.date)
            for finding in findings:
                self.common_checks(finding)

    def test_example_k1_report(self):
        with (get_unit_tests_scans_path("sarif") / "appendix_k1.sarif").open(encoding="utf-8") as testfile:
            parser = SarifParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(0, len(findings))

    def test_example_k2_report(self):
        with (get_unit_tests_scans_path("sarif") / "appendix_k2.sarif").open(encoding="utf-8") as testfile:
            parser = SarifParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(1, len(findings))
            item = findings[0]
            self.assertEqual('Variable "count" was used without being initialized.', item.title)
            self.assertEqual("src/collections/list.cpp", item.file_path)
            self.assertEqual(15, item.line)
            description = """**Result message:** Variable "count" was used without being initialized.
**Rule full description:** A variable was used without being initialized. This can result in runtime errors such as null reference exceptions."""
            self.assertEqual(description, item.description)
            for finding in findings:
                self.common_checks(finding)

    def test_example_k3_report(self):
        with (get_unit_tests_scans_path("sarif") / "appendix_k3.sarif").open(encoding="utf-8") as testfile:
            parser = SarifParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(1, len(findings))
            item = findings[0]
            self.assertEqual('The insecure method "Crypto.Sha1.Encrypt" should not be used.', item.title)
            for finding in findings:
                self.common_checks(finding)

    def test_example_k4_report_mitigation(self):
        with (get_unit_tests_scans_path("sarif") / "appendix_k4.sarif").open(encoding="utf-8") as testfile:
            parser = SarifParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(1, len(findings))
            for finding in findings:
                self.common_checks(finding)
            with self.subTest(i=0):
                finding = findings[0]
                self.assertEqual(
                    'Variable "ptr" was used without being initialized. It was declared [here](0).', finding.title,
                )
                self.assertEqual("C2001", finding.vuln_id_from_tool)
                self.assertEqual("collections/list.h", finding.file_path)
                self.assertEqual("Initialize the variable to null", finding.mitigation)

    def test_example_report_ms(self):
        """Report file come from Microsoft SARIF sdk on GitHub"""
        with (get_unit_tests_scans_path("sarif") / "SuppressionTestCurrent.sarif").open(encoding="utf-8") as testfile:
            parser = SarifParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(4, len(findings))
            item = findings[0]
            self.assertEqual("New suppressed result.", item.title)
            for finding in findings:
                self.common_checks(finding)

    def test_example_report_semgrep(self):
        with (get_unit_tests_scans_path("sarif") / "semgrepowasp-benchmark-sample.sarif").open(encoding="utf-8") as testfile:
            test = Test()
            parser = SarifParser()
            findings = parser.get_findings(testfile, test)
            self.assertEqual(1768, len(findings))
            item = findings[0]
            self.assertEqual(
                "src/main/java/org/owasp/benchmark/testcode/BenchmarkTest02660.java",
                item.file_path,
            )
            for finding in findings:
                self.common_checks(finding)

    def test_example_report_scanlift_dependency_check(self):
        with (get_unit_tests_scans_path("sarif") / "dependency_check.sarif").open(encoding="utf-8") as testfile:
            parser = SarifParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(13, len(findings))
            # finding 0
            item = findings[0]
            self.assertEqual(
                "file:////src/.venv/lib/python3.9/site-packages/tastypie_swagger/static/tastypie_swagger/js/lib/handlebars-1.0.0.js",
                item.file_path,
            )
            # finding 6
            item = findings[6]
            self.assertEqual(
                "CVE-2019-11358 - jQuery before 3.4.0, as used in Drupal, Backdrop CMS, and other products, mishandles jQuery.extend(true, {}, ...) because of [...]",
                item.title,
            )
            self.assertEqual("High", item.severity)
            self.assertEqual(1, len(item.unsaved_vulnerability_ids))
            self.assertEqual("CVE-2019-11358", item.unsaved_vulnerability_ids[0])
            for finding in findings:
                self.common_checks(finding)

    def test_example_report_scanlift_bash(self):
        with (get_unit_tests_scans_path("sarif") / "bash-report.sarif").open(encoding="utf-8") as testfile:
            parser = SarifParser()
            # The importer drops tool ids that repeat in one report; apply the same rule here.
            findings = drop_repeated_unique_ids(parser.get_findings(testfile, Test()))
            self.assertEqual(27, len(findings))
            # finding 0
            item = findings[0]
            self.assertEqual(
                "file:///home/damien/dd/docker/setEnv.sh",
                item.file_path,
            )
            self.assertIsNone(item.unsaved_vulnerability_ids)
            self.assertEqual(datetime.datetime(2021, 3, 8, 15, 39, 40, tzinfo=datetime.UTC), item.date)
            # finding 6
            with self.subTest(i=6):
                finding = findings[6]
                self.assertEqual(
                    "Decimals are not supported. Either use integers only, or use bc or awk to compare.",
                    finding.title,
                )
                self.assertEqual("Info", finding.severity)
                self.assertIsNone(finding.unsaved_vulnerability_ids)
                # This fingerprint repeats within the report, so it is dropped as
                # non-identifying and the finding deduplicates by hash code.
                self.assertIsNone(finding.unique_id_from_tool)
            for finding in findings:
                self.common_checks(finding)

    def test_example_report_taint_python(self):
        with (get_unit_tests_scans_path("sarif") / "taint-python-report.sarif").open(encoding="utf-8") as testfile:
            parser = SarifParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(11, len(findings))
            for finding in findings:
                self.common_checks(finding)
            # finding 0
            with self.subTest(i=0):
                item = findings[0]
                self.assertEqual(
                    "file:///home/damien/dd/dojo/tools/veracode/parser.py",
                    item.file_path,
                )
                self.assertIsNone(item.unsaved_vulnerability_ids)
                self.assertEqual(datetime.datetime(2021, 3, 8, 15, 46, 16, tzinfo=datetime.UTC), item.date)
                self.assertEqual(
                    "scanFileHash:4bc9f13947613303|scanPrimaryLocationHash:1a8bbb28fe7380df|scanTagsHash:21de8f8d0eb8d9b2",
                    finding.unique_id_from_tool,
                )
            # finding 2
            with self.subTest(i=2):
                item = findings[2]
                self.assertEqual(
                    "file:///home/damien/dd/dojo/tools/qualys_infrascan_webgui/parser.py",
                    item.file_path,
                )
                self.assertEqual(169, item.line)
                # finding 6
                item = findings[6]
                self.assertEqual(
                    "XML injection with user data from `filename in parser_helper.py:167` is used for parsing XML at `parser_helper.py:23`.",
                    item.title,
                )
                self.assertEqual("High", item.severity)
                self.assertIsNone(item.unsaved_vulnerability_ids)
                self.assertEqual(
                    "scanFileHash:4bc9f13947613303|scanPrimaryLocationHash:1a8bbb28fe7380df|scanTagsHash:21de8f8d0eb8d9b2",
                    finding.unique_id_from_tool,
                )

    def test_njsscan(self):
        """Generated with opensecurity/njsscan (https://github.com/ajinabraham/njsscan)"""
        with (get_unit_tests_scans_path("sarif") / "njsscan.sarif").open(encoding="utf-8") as testfile:
            parser = SarifParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(3, len(findings))
            # finding 0
            finding = findings[0]
            self.assertEqual(
                "file:///src/index.js",
                finding.file_path,
            )
            self.assertIsNone(finding.unsaved_vulnerability_ids)
            self.assertEqual(datetime.datetime(2021, 3, 23, 0, 10, 48, tzinfo=datetime.UTC), finding.date)
            self.assertEqual(327, finding.cwe)
            # finding 1
            finding = findings[1]
            self.assertEqual(
                "file:///src/index.js",
                finding.file_path,
            )
            self.assertEqual(235, finding.line)
            self.assertEqual(datetime.datetime(2021, 3, 23, 0, 10, 48, tzinfo=datetime.UTC), finding.date)
            self.assertEqual(798, finding.cwe)
            for finding in findings:
                self.common_checks(finding)

    def test_dockle(self):
        """Generated with goodwithtech/dockle (https://github.com/goodwithtech/dockle)"""
        with (get_unit_tests_scans_path("sarif") / "dockle_0_3_15.sarif").open(encoding="utf-8") as testfile:
            parser = SarifParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(4, len(findings))
            for finding in findings:
                self.common_checks(finding)
            with self.subTest(i=0):
                finding = findings[0]
                self.assertEqual("CIS-DI-0010", finding.vuln_id_from_tool)
                self.assertEqual("High", finding.severity)
                description = """**Result message:** Suspicious ENV key found : DD_ADMIN_PASSWORD, Suspicious ENV key found : DD_CELERY_BROKER_PASSWORD, Suspicious ENV key found : DD_DATABASE_PASSWORD
**Rule short description:** Do not store credential in ENVIRONMENT vars/files"""
                self.assertEqual(description, finding.description)
                self.assertEqual(
                    "https://github.com/goodwithtech/dockle/blob/master/CHECKPOINT.md#CIS-DI-0010", finding.references,
                )
            with self.subTest(i=1):
                finding = findings[1]
                self.assertEqual("CIS-DI-0005", finding.vuln_id_from_tool)
                self.assertEqual("Info", finding.severity)
                description = """**Result message:** export DOCKER_CONTENT_TRUST=1 before docker pull/build
**Rule short description:** Enable Content trust for Docker"""
                self.assertEqual(description, finding.description)
                self.assertEqual(
                    "https://github.com/goodwithtech/dockle/blob/master/CHECKPOINT.md#CIS-DI-0005", finding.references,
                )
            with self.subTest(i=2):
                finding = findings[2]
                self.assertEqual("CIS-DI-0006", finding.vuln_id_from_tool)
                self.assertEqual("Info", finding.severity)
                description = """**Result message:** not found HEALTHCHECK statement
**Rule short description:** Add HEALTHCHECK instruction to the container image"""
                self.assertEqual(description, finding.description)
                self.assertEqual(
                    "https://github.com/goodwithtech/dockle/blob/master/CHECKPOINT.md#CIS-DI-0006", finding.references,
                )
            with self.subTest(i=3):
                finding = findings[3]
                self.assertEqual("CIS-DI-0008", finding.vuln_id_from_tool)
                self.assertEqual("Info", finding.severity)
                description = """**Result message:** setuid file: urwxr-xr-x usr/bin/chfn, setuid file: urwxr-xr-x usr/bin/chsh, setuid file: urwxr-xr-x usr/bin/passwd, setuid file: urwxr-xr-x bin/umount, setuid file: urwxr-xr-x bin/mount, setgid file: grwxr-xr-x usr/bin/wall, setgid file: grwxr-xr-x usr/bin/expiry, setuid file: urwxr-xr-x bin/su, setgid file: grwxr-xr-x sbin/unix_chkpwd, setuid file: urwxr-xr-x usr/bin/gpasswd, setgid file: grwxr-xr-x usr/bin/chage, setuid file: urwxr-xr-x usr/bin/newgrp
**Rule short description:** Confirm safety of setuid/setgid files"""
                self.assertEqual(description, finding.description)
                self.assertEqual(
                    "https://github.com/goodwithtech/dockle/blob/master/CHECKPOINT.md#CIS-DI-0008", finding.references,
                )

    def test_mobsfscan(self):
        with (get_unit_tests_scans_path("sarif") / "mobsfscan.json").open(encoding="utf-8") as testfile:
            parser = SarifParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(18, len(findings))
            for finding in findings:
                self.common_checks(finding)

    def test_gitleaks(self):
        with (get_unit_tests_scans_path("sarif") / "gitleaks_7.5.0.sarif").open(encoding="utf-8") as testfile:
            parser = SarifParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(8, len(findings))
            for finding in findings:
                self.common_checks(finding)
            with self.subTest(i=0):
                finding = findings[0]
                self.assertEqual("AWS Access Key secret detected", finding.title)
                self.assertEqual("Medium", finding.severity)
                description = """**Result message:** AWS Access Key secret detected
**Snippet:**
```
      \"raw_source_code_extract\": \"AKIAIOSFODNN7EXAMPLE\",
```"""
            self.assertEqual(description, finding.description)
            self.assertEqual(
                "dojo/unittests/scans/gitlab_secret_detection_report/gitlab_secret_detection_report_1_vuln.json",
                finding.file_path,
            )
            self.assertEqual(13, finding.line)
        with self.subTest(i=3):
            finding = findings[3]
            self.assertEqual("AWS Access Key secret detected", finding.title)
            self.assertEqual("Medium", finding.severity)
            description = """**Result message:** AWS Access Key secret detected
**Snippet:**
```
      \"raw_source_code_extract\": \"AKIAIOSFODNN7EXAMPLE\",
```"""
            self.assertEqual(description, finding.description)
            self.assertEqual(
                "dojo/unittests/scans/gitlab_secret_detection_report/gitlab_secret_detection_report_3_vuln.json",
                finding.file_path,
            )
            self.assertEqual(44, finding.line)
        with self.subTest(i=7):
            finding = findings[7]
            self.assertEqual("AWS Access Key secret detected", finding.title)
            self.assertEqual("Medium", finding.severity)
            description = """**Result message:** AWS Access Key secret detected
**Snippet:**
```
        self.assertEqual(\"AWS\\nAKIAIOSFODNN7EXAMPLE\", first_finding.description)
```"""
            self.assertEqual(description, finding.description)
            self.assertEqual("dojo/unittests/tools/test_gitlab_secret_detection_report_parser.py", finding.file_path)
            self.assertEqual(37, finding.line)

    def test_flawfinder(self):
        with (get_unit_tests_scans_path("sarif") / "flawfinder.sarif").open(encoding="utf-8") as testfile:
            parser = SarifParser()
            # The importer drops tool ids that repeat in one report; apply the same rule here.
            findings = drop_repeated_unique_ids(parser.get_findings(testfile, Test()))
            self.assertEqual(53, len(findings))
            for finding in findings:
                self.common_checks(finding)
            with self.subTest(i=0):
                finding = findings[0]
                self.assertEqual(
                    "random/setstate:This function is not sufficiently random for security-related functions such as key and nonce creation (CWE-327).",
                    finding.title,
                )
                self.assertEqual("High", finding.severity)
                description = """**Result message:** random/setstate:This function is not sufficiently random for security-related functions such as key and nonce creation (CWE-327).
**Snippet:**
```
      is.setstate(std::ios::failbit);
```
**Rule name:** random/setstate
**Rule short description:** This function is not sufficiently random for security-related functions such as key and nonce creation (CWE-327)."""
                self.assertEqual(description, finding.description)
                self.assertEqual("src/tree/param.cc", finding.file_path)
                self.assertEqual(29, finding.line)
                self.assertEqual(327, finding.cwe)
                self.assertEqual("FF1048", finding.vuln_id_from_tool)
                # Flawfinder fingerprints hash the flagged line's content, and this
                # line appears verbatim elsewhere in the report, so the repeated value
                # is dropped as non-identifying.
                self.assertIsNone(finding.unique_id_from_tool)
                self.assertEqual("https://cwe.mitre.org/data/definitions/327.html", finding.references)
            with self.subTest(i=20):
                finding = findings[20]
                self.assertEqual(
                    "buffer/memcpy:Does not check for buffer overflows when copying to destination (CWE-120).",
                    finding.title,
                )
                self.assertEqual("Info", finding.severity)
                description = """**Result message:** buffer/memcpy:Does not check for buffer overflows when copying to destination (CWE-120).
**Snippet:**
```
    std::memcpy(dptr, dmlc::BeginPtr(buffer_) + buffer_ptr_, size);
```
**Rule name:** buffer/memcpy
**Rule short description:** Does not check for buffer overflows when copying to destination (CWE-120)."""
                self.assertEqual(description, finding.description)
                self.assertEqual("src/common/io.cc", finding.file_path)
                self.assertEqual(31, finding.line)
                self.assertEqual(120, finding.cwe)
                self.assertEqual([120], finding.unsaved_cwes)
                self.assertEqual("FF1004", finding.vuln_id_from_tool)
                # Same shape: the line-content hash repeats in the report and is dropped.
                self.assertIsNone(finding.unique_id_from_tool)
                self.assertEqual("https://cwe.mitre.org/data/definitions/120.html", finding.references)
            with self.subTest(i=52):
                finding = findings[52]
                self.assertEqual(
                    "buffer/sscanf:The scanf() family's %s operation, without a limit specification, permits buffer overflows (CWE-120, CWE-20).",
                    finding.title,
                )
                self.assertEqual("High", finding.severity)
                description = """**Result message:** buffer/sscanf:The scanf() family's %s operation, without a limit specification, permits buffer overflows (CWE-120, CWE-20).
**Snippet:**
```
      if (sscanf(argv[i], "%[^=]=%s", name, val) == 2) {
```
**Rule name:** buffer/sscanf
**Rule short description:** The scanf() family's %s operation, without a limit specification, permits buffer overflows (CWE-120, CWE-20)."""
                self.assertEqual(description, finding.description)
                self.assertEqual("src/cli_main.cc", finding.file_path)
                self.assertEqual(482, finding.line)
                # rule reports two CWEs (CWE-120, CWE-20); primary cwe keeps the existing
                # last-extracted choice while the full set is persisted via unsaved_cwes
                self.assertEqual(20, finding.cwe)
                self.assertEqual([120, 20], finding.unsaved_cwes)
                self.assertEqual("FF1021", finding.vuln_id_from_tool)
                self.assertEqual(
                    "ad8408027235170e870e7662751a01386beb2d2ed8beb75dd4ba8e4a70e91d65", finding.unique_id_from_tool,
                )
                self.assertEqual("https://cwe.mitre.org/data/definitions/120.html", finding.references)

    def test_flawfinder_interfacev2(self):
        with (get_unit_tests_scans_path("sarif") / "flawfinder.sarif").open(encoding="utf-8") as testfile:
            parser = SarifParser()
            tests = parser.get_tests(parser.get_scan_types()[0], testfile)
            self.assertEqual(1, len(tests))
            findings = tests[0].findings
            self.assertEqual(53, len(findings))
            for finding in findings:
                self.common_checks(finding)
            with self.subTest(i=0):
                finding = findings[0]
                self.assertEqual(
                    "random/setstate:This function is not sufficiently random for security-related functions such as key and nonce creation (CWE-327).",
                    finding.title,
                )
                self.assertEqual("High", finding.severity)
                description = """**Result message:** random/setstate:This function is not sufficiently random for security-related functions such as key and nonce creation (CWE-327).
**Snippet:**
```
      is.setstate(std::ios::failbit);
```
**Rule name:** random/setstate
**Rule short description:** This function is not sufficiently random for security-related functions such as key and nonce creation (CWE-327)."""
                self.assertEqual(description, finding.description)
                self.assertEqual("src/tree/param.cc", finding.file_path)
                self.assertEqual(29, finding.line)
                self.assertEqual(327, finding.cwe)
                self.assertEqual("FF1048", finding.vuln_id_from_tool)
                self.assertEqual("https://cwe.mitre.org/data/definitions/327.html", finding.references)
            with self.subTest(i=20):
                finding = findings[20]
                self.assertEqual(
                    "buffer/memcpy:Does not check for buffer overflows when copying to destination (CWE-120).",
                    finding.title,
                )
                self.assertEqual("Info", finding.severity)
                description = """**Result message:** buffer/memcpy:Does not check for buffer overflows when copying to destination (CWE-120).
**Snippet:**
```
    std::memcpy(dptr, dmlc::BeginPtr(buffer_) + buffer_ptr_, size);
```
**Rule name:** buffer/memcpy
**Rule short description:** Does not check for buffer overflows when copying to destination (CWE-120)."""
                self.assertEqual(description, finding.description)
                self.assertEqual("src/common/io.cc", finding.file_path)
                self.assertEqual(31, finding.line)
                self.assertEqual(120, finding.cwe)
                self.assertEqual("FF1004", finding.vuln_id_from_tool)
                self.assertEqual("https://cwe.mitre.org/data/definitions/120.html", finding.references)
            with self.subTest(i=52):
                finding = findings[52]
                self.assertEqual(
                    "buffer/sscanf:The scanf() family's %s operation, without a limit specification, permits buffer overflows (CWE-120, CWE-20).",
                    finding.title,
                )
                self.assertEqual("High", finding.severity)
                description = """**Result message:** buffer/sscanf:The scanf() family's %s operation, without a limit specification, permits buffer overflows (CWE-120, CWE-20).
**Snippet:**
```
      if (sscanf(argv[i], "%[^=]=%s", name, val) == 2) {
```
**Rule name:** buffer/sscanf
**Rule short description:** The scanf() family's %s operation, without a limit specification, permits buffer overflows (CWE-120, CWE-20)."""
                self.assertEqual(description, finding.description)
                self.assertEqual("src/cli_main.cc", finding.file_path)
                self.assertEqual(482, finding.line)
                self.assertEqual("FF1021", finding.vuln_id_from_tool)
                self.assertEqual("https://cwe.mitre.org/data/definitions/120.html", finding.references)

    def test_appendix_k1_double_interfacev2(self):
        with (get_unit_tests_scans_path("sarif") / "appendix_k1_double.sarif").open(encoding="utf-8") as testfile:
            parser = SarifParser()
            tests = parser.get_tests(parser.get_scan_types()[0], testfile)
            self.assertEqual(2, len(tests))
            with self.subTest(test=0):
                test = tests[0]
                self.assertEqual("CodeScanner", test.type)
                findings = test.findings
                self.assertEqual(0, len(findings))
            with self.subTest(test=1):
                test = tests[1]
                self.assertEqual("OtherScanner", test.type)
                findings = test.findings
                self.assertEqual(0, len(findings))

    def test_codeql_snippet_report(self):
        with (get_unit_tests_scans_path("sarif") / "codeQL-output.sarif").open(encoding="utf-8") as testfile:
            parser = SarifParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(72, len(findings))
            item = findings[7]
            self.assertEqual("good/mod_user.py", item.file_path)
            self.assertEqual(33, item.line)
            self.assertEqual("High", item.severity)
            description = """**Result message:** Keyword argument 'request' is not a supported parameter name of [function create](1).
**Snippet:**
```

        response = make_response(redirect('/'))
        response = libsession.create(request=request, response=response, username=username)
        return response


```
**Rule name:** py/call/wrong-named-argument
**Rule short description:** Wrong name for an argument in a call
**Rule full description:** Using a named argument whose name does not correspond to a parameter of the called function or method, will result in a TypeError at runtime."""
            self.assertEqual(description, item.description)
            for finding in findings:
                self.common_checks(finding)

    def test_severity_cvss_from_grype(self):
        with (get_unit_tests_scans_path("sarif") / "cxf-3.4.6.sarif").open(encoding="utf-8") as testfile:
            parser = SarifParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(22, len(findings))
            # finding 0
            item = findings[0]
            self.assertEqual("Low", item.severity)
            self.assertEqual(2.1, item.cvssv3_score)
            # finding 6
            item = findings[6]
            self.assertEqual("High", item.severity)
            self.assertEqual(7.8, item.cvssv3_score)

    def test_get_fingerprints_hashes(self):
        # example from 3.27.16 of the spec
        data = {"fingerprints": {"stableResultHash/v2": "234567900abcd", "stableResultHash/v3": "34567900abcde"}}
        self.assertEqual(
            {"stableResultHash": {"version": 3, "value": "34567900abcde"}},
            get_fingerprints_hashes(data["fingerprints"]),
        )

        # example than reverse the order
        data2 = {"fingerprints": {"stableResultHash/v2": "234567900abcd", "stableResultHash/v1": "34567900abcde"}}
        self.assertEqual(
            {"stableResultHash": {"version": 2, "value": "234567900abcd"}},
            get_fingerprints_hashes(data2["fingerprints"]),
        )

        # some tools (e.g. BlackDuck) wrap the hash as {"value": "<hash>"} instead of a plain string
        data3 = {"fingerprints": {"csvRowSha256": {"value": "abc123"}}}
        self.assertEqual(
            {"csvRowSha256": {"version": 0, "value": "abc123"}},
            get_fingerprints_hashes(data3["fingerprints"]),
        )

        # nested dict with no "value" key falls back to empty string rather than raising KeyError
        data4 = {"fingerprints": {"csvRowSha256": {"other": "data"}}}
        self.assertEqual(
            {"csvRowSha256": {"version": 0, "value": ""}},
            get_fingerprints_hashes(data4["fingerprints"]),
        )

    def test_blackduck_nested_fingerprints(self):
        """
        BlackDuck wraps fingerprint values as {"value": "<hash>"} instead of a plain string.
        Verify unique_id_from_tool is extracted as a string, not left as a dict.
        """
        with (get_unit_tests_scans_path("sarif") / "blackduck_nested_fingerprints.sarif").open(encoding="utf-8") as testfile:
            parser = SarifParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(5, len(findings))
            for finding in findings:
                self.common_checks(finding)
                self.assertIsInstance(finding.unique_id_from_tool, str)
                self.assertFalse(finding.unique_id_from_tool.startswith("{"))
            with self.subTest(i=0):
                finding = findings[0]
                self.assertEqual("Medium", finding.severity)
                self.assertEqual("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", finding.unique_id_from_tool)
            with self.subTest(i=1):
                finding = findings[1]
                self.assertEqual("High", finding.severity)
                self.assertEqual("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", finding.unique_id_from_tool)
            with self.subTest(i=3):
                finding = findings[3]
                self.assertEqual("Info", finding.severity)
                self.assertEqual("dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd", finding.unique_id_from_tool)

    def test_tags_from_result_properties(self):
        with (get_unit_tests_scans_path("sarif") / "taint-python-report.sarif").open(encoding="utf-8") as testfile:
            parser = SarifParser()
            findings = parser.get_findings(testfile, Test())
            item = findings[0]
            self.assertEqual(["Scan"], item.unsaved_tags)

    def test_severity_in_properties(self):
        with (get_unit_tests_scans_path("sarif") / "issue_10191.json").open(encoding="utf-8") as testfile:
            parser = SarifParser()
            findings = parser.get_findings(testfile, Test())
            self.assertEqual(77, len(findings))

    def test_repeated_fingerprints_are_reported_and_flagged(self):
        """
        The parser reports every fingerprint it reads and flags that a repeated one is ambiguous.

        Dropping a repeated id is the importer's job (see test_importer_unique_id_rules), so the
        parser hands the shared fingerprint over and marks its findings so the importer drops it.
        """
        for label, read in (
            ("get_findings", lambda handle: SarifParser().get_findings(handle, Test())),
            ("get_tests", lambda handle: [f for t in SarifParser().get_tests("SARIF", handle) for f in t.findings]),
        ):
            with self.subTest(label), (get_unit_tests_scans_path("sarif") / "sentinel_fingerprints.sarif").open(encoding="utf-8") as testfile:
                findings = read(testfile)
                self.assertEqual(4, len(findings))
                self.assertTrue(all(getattr(f, AMBIGUOUS_WHEN_REPEATED, False) for f in findings))
                self.assertTrue(all(finding.unique_id_from_tool for finding in findings))

    def test_repeated_fingerprints_are_dropped(self):
        """
        A fingerprint carried by several findings in one report is not an identity.

        Live shape: a scanner emitted the literal string "requires login" as every result's
        fingerprint, and unique-id deduplication merged unrelated findings (SQL injection,
        committed credentials, disabled TLS verification) into one cluster. A value that
        repeats inside its own report is dropped so those findings deduplicate by hash code;
        a fingerprint that is genuinely unique in the report is kept. The importer applies the
        drop; this applies the same rule to the parser's output.
        """
        with (get_unit_tests_scans_path("sarif") / "sentinel_fingerprints.sarif").open(encoding="utf-8") as testfile:
            parser = SarifParser()
            findings = drop_repeated_unique_ids(parser.get_findings(testfile, Test()))
        self.assertEqual(4, len(findings))
        sentinel_carriers = [f for f in findings if f.unique_id_from_tool is None]
        self.assertEqual(3, len(sentinel_carriers))
        keeper = [f for f in findings if f.unique_id_from_tool is not None]
        self.assertEqual(1, len(keeper))
        self.assertEqual(
            "5c1f36e0a9de13c3c96c26fa9a1a02a5d5be0c4a3ad9d0f27b3c4d2f8f4a91aa",
            keeper[0].unique_id_from_tool,
        )

    # Regression: CVE/GHSA ids carried in rule or result tags were kept only as tags, never as
    # vulnerability ids, so a finding keyed by a non-CVE rule id (a GHSA, a RUSTSEC) had no CVE.
    def test_vulnerability_ids_from_tags(self):
        with (get_unit_tests_scans_path("sarif") / "vulnerability_ids_in_tags.sarif").open(encoding="utf-8") as testfile:
            findings = SarifParser().get_findings(testfile, Test())
        self.assertEqual(4, len(findings))
        by_rule = {finding.vuln_id_from_tool: finding for finding in findings}
        expected = {
            # GHSA rule id, CVE in the rule tags: the CVE first, then the rule's own GHSA
            "GHSA-jfh8-c2jp-5v3q": ["CVE-2021-44228", "GHSA-jfh8-c2jp-5v3q"],
            # rule and result tags combine; a lower-case CVE is normalized; CVEs come first
            "RUSTSEC-2021-0078": ["CVE-2021-32715", "CVE-2021-32714", "GHSA-f3pg-qwvg-p99c"],
            # a CVE rule id that is repeated in the tags is not listed twice
            "CVE-2022-42003": ["CVE-2022-42003", "GHSA-jjjh-jjxp-wpff"],
            # control: no tag is an id ("CVE-check" is not one), so nothing changes
            "java.lang.security.audit.sqli.jdbc-sqli": None,
        }
        for rule_id, vulnerability_ids in expected.items():
            with self.subTest(rule_id=rule_id):
                finding = by_rule[rule_id]
                self.assertEqual(
                    vulnerability_ids, finding.unsaved_vulnerability_ids,
                    msg=f"rule {rule_id}: expected {vulnerability_ids}, parsed {finding.unsaved_vulnerability_ids}",
                )
                self.common_checks(finding)
        with self.subTest("ids stay in the tags too"):
            self.assertIn("CVE-2021-44228", by_rule["GHSA-jfh8-c2jp-5v3q"].unsaved_tags)

    def test_vulnerability_id_from_tag(self):
        cases = {
            "CVE-2021-44228": "CVE-2021-44228",
            "cve-2021-44228": "CVE-2021-44228",
            " CVE-2021-44228 ": "CVE-2021-44228",
            "GHSA-JFH8-C2JP-5V3Q": "GHSA-jfh8-c2jp-5v3q",
            "ghsa-jfh8-c2jp-5v3q": "GHSA-jfh8-c2jp-5v3q",
            # not ids: other text, an id inside a longer tag, a short segment
            "CVE-check": None,
            "fix CVE-2021-44228 now": None,
            "GHSA-jfh8-c2jp-5v3": None,
            # non-ASCII digits and letters that only look like an id
            "CVE-\uff12\uff10\uff12\uff11-\uff14\uff14\uff12\uff12\uff18": None,
            "CVE-\u0662\u0660\u0662\u0661-\u0664\u0664\u0662\u0662\u0668": None,
            "GHSA-\u212aaaa-bbbb-cccc": None,
            "GHSA-\u0130aaa-bbbb-cccc": None,
            # not a string at all
            None: None,
            42: None,
        }
        for tag, expected in cases.items():
            with self.subTest(tag=tag):
                self.assertEqual(expected, vulnerability_id_from_tag(tag))

    def test_optional_and_null_sarif_fields_do_not_crash(self):
        """Optional or null SARIF 2.1.0 fields must not raise TypeError/KeyError/AttributeError."""
        report = {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "CustomScanner",
                            "rules": [
                                {
                                    "id": "RULE-NULL-SEC",
                                    "defaultConfiguration": {"level": "error"},
                                    "properties": {
                                        "security-severity": None,
                                        "tags": None,
                                    },
                                    "help": {"markdown": "See docs"},
                                },
                                {
                                    "id": "RULE-BOOL-SEC",
                                    "properties": None,
                                    "help": None,
                                },
                            ],
                        },
                    },
                    "results": [
                        {
                            "ruleId": "RULE-NULL-SEC",
                            "level": "error",
                            "message": {"text": "Fix without description and region without startLine"},
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": "src/app.py"},
                                        "region": {"charOffset": 10},
                                    },
                                },
                            ],
                            "fixes": [
                                {"artifactChanges": []},
                                {"description": None, "artifactChanges": []},
                                {"description": {"text": "Use parameterized query"}, "artifactChanges": []},
                            ],
                            "codeFlows": [
                                {
                                    "threadFlows": [
                                        {
                                            "locations": [
                                                {
                                                    "location": {
                                                        "message": {"text": "taint source"},
                                                    },
                                                },
                                                {
                                                    "location": {
                                                        "physicalLocation": {
                                                            "artifactLocation": {"uri": "src/app.py"},
                                                            "region": {"snippet": None},
                                                        },
                                                    },
                                                },
                                            ],
                                        },
                                    ],
                                },
                            ],
                            "properties": {"tags": None},
                        },
                        {
                            "ruleId": "RULE-BOOL-SEC",
                            "message": {"text": "Location with artifact index and null locations"},
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"index": 0},
                                    },
                                },
                            ],
                            "fixes": None,
                            "properties": None,
                        },
                    ],
                },
            ],
        }
        findings = SarifParser().get_findings(io.StringIO(json.dumps(report)), Test())
        self.assertEqual(2, len(findings))
        for finding in findings:
            self.common_checks(finding)

        first = findings[0]
        self.assertEqual("High", first.severity)
        self.assertEqual("src/app.py", first.file_path)
        self.assertIsNone(first.line)
        self.assertEqual("Use parameterized query", first.mitigation)
        self.assertIsNone(first.references)
        self.assertEqual([], first.unsaved_tags)

        second = findings[1]
        self.assertEqual("Medium", second.severity)
        self.assertIsNone(second.file_path)
        self.assertIsNone(second.line)
        self.assertFalse(second.mitigation)
