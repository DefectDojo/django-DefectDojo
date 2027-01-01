from dojo.models import Test
from dojo.tools.ssh_audit.parser import SSHAuditParser
from unittests.dojo_test_case import DojoTestCase, get_unit_tests_scans_path


class TestSSHAuditParser(DojoTestCase):

    def test_parse_file_with_ipv6_target(self):
        with (get_unit_tests_scans_path("ssh_audit") / "ipv6_target.json").open(encoding="utf-8") as testfile:
            parser = SSHAuditParser()
            findings = parser.get_findings(testfile, Test())
            self.validate_locations(findings)
            self.assertEqual(1, len(findings))
            location = self.get_unsaved_locations(findings[0])[0]
            self.assertEqual("::1", location.host)
            self.assertEqual(2299, location.port)

    def test_parse_file_with_many_vuln_has_many_findings(self):
        with (get_unit_tests_scans_path("ssh_audit") / "many_vulns.json").open(encoding="utf-8") as testfile:
            parser = SSHAuditParser()
            findings = parser.get_findings(testfile, Test())
            self.validate_locations(findings)
            self.assertEqual(20, len(findings))
            self.assertEqual(findings[0].title, "SSH-2.0-OpenSSH_7.9p1 Debian-10+deb10u2_CVE-2021-41617")
            self.assertEqual(findings[1].title, "SSH-2.0-OpenSSH_7.9p1 Debian-10+deb10u2_CVE-2020-15778")
            self.assertEqual(findings[0].severity, "High")
            self.assertEqual(findings[13].severity, "Medium")
            self.assertEqual("CVE-2021-41617", findings[0].unsaved_vulnerability_ids[0])

    def test_parse_file_with_many_vuln_has_many_findings2(self):
        with (get_unit_tests_scans_path("ssh_audit") / "many_vulns2.json").open(encoding="utf-8") as testfile:
            parser = SSHAuditParser()
            findings = parser.get_findings(testfile, Test())
            self.validate_locations(findings)
            self.assertEqual(12, len(findings))
            self.assertEqual(findings[0].title, "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.4_ecdh-sha2-nistp256")
            self.assertEqual(findings[1].title, "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.4_ecdh-sha2-nistp384")
            self.assertEqual(findings[0].severity, "High")
            self.assertEqual(findings[9].severity, "Medium")

    def test_parse_file_with_many_vuln_bug_fix(self):
        with (get_unit_tests_scans_path("ssh_audit") / "bug_fix.json").open(encoding="utf-8") as testfile:
            parser = SSHAuditParser()
            findings = parser.get_findings(testfile, Test())
            self.validate_locations(findings)
            self.assertEqual(13, len(findings))
            self.assertEqual(findings[0].title, "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.5_ecdh-sha2-nistp256")
            self.assertEqual(findings[1].title, "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.5_ecdh-sha2-nistp384")
            self.assertEqual(findings[0].severity, "High")

    def test_parse_file_with_weak_ciphers(self):
        with (get_unit_tests_scans_path("ssh_audit") / "weak_ciphers.json").open(encoding="utf-8") as testfile:
            parser = SSHAuditParser()
            findings = parser.get_findings(testfile, Test())
            self.validate_locations(findings)
            by_algorithm = {f.title.removeprefix("SSH-2.0-OpenSSH_7.4_"): f.severity for f in findings}
            self.assertEqual(
                {
                    "hmac-sha2-256-etm@openssh.com": "Medium",
                    "3des-cbc": "High",
                    "aes128-cbc": "Medium",
                    "arcfour": "High",
                },
                by_algorithm,
            )
