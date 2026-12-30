import io
import json
import zipfile

from dojo.models import Engagement, Product, Test
from dojo.tools.sonarqube.parser import SonarQubeParser
from unittests.dojo_test_case import DojoTestCase, get_unit_tests_scans_path


class TestSonarQubeParser(DojoTestCase):
    # comment out to get full diff with big reports
    # maxDiff = None

    def init(self, report_path):
        my_file_handle = report_path.open(encoding="utf-8")
        product = Product()
        engagement = Engagement()
        test = Test()
        engagement.product = product
        test.engagement = engagement
        return my_file_handle, product, engagement, test

    # SonarQube Scan - no finding
    def test_file_name_aggregated_parse_file_with_no_vulnerabilities_has_no_findings(
            self,
    ):
        my_file_handle, _product, _engagement, test = self.init(
            get_unit_tests_scans_path("sonarqube") / "sonar-no-finding.html",
        )
        parser = SonarQubeParser()
        findings = parser.get_findings(my_file_handle, test)
        self.assertEqual(0, len(findings))
        my_file_handle.close()

    # SonarQube Scan detailed - no finding
    def test_detailed_parse_file_with_no_vulnerabilities_has_no_findings(self):
        my_file_handle, _product, _engagement, test = self.init(
            get_unit_tests_scans_path("sonarqube") / "sonar-no-finding.html",
        )
        parser = SonarQubeParser()
        parser.set_mode("detailed")
        findings = parser.get_findings(my_file_handle, test)
        self.assertEqual(0, len(findings))
        my_file_handle.close()

    # SonarQube Scan - report with one vuln
    def test_file_name_aggregated_parse_file_with_single_vulnerability_has_single_finding(
            self,
    ):
        my_file_handle, _product, _engagement, test = self.init(
            get_unit_tests_scans_path("sonarqube") / "sonar-single-finding.html",
        )
        parser = SonarQubeParser()
        findings = parser.get_findings(my_file_handle, test)
        # common verifications
        self.assertEqual(1, len(findings))
        # specific verifications
        item = findings[0]
        self.assertEqual(str, type(item.description))
        self.assertMultiLineEqual(
            "Because it is easy to extract strings from a compiled application, credentials should never be hard-coded. Do so, and they're almost guaranteed to\n"
            "end up in the hands of an attacker. This is particularly true for applications that are distributed.\n"
            "Credentials should be stored outside of the code in a strongly-protected encrypted configuration file or database.\n"
            'It\'s recommended to customize the configuration of this rule with additional credential words such as "oauthToken", "secret", ...\n'
            "**Noncompliant Code Example**\n"
            "\n"
            "Connection conn = null;\n"
            "try {\n"
            '  conn = DriverManager.getConnection("jdbc:mysql://localhost/test?" +\n'
            '        "user=steve&amp;password=blue"); // Noncompliant\n'
            '  String uname = "steve";\n'
            '  String password = "blue";\n'
            '  conn = DriverManager.getConnection("jdbc:mysql://localhost/test?" +\n'
            '        "user=" + uname + "&amp;password=" + password); // Noncompliant\n'
            "\n"
            '  java.net.PasswordAuthentication pa = new java.net.PasswordAuthentication("userName", "1234".toCharArray());  // Noncompliant\n'
            "\n"
            "**Compliant Solution**\n"
            "\n"
            "Connection conn = null;\n"
            "try {\n"
            "  String uname = getEncryptedUser();\n"
            "  String password = getEncryptedPass();\n"
            '  conn = DriverManager.getConnection("jdbc:mysql://localhost/test?" +\n'
            '        "user=" + uname + "&amp;password=" + password);\n'
            "\n"
            "-----\n"
            "Occurences:\n"
            "Line: 66",
            item.description,
        )
        self.assertIsNone(item.line)
        self.assertIsNone(item.unique_id_from_tool)
        self.assertEqual(int, type(item.nb_occurences))
        self.assertEqual(1, item.nb_occurences)
        my_file_handle.close()

    def test_detailed_parse_file_with_single_vulnerability_has_single_finding(self):
        my_file_handle, _product, _engagement, test = self.init(
            get_unit_tests_scans_path("sonarqube") / "sonar-single-finding.html",
        )
        parser = SonarQubeParser()
        parser.set_mode("detailed")
        findings = parser.get_findings(my_file_handle, test)
        # common verifications
        self.assertEqual(1, len(findings))
        # specific verifications
        item = findings[0]
        self.assertEqual(str, type(item.description))
        self.assertMultiLineEqual(
            "Because it is easy to extract strings from a compiled application, credentials should never be hard-coded. Do so, and they're almost guaranteed to\n"
            "end up in the hands of an attacker. This is particularly true for applications that are distributed.\n"
            "Credentials should be stored outside of the code in a strongly-protected encrypted configuration file or database.\n"
            'It\'s recommended to customize the configuration of this rule with additional credential words such as "oauthToken", "secret", ...\n'
            "**Noncompliant Code Example**\n"
            "\n"
            "Connection conn = null;\n"
            "try {\n"
            '  conn = DriverManager.getConnection("jdbc:mysql://localhost/test?" +\n'
            '        "user=steve&amp;password=blue"); // Noncompliant\n'
            '  String uname = "steve";\n'
            '  String password = "blue";\n'
            '  conn = DriverManager.getConnection("jdbc:mysql://localhost/test?" +\n'
            '        "user=" + uname + "&amp;password=" + password); // Noncompliant\n'
            "\n"
            '  java.net.PasswordAuthentication pa = new java.net.PasswordAuthentication("userName", "1234".toCharArray());  // Noncompliant\n'
            "\n"
            "**Compliant Solution**\n"
            "\n"
            "Connection conn = null;\n"
            "try {\n"
            "  String uname = getEncryptedUser();\n"
            "  String password = getEncryptedPass();\n"
            '  conn = DriverManager.getConnection("jdbc:mysql://localhost/test?" +\n'
            '        "user=" + uname + "&amp;password=" + password);',
            item.description,
        )
        self.assertEqual(str, type(item.line))
        self.assertEqual("66", item.line)
        self.assertEqual(str, type(item.unique_id_from_tool))
        self.assertEqual("AWK40IMu-pl6AHs22MnV", item.unique_id_from_tool)
        my_file_handle.close()

    def test_detailed_parse_file_with_multiple_vulnerabilities_has_multiple_findings(
            self,
    ):
        my_file_handle, _product, _engagement, test = self.init(
            get_unit_tests_scans_path("sonarqube") / "sonar-6-findings.html",
        )
        parser = SonarQubeParser()
        parser.set_mode("detailed")
        findings = parser.get_findings(my_file_handle, test)
        # common verifications
        self.assertEqual(6, len(findings))
        my_file_handle.close()

    def test_file_name_aggregated_parse_file_with_multiple_vulnerabilities_has_multiple_findings(
            self,
    ):
        my_file_handle, _product, _engagement, test = self.init(
            get_unit_tests_scans_path("sonarqube") / "sonar-6-findings.html",
        )
        parser = SonarQubeParser()
        parser.set_mode("detailed")
        findings = parser.get_findings(my_file_handle, test)
        # common verifications
        # (there is no aggregation to be done here)
        self.assertEqual(6, len(findings))
        my_file_handle.close()

    def test_detailed_parse_file_with_table_in_table(self):
        """Test parsing when the vulnerability details include a table, with tr and td that should be ignored when looking for list of rules"""
        my_file_handle, _product, _engagement, test = self.init(
            get_unit_tests_scans_path("sonarqube") / "sonar-table-in-table.html",
        )
        parser = SonarQubeParser()
        parser.set_mode("detailed")
        findings = parser.get_findings(my_file_handle, test)
        self.assertEqual(1, len(findings))

        # check content
        item = findings[0]
        self.assertEqual(str, type(findings[0].title))
        self.assertEqual('"clone" should not be overridden', item.title)
        self.assertEqual(int, type(item.cwe))
        self.assertEqual(0, item.cwe)
        self.assertEqual(bool, type(item.active))
        self.assertEqual(True, item.active)
        self.assertEqual(bool, type(item.verified))
        self.assertEqual(False, item.verified)
        self.assertEqual(str, type(item.description))
        self.assertMultiLineEqual(
            "Many consider clone and Cloneable broken in Java, largely because the rules for overriding clone are tricky\n"
            "and difficult to get right, according to Joshua Bloch:\n"
            "\n"
            "  Object's clone method is very tricky. It's based on field copies, and it's \"extra-linguistic.\" It creates an object without calling a constructor.\n"
            "  There are no guarantees that it preserves the invariants established by the constructors. There have been lots of bugs over the years, both in and\n"
            "  outside Sun, stemming from the fact that if you just call super.clone repeatedly up the chain until you have cloned an object, you have a shallow\n"
            "  copy of the object. The clone generally shares state with the object being cloned. If that state is mutable, you don't have two independent objects.\n"
            "  If you modify one, the other changes as well. And all of a sudden, you get random behavior.\n"
            "\n"
            "A copy constructor or copy factory should be used instead.\n"
            "This rule raises an issue when clone is overridden, whether or not Cloneable is implemented.\n"
            "**Noncompliant Code Example**\n"
            "\n"
            "public class MyClass {\n"
            "  // ...\n"
            "\n"
            "  public Object clone() { // Noncompliant\n"
            "    //...\n"
            "  }\n"
            "}\n"
            "\n"
            "**Compliant Solution**\n"
            "\n"
            "public class MyClass {\n"
            "  // ...\n"
            "\n"
            "  MyClass (MyClass source) {\n"
            "    //...\n"
            "  }\n"
            "}",
            item.description,
        )
        self.assertEqual(str, type(item.severity))
        self.assertEqual("Critical", item.severity)
        self.assertEqual(str, type(item.mitigation))
        self.assertEqual(
            'Remove this "clone" implementation; use a copy constructor or copy factory instead.',
            item.mitigation,
        )
        self.assertEqual(str, type(item.references))
        self.assertMultiLineEqual(
            "squid:S2975\nCopy Constructor versus Cloning\nS2157\nS1182",
            item.references,
        )
        self.assertEqual(str, type(item.file_path))
        self.assertEqual(
            "java/org/apache/catalina/util/URLEncoder.java", item.file_path,
        )
        self.assertEqual(str, type(item.line))
        self.assertEqual("190", item.line)
        self.assertEqual(str, type(item.unique_id_from_tool))
        self.assertEqual("AWK40IMu-pl6AHs22MnV", item.unique_id_from_tool)
        self.assertEqual(bool, type(item.static_finding))
        self.assertEqual(True, item.static_finding)
        self.assertEqual(bool, type(item.dynamic_finding))
        self.assertEqual(False, item.dynamic_finding)
        my_file_handle.close()

    def test_detailed_parse_file_with_rule_undefined(self):
        """The vulnerability's rule is not in the list of rules"""
        my_file_handle, _product, _engagement, test = self.init(
            get_unit_tests_scans_path("sonarqube") / "sonar-rule-undefined.html",
        )
        parser = SonarQubeParser()
        parser.set_mode("detailed")
        findings = parser.get_findings(my_file_handle, test)
        self.assertEqual(1, len(findings))

        # check content
        item = findings[0]
        self.assertEqual(str, type(findings[0].title))
        self.assertEqual('"clone" should not be overridden', item.title)
        self.assertEqual(int, type(item.cwe))
        # no rule found -> 0
        self.assertEqual(0, item.cwe)
        self.assertEqual(bool, type(item.active))
        self.assertEqual(True, item.active)
        self.assertEqual(bool, type(item.verified))
        self.assertEqual(False, item.verified)
        self.assertEqual(str, type(item.description))
        self.assertEqual("No description provided", item.description)
        self.assertEqual(str, type(item.severity))
        self.assertEqual("Critical", item.severity)
        self.assertEqual(str, type(item.mitigation))
        self.assertEqual(
            'Remove this "clone" implementation; use a copy constructor or copy factory instead.',
            item.mitigation,
        )
        self.assertEqual(str, type(item.references))
        self.assertEqual("", item.references)
        self.assertEqual(str, type(item.file_path))
        self.assertEqual(
            "java/org/apache/catalina/util/URLEncoder.java", item.file_path,
        )
        self.assertEqual(str, type(item.line))
        self.assertEqual("190", item.line)
        self.assertEqual(str, type(item.unique_id_from_tool))
        self.assertEqual("AWK40IMu-pl6AHs22MnV", item.unique_id_from_tool)
        self.assertEqual(bool, type(item.static_finding))
        self.assertEqual(True, item.static_finding)
        self.assertEqual(bool, type(item.dynamic_finding))
        self.assertEqual(False, item.dynamic_finding)
        my_file_handle.close()

    # SonarQube Scan - report with aggregations to be made
    def test_file_name_aggregated_parse_file_with_vuln_on_same_filename(self):
        my_file_handle, _product, _engagement, test = self.init(
            get_unit_tests_scans_path("sonarqube") / "sonar-4-findings-3-to-aggregate.html",
        )
        parser = SonarQubeParser()
        findings = parser.get_findings(my_file_handle, test)
        # specific verifications
        self.assertEqual(2, len(findings))
        # checking both items because they aren't always in the same order
        item1 = findings[0]
        item2 = findings[1]
        if item1.nb_occurences == 3:
            aggregatedItem = item1
            # there is nothing to aggregate on the other finding
            self.assertEqual(int, type(item2.nb_occurences))
            self.assertEqual(1, item2.nb_occurences)
        elif item2.nb_occurences == 3:
            aggregatedItem = item2
            # there is nothing to aggregate on the other finding
            self.assertEqual(int, type(item1.nb_occurences))
            self.assertEqual(1, item1.nb_occurences)
        else:
            self.fail("cannot find aggregated item")
        self.assertEqual(str, type(aggregatedItem.description))
        self.assertMultiLineEqual(
            "Because it is easy to extract strings from a compiled application, credentials should never be hard-coded. Do so, and they're almost guaranteed to\n"
            "end up in the hands of an attacker. This is particularly true for applications that are distributed.\n"
            "Credentials should be stored outside of the code in a strongly-protected encrypted configuration file or database.\n"
            "**Noncompliant Code Example**\n"
            "\n"
            "Connection conn = null;\n"
            "try {\n"
            '  conn = DriverManager.getConnection("jdbc:mysql://localhost/test?" +\n'
            '        "user=steve&amp;password=blue"); // Noncompliant\n'
            '  String uname = "steve";\n'
            '  String password = "blue";\n'
            '  conn = DriverManager.getConnection("jdbc:mysql://localhost/test?" +\n'
            '        "user=" + uname + "&amp;password=" + password); // Noncompliant\n'
            "\n"
            '  java.net.PasswordAuthentication pa = new java.net.PasswordAuthentication("userName", "1234".toCharArray());  // Noncompliant\n'
            "\n"
            "**Compliant Solution**\n"
            "\n"
            "Connection conn = null;\n"
            "try {\n"
            "  String uname = getEncryptedUser();\n"
            "  String password = getEncryptedPass();\n"
            '  conn = DriverManager.getConnection("jdbc:mysql://localhost/test?" +\n'
            '        "user=" + uname + "&amp;password=" + password);\n'
            "\n"
            "-----\n"
            "Occurences:\n"
            "Line: 12\n"
            "Line: 13\n"
            "Line: 14",
            aggregatedItem.description,
        )
        self.assertIsNone(aggregatedItem.line)
        self.assertIsNone(aggregatedItem.unique_id_from_tool)
        self.assertEqual(int, type(aggregatedItem.nb_occurences))
        my_file_handle.close()

    # SonarQube Scan detailed - report with aggregations to be made
    def test_detailed_parse_file_with_vuln_on_same_filename(self):
        my_file_handle, _product, _engagement, test = self.init(
            get_unit_tests_scans_path("sonarqube") / "sonar-4-findings-3-to-aggregate.html",
        )
        parser = SonarQubeParser()
        parser.set_mode("detailed")
        findings = parser.get_findings(my_file_handle, test)
        # specific verifications
        self.assertEqual(4, len(findings))
        my_file_handle.close()

    def test_detailed_parse_file_with_vuln_issue_3725(self):
        """
        SonarQube Scan detailed - report that crash
        see: https://github.com/DefectDojo/django-DefectDojo/issues/3725
        """
        my_file_handle, _product, _engagement, test = self.init(get_unit_tests_scans_path("sonarqube") / "sonar.html")
        parser = SonarQubeParser()
        parser.set_mode("detailed")
        findings = parser.get_findings(my_file_handle, test)
        # specific verifications
        self.assertEqual(322, len(findings))
        my_file_handle.close()

    def test_detailed_parse_file_table_has_whitespace(self):
        """
        From version 3.1.1: sonarqube-report has new template with some change.
        see: https://github.com/soprasteria/sonar-report/commit/7dab559e7ecf9ed319345e9262a8b160bd3af94f
        Data table will have some whitespaces, parser should strip it before compare or use these properties.
        """
        my_file_handle, _product, _engagement, test = self.init(
            get_unit_tests_scans_path("sonarqube") / "sonar-table-in-table-with-whitespace.html",
        )
        parser = SonarQubeParser()
        parser.set_mode("detailed")
        findings = parser.get_findings(my_file_handle, test)
        self.assertEqual(1, len(findings))

        # check content
        item = findings[0]
        self.assertEqual(str, type(findings[0].title))
        self.assertEqual('"clone" should not be overridden', item.title)
        self.assertEqual(int, type(item.cwe))
        self.assertEqual(0, item.cwe)
        self.assertEqual(bool, type(item.active))
        self.assertEqual(True, item.active)
        self.assertEqual(bool, type(item.verified))
        self.assertEqual(False, item.verified)
        self.assertEqual(str, type(item.description))
        self.assertMultiLineEqual(
            "Many consider clone and Cloneable broken in Java, largely because the rules for overriding clone are tricky\n"
            "and difficult to get right, according to Joshua Bloch:\n"
            "\n"
            "  Object's clone method is very tricky. It's based on field copies, and it's \"extra-linguistic.\" It creates an object without calling a constructor.\n"
            "  There are no guarantees that it preserves the invariants established by the constructors. There have been lots of bugs over the years, both in and\n"
            "  outside Sun, stemming from the fact that if you just call super.clone repeatedly up the chain until you have cloned an object, you have a shallow\n"
            "  copy of the object. The clone generally shares state with the object being cloned. If that state is mutable, you don't have two independent objects.\n"
            "  If you modify one, the other changes as well. And all of a sudden, you get random behavior.\n"
            "\n"
            "A copy constructor or copy factory should be used instead.\n"
            "This rule raises an issue when clone is overridden, whether or not Cloneable is implemented.\n"
            "**Noncompliant Code Example**\n"
            "\n"
            "public class MyClass {\n"
            "  // ...\n"
            "\n"
            "  public Object clone() { // Noncompliant\n"
            "    //...\n"
            "  }\n"
            "}\n"
            "\n"
            "**Compliant Solution**\n"
            "\n"
            "public class MyClass {\n"
            "  // ...\n"
            "\n"
            "  MyClass (MyClass source) {\n"
            "    //...\n"
            "  }\n"
            "}",
            item.description,
        )
        self.assertEqual(str, type(item.severity))
        self.assertEqual("Critical", item.severity)
        self.assertEqual(str, type(item.mitigation))
        self.assertEqual(
            'Remove this "clone" implementation; use a copy constructor or copy factory instead.',
            item.mitigation,
        )
        self.assertEqual(str, type(item.references))
        self.assertMultiLineEqual(
            "squid:S2975\nCopy Constructor versus Cloning\nS2157\nS1182",
            item.references,
        )
        self.assertEqual(str, type(item.file_path))
        self.assertEqual(
            "java/org/apache/catalina/util/URLEncoder.java", item.file_path,
        )
        self.assertEqual(str, type(item.line))
        self.assertEqual("190", item.line)
        self.assertEqual(str, type(item.unique_id_from_tool))
        self.assertEqual("AWK40IMu-pl6AHs22MnV", item.unique_id_from_tool)
        self.assertEqual(bool, type(item.static_finding))
        self.assertEqual(True, item.static_finding)
        self.assertEqual(bool, type(item.dynamic_finding))
        self.assertEqual(False, item.dynamic_finding)
        my_file_handle.close()

    def test_detailed_parse_json_file_with_no_vulnerabilities_has_no_findings(self):
        my_file_handle, _product, _engagement, test = self.init(
            get_unit_tests_scans_path("sonarqube") / "sonar-no-finding.json",
        )
        parser = SonarQubeParser()
        parser.set_mode("detailed")
        findings = parser.get_findings(my_file_handle, test)
        self.assertEqual(0, len(findings))
        my_file_handle.close()

    def test_detailed_parse_json_file_with_single_vulnerability_has_single_finding(self):
        my_file_handle, _product, _engagement, test = self.init(
            get_unit_tests_scans_path("sonarqube") / "sonar-single-finding.json",
        )
        parser = SonarQubeParser()
        parser.set_mode("detailed")
        findings = parser.get_findings(my_file_handle, test)
        # common verifications
        self.assertEqual(1, len(findings))
        # specific verifications
        item = findings[0]
        self.assertEqual(str, type(item.description))
        self.maxDiff = None
        self.assertMultiLineEqual('A cross-site request forgery (CSRF) attack occurs when a trusted user of a web '
                                  'application can be forced, by an attacker, to perform sensitive\nactions that he '
                                  'didn&#8217;t intend, such as updating his profile or sending a message, more generally '
                                  'anything that can change the state of the\napplication.\nThe attacker can trick '
                                  'the user/victim to click on a link, corresponding to the privileged action, '
                                  'or to visit a malicious web site that embeds a\nhidden web request and as web '
                                  'browsers automatically include cookies, the actions can be authenticated and '
                                  'sensitive.\n**Ask Yourself Whether**\n\n   The web application uses cookies to '
                                  'authenticate users. \n   There exist sensitive operations in the web application '
                                  'that can be performed when the user is authenticated. \n   The state / resources '
                                  'of the web application can be modified by doing HTTP POST or HTTP DELETE requests '
                                  'for example. \n\nThere is a risk if you answered yes to any of those '
                                  'questions.\n**Recommended Secure Coding Practices**\n\n   Protection against CSRF '
                                  'attacks is strongly recommended:\n    \n       to be activated by default for all '
                                  'unsafe HTTP\n      methods. \n       implemented, for example, with an unguessable '
                                  'CSRF token \n      \n   Of course all sensitive operations should not be performed '
                                  'with safe HTTP methods like GET which are designed to be\n  used only for '
                                  'information retrieval. \n\n**Sensitive Code Example**\nFor a Django application, '
                                  'the code is sensitive when,\n\n   django.middleware.csrf.CsrfViewMiddleware is not '
                                  'used in the Django settings: \n\n\nMIDDLEWARE = [\n    '
                                  '\'django.middleware.security.SecurityMiddleware\','
                                  '\n    \'django.contrib.sessions.middleware.SessionMiddleware\','
                                  '\n    \'django.middleware.common.CommonMiddleware\','
                                  '\n    \'django.contrib.auth.middleware.AuthenticationMiddleware\','
                                  '\n    \'django.contrib.messages.middleware.MessageMiddleware\','
                                  '\n    \'django.middleware.clickjacking.XFrameOptionsMiddleware\',\n] # Sensitive: '
                                  'django.middleware.csrf.CsrfViewMiddleware is missing\n\n\n   the CSRF protection '
                                  'is disabled on a view: \n\n\n@csrf_exempt # Sensitive\ndef example(request):\n    '
                                  'return HttpResponse("default")\n\nFor a Flask application, the code is sensitive '
                                  'when,\n\n   the WTF_CSRF_ENABLED setting is set to false: \n\n\napp = Flask('
                                  '__name__)\napp.config[\'WTF_CSRF_ENABLED\'] = False # Sensitive\n\n\n   the '
                                  'application doesn&#8217;t use the CSRFProtect module: \n\n\napp = Flask(__name__) # '
                                  'Sensitive: CSRFProtect is missing\n\n@app.route(\'/\')\ndef hello_world():\n    '
                                  'return \'Hello, World!\'\n\n\n   the CSRF protection is disabled on a view: '
                                  '\n\n\napp = Flask(__name__)\ncsrf = CSRFProtect()\ncsrf.init_app('
                                  'app)\n\n@app.route(\'/example/\', methods=[\'POST\'])\n@csrf.exempt # '
                                  'Sensitive\ndef example():\n    return \'example \'\n\n\n   the CSRF protection is '
                                  'disabled on a form: \n\n\nclass unprotectedForm(FlaskForm):\n    class Meta:\n     '
                                  '   csrf = False # Sensitive\n\n    name = TextField(\'name\')\n    submit = '
                                  'SubmitField(\'submit\')\n\n**Compliant Solution**\nFor a Django application,'
                                  '\n\n   it is recommended to protect all the views with '
                                  'django.middleware.csrf.CsrfViewMiddleware: \n\n\nMIDDLEWARE = [\n    '
                                  '\'django.middleware.security.SecurityMiddleware\','
                                  '\n    \'django.contrib.sessions.middleware.SessionMiddleware\','
                                  '\n    \'django.middleware.common.CommonMiddleware\','
                                  '\n    \'django.middleware.csrf.CsrfViewMiddleware\', # Compliant\n    '
                                  '\'django.contrib.auth.middleware.AuthenticationMiddleware\','
                                  '\n    \'django.contrib.messages.middleware.MessageMiddleware\','
                                  '\n    \'django.middleware.clickjacking.XFrameOptionsMiddleware\',\n]\n\n\n   and '
                                  'to not disable the CSRF protection on specific views: \n\n\ndef example(request): '
                                  '# Compliant\n    return HttpResponse("default")\n\nFor a Flask application,'
                                  '\n\n   the CSRFProtect module should be used (and not disabled further with '
                                  'WTF_CSRF_ENABLED set to false):\n  \n\n\napp = Flask(__name__)\ncsrf = '
                                  'CSRFProtect()\ncsrf.init_app(app) # Compliant\n\n\n   and it is recommended to not '
                                  'disable the CSRF protection on specific views or forms: \n\n\n@app.route('
                                  '\'/example/\', methods=[\'POST\']) # Compliant\ndef example():\n    return '
                                  '\'example \'\n\nclass unprotectedForm(FlaskForm):\n    class Meta:\n        csrf = '
                                  'True # Compliant\n\n    name = TextField(\'name\')\n    submit = SubmitField('
                                  '\'submit\')\n\n'.strip(),
                                  item.description)
        self.assertEqual(str, type(item.line))
        self.assertEqual(8, 8)
        self.assertEqual(str, type(item.unique_id_from_tool))
        self.assertEqual("AYvNd32RyD1npIoQXyT1", item.unique_id_from_tool)
        my_file_handle.close()

    def test_detailed_parse_json_file_with_multiple_vulnerabilities_has_multiple_findings(self):
        my_file_handle, _product, _engagement, test = self.init(
            get_unit_tests_scans_path("sonarqube") / "sonar-6-findings.json",
        )
        parser = SonarQubeParser()
        parser.set_mode("detailed")
        findings = parser.get_findings(my_file_handle, test)
        # common verifications
        # (there is no aggregation to be done here)
        self.assertEqual(6, len(findings))
        my_file_handle.close()

    def test_parse_json_file_from_api_with_multiple_findings_json(self):
        my_file_handle, _product, _engagement, test = self.init(
            get_unit_tests_scans_path("sonarqube") / "findings_over_api.json",
        )
        parser = SonarQubeParser()
        findings = parser.get_findings(my_file_handle, test)
        self.assertEqual(5, len(findings))
        item = findings[0]
        self.assertEqual(str, type(item.description))
        self.assertEqual("OWASP:UsingComponentWithKnownVulnerability_fjioefjwoefijo", item.title)
        self.assertEqual("fjioefjwoefijo", item.unique_id_from_tool)
        self.assertEqual("Medium", item.severity)
        self.assertEqual("CVE-2024-2529", item.unsaved_vulnerability_ids[0])
        self.assertEqual("120", item.cwe)
        self.assertEqual("6.4", item.cvssv3_score)
        self.assertEqual("package", item.component_name)
        self.assertEqual("1.1.2", item.component_version)
        self.assertEqual("2023-10-16", item.date)
        item = findings[1]
        self.assertEqual("Web:TableWithoutCaptionCheck_asdfwfewfwefewf", item.title)
        self.assertEqual("asdfwfewfwefewf", item.unique_id_from_tool)
        self.assertEqual("Low", item.severity)
        self.assertEqual(0, item.cwe)
        self.assertIsNone(item.cvssv3_score)
        self.assertEqual("2023-07-25", item.date)
        item = findings[2]
        self.assertEqual("typescript:S1533_fjoiewfjoweifjoihugu-", item.title)
        self.assertEqual("fjoiewfjoweifjoihugu-", item.unique_id_from_tool)
        self.assertEqual("Low", item.severity)
        self.assertEqual("2024-01-29", item.date)
        item = findings[3]
        self.assertEqual("GHSA-frr2-c345-p7c2", item.unsaved_vulnerability_ids[0])
        self.assertEqual("2023-10-16", item.date)
        item = findings[4]
        self.assertEqual("CVE-2023-52428", item.unsaved_vulnerability_ids[0])
        self.assertEqual("nimbus-jose-jwt-9.24.4.jar", item.component_name)
        self.assertIsNone(item.component_version)
        self.assertEqual("2023-10-16", item.date)
        my_file_handle.close()

    def test_parse_json_file_from_api_with_multi_cwe_fabricated_copy(self):
        # Fabricated copy: the first finding's message carries multiple CWE
        # categories (CWE-120 + CWE-79); the primary CWE is the first (120).
        my_file_handle, _product, _engagement, test = self.init(
            get_unit_tests_scans_path("sonarqube") / "findings_over_api_multi_cwe_fabricated.json",
        )
        parser = SonarQubeParser()
        findings = parser.get_findings(my_file_handle, test)
        item = findings[0]
        self.assertEqual("120", item.cwe)
        self.assertEqual(["120", "79"], item.unsaved_cwes)
        my_file_handle.close()

    def test_parse_json_file_from_api_with_multiple_findings_hotspots_json(self):
        my_file_handle, _product, _engagement, test = self.init(
            get_unit_tests_scans_path("sonarqube") / "findings_over_api_hotspots.json",
        )
        parser = SonarQubeParser()
        findings = parser.get_findings(my_file_handle, test)
        self.assertEqual(4, len(findings))
        item = findings[0]
        self.assertEqual(str, type(item.description))
        self.assertEqual("typescript:7777_fwafewef", item.title)
        self.assertEqual("fwafewef", item.unique_id_from_tool)
        self.assertEqual("High", item.severity)
        self.assertEqual("2024-02-13", item.date)
        item = findings[1]
        self.assertEqual("Web:1222_cyxcvyxcvyxv", item.title)
        self.assertEqual("Low", item.severity)
        self.assertEqual("2023-07-27", item.date)
        item = findings[2]
        self.assertEqual("Web:9876_werrwerwerwer", item.title)
        self.assertEqual("Low", item.severity)
        self.assertEqual("2023-07-27", item.date)
        my_file_handle.close()

    def test_parse_json_file_from_api_with_empty_json(self):
        my_file_handle, _product, _engagement, test = self.init(
            get_unit_tests_scans_path("sonarqube") / "findings_over_api_empty.json",
        )
        parser = SonarQubeParser()
        findings = parser.get_findings(my_file_handle, test)
        self.assertEqual(0, len(findings))
        my_file_handle.close()

    def test_parse_json_file_from_api_with_emppty_zip(self):
        my_file_handle, _product, _engagement, test = self.init(
            get_unit_tests_scans_path("sonarqube") / "empty_zip.zip",
        )
        parser = SonarQubeParser()
        findings = parser.get_findings(my_file_handle, test)
        self.assertEqual(0, len(findings))
        my_file_handle.close()

    def test_parse_json_file_from_api_with_multiple_findings_zip(self):
        my_file_handle, _product, _engagement, test = self.init(
            get_unit_tests_scans_path("sonarqube") / "findings_over_api.zip",
        )
        parser = SonarQubeParser()
        findings = parser.get_findings(my_file_handle, test)
        self.assertEqual(6, len(findings))
        item = findings[0]
        self.assertEqual(str, type(item.description))
        self.assertEqual("OWASP:UsingComponentWithKnownVulnerability_fjioefjwoefijo", item.title)
        self.assertEqual("testapplication", item.file_path)
        self.assertEqual("Medium", item.severity)
        item = findings[3]
        self.assertEqual("OWASP:UsingComponentWithKnownVulnerability_fjioefjwo1123efijo", item.title)
        self.assertEqual("Low", item.severity)
        item = findings[5]
        self.assertEqual("typescript:S112533_fjoiewfjo1235gweifjoihugu-", item.title)
        self.assertEqual("Medium", item.severity)
        my_file_handle.close()

    def test_parse_json_file_issue_10150(self):
        my_file_handle, _product, _engagement, test = self.init(
            get_unit_tests_scans_path("sonarqube") / "issue_10150.json",
        )
        parser = SonarQubeParser()
        findings = parser.get_findings(my_file_handle, test)
        self.assertEqual(3, len(findings))
        item = findings[0]
        self.assertEqual("High", item.severity)
        item = findings[2]
        self.assertEqual("Medium", item.severity)
        my_file_handle.close()

    def test_detailed_parse_json_file_issue_16115_title_from_message(self):
        my_file_handle, _product, _engagement, test = self.init(
            get_unit_tests_scans_path("sonarqube") / "issue_16115.json",
        )
        parser = SonarQubeParser()
        parser.set_mode("detailed")
        findings = parser.get_findings(my_file_handle, test)
        self.assertEqual(7, len(findings))
        with self.subTest(case="message"):
            item = findings[0]
            self.assertEqual("Revoke and change this password, as it is compromised.", item.title)
            self.assertEqual("AZb-issue-16115-1", item.unique_id_from_tool)
            self.assertEqual("High", item.severity)
        with self.subTest(case="empty message falls back to rule_key"):
            item = findings[1]
            self.assertEqual("java:S1192_AZb-issue-16115-2", item.title)
            self.assertEqual("AZb-issue-16115-2", item.unique_id_from_tool)
        with self.subTest(case="long message is truncated"):
            item = findings[2]
            self.assertEqual(510, len(item.title))
            self.assertTrue(item.title.startswith("Make sure this long message is truncated "))
            self.assertTrue(item.title.endswith("..."))
            self.assertIn("**rule:** java:S2259", item.description)
        with self.subTest(case="whitespace-only message falls back to rule_key"):
            self.assertEqual("java:S108_AZb-issue-16115-4", findings[3].title)
        with self.subTest(case="missing message falls back to rule_key"):
            self.assertEqual("java:S2068_AZb-issue-16115-5", findings[4].title)
        with self.subTest(case="hotspot message"):
            self.assertEqual("Make sure this weak hash algorithm is not used in a sensitive context here.", findings[5].title)
        with self.subTest(case="null hotspot message falls back to rule_key"):
            self.assertEqual("java:S2245_AZb-hotspot-16115-2", findings[6].title)
        my_file_handle.close()

    def test_parse_json_file_issue_16115_keeps_rule_key_title(self):
        # "SonarQube Scan" hashes findings without a CWE on their title, so changing it would
        # close and re-create existing findings on reimport
        my_file_handle, _product, _engagement, test = self.init(
            get_unit_tests_scans_path("sonarqube") / "issue_16115.json",
        )
        parser = SonarQubeParser()
        findings = parser.get_findings(my_file_handle, test)
        self.assertEqual(
            [
                "java:S2068_AZb-issue-16115-1",
                "java:S1192_AZb-issue-16115-2",
                "java:S2259_AZb-issue-16115-3",
                "java:S108_AZb-issue-16115-4",
                "java:S2068_AZb-issue-16115-5",
                "java:S4790_AZb-hotspot-16115-1",
                "java:S2245_AZb-hotspot-16115-2",
            ],
            [item.title for item in findings],
        )
        my_file_handle.close()

    def test_parse_json_file_from_api_skips_unrecognized_issue_types(self):
        vuln_issue = {
            "key": "vuln-1",
            "rule": "java:S3649",
            "severity": "CRITICAL",
            "component": "app:second.java",
            "project": "app",
            "line": 12,
            "status": "OPEN",
            "message": "SQL injection issue",
            "creationDate": "2024-01-10T10:00:00+0000",
            "type": "VULNERABILITY",
            "scope": "MAIN",
        }
        unknown_issue = {
            "key": "unknown-1",
            "rule": "java:S9999",
            "severity": "MINOR",
            "component": "app:third.java",
            "project": "app",
            "line": 20,
            "status": "OPEN",
            "message": "Unknown issue type",
            "creationDate": "2024-01-10T10:00:00+0000",
            "type": "SECURITY_HOTSPOT",
            "scope": "MAIN",
        }
        bug_issue = {
            "key": "bug-1",
            "rule": "java:S2259",
            "severity": "MINOR",
            "component": "app:fourth.java",
            "project": "app",
            "line": 30,
            "status": "OPEN",
            "message": "Null pointer dereference",
            "creationDate": "2024-01-10T10:00:00+0000",
            "type": "BUG",
            "scope": "MAIN",
        }
        cases = [
            ("unknown-first", [unknown_issue, vuln_issue, bug_issue]),
            ("unknown-after-valid", [vuln_issue, unknown_issue, bug_issue]),
        ]
        for case_name, issues in cases:
            with self.subTest(case=case_name):
                payload = {
                    "paging": {"pageIndex": 1, "pageSize": 100, "total": len(issues)},
                    "components": [{"key": "app"}],
                    "issues": issues,
                }
                report = io.StringIO(json.dumps(payload))
                report.name = "report.json"
                test = Test(engagement=Engagement(product=Product()))
                findings = SonarQubeParser().get_findings(report, test)
                self.assertEqual(["vuln-1", "bug-1"], [item.unique_id_from_tool for item in findings])

    def test_parse_json_file_from_api_cvss_score_boundaries(self):
        cases = [
            ("cvss-10-0", "CVSS Score: 10.0 | Category: CWE-502", "10.0"),
            ("cvss-10-int", "CVSS Score: 10 | Category: CWE-502", "10"),
            ("cvss-zero", "CVSS Score: 0.0 | Category: CWE-200", "0.0"),
            ("cvss-two-decimals", "CVSS Score: 9.81 | Category: CWE-79", "9.81"),
            ("cvss-trailing-period", "Risk rated CVSS Score: 7.5.", "7.5"),
            ("cvss-non-dot-separator", "CVSS Score: 7a5 | Category: CWE-79", None),
            ("cvss-dash-separator", "CVSS Score: 9-1 | Category: CWE-79", None),
            ("cvss-over-10", "CVSS Score: 10.1 | Category: CWE-79", None),
            ("cvss-two-digits", "CVSS Score: 12.3 | Category: CWE-79", None),
            ("cvss-version-like", "CVSS Score: 7.5.1 | Category: CWE-79", None),
        ]
        for key, message, expected_score in cases:
            with self.subTest(case=key):
                payload = {
                    "paging": {"pageIndex": 1, "pageSize": 100, "total": 1},
                    "components": [{"key": "testapp"}],
                    "issues": [
                        {
                            "key": key,
                            "rule": "OWASP:UsingComponentWithKnownVulnerability",
                            "severity": "BLOCKER",
                            "component": "testapp",
                            "project": "testapp",
                            "status": "OPEN",
                            "message": message,
                            "creationDate": "2024-01-10T10:00:00+0000",
                            "type": "VULNERABILITY",
                            "scope": "MAIN",
                        },
                    ],
                }
                report = io.StringIO(json.dumps(payload))
                report.name = "report.json"
                test = Test(engagement=Engagement(product=Product()))
                findings = SonarQubeParser().get_findings(report, test)
                self.assertEqual(1, len(findings))
                self.assertEqual(expected_score, findings[0].cvssv3_score)

    def test_parse_zip_file_from_api_without_components_and_missing_severity(self):
        payload = {
            "paging": {"pageIndex": 1, "pageSize": 100, "total": 1},
            "issues": [
                {
                    "key": "issue-no-components",
                    "rule": "java:S1192",
                    "component": "testapp:src/Main.java",
                    "project": "testapp",
                    "line": 5,
                    "status": "OPEN",
                    "message": "Duplicate literal",
                    "creationDate": "2024-01-10T10:00:00+0000",
                    "type": "CODE_SMELL",
                    "scope": "MAIN",
                },
            ],
            "hotspots": [
                {
                    "key": "hotspot-no-probability",
                    "component": "testapp:src/Main.java",
                    "project": "testapp",
                    "securityCategory": "weak-cryptography",
                    "status": "TO_REVIEW",
                    "line": 9,
                    "message": "Check hash algorithm",
                    "ruleKey": "java:S4790",
                    "creationDate": "2024-01-10T10:00:00+0000",
                },
            ],
        }
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("issues.json", json.dumps(payload))
        buf.seek(0)
        buf.name = "report.zip"
        test = Test(engagement=Engagement(product=Product()))
        findings = SonarQubeParser().get_findings(buf, test)
        self.assertEqual(2, len(findings))
        self.assertEqual("Info", findings[0].severity)
        self.assertEqual("Info", findings[1].severity)
