"""The addresses a configured URL may not use."""

import ipaddress
from contextlib import suppress
from itertools import product
from urllib.parse import urlsplit

import requests
from urllib3.util import parse_url

from dojo.utils_ssrf import ConfiguredUrlNotAllowed, configured_url_session
from unittests.dojo_test_case import DojoTestCase
from unittests.local_network import answer, network

PUBLIC = "8.8.8.8"
NAMES = {"a.example.com": [PUBLIC]}

REFUSED_HOSTS = (
    # IPv4
    "0xa9fea9fe", "0xA9.0xFE.0xA9.0xFE", "2852039166", "0251.0376.0251.0376", "169.254.43518", "169.16689662",
    "0x7f000001", "0x7f.1", "2130706433", "017700000001", "127.1", "0", "0.0.0.0", "127.255.255.254",  # noqa: S104
    # Other digits and dots
    "\uff11\uff16\uff19.254.169.254", "169\u3002254\u3002169\u3002254", "169.254.169.25\u2463", "\u2460\u2461\u2466.0.0.1",
    # IPv4 inside IPv6
    "[::ffff:169.254.169.254]", "[::ffff:a9fe:a9fe]", "[0:0:0:0:0:ffff:a9fe:a9fe]", "[::169.254.169.254]",
    "[64:ff9b::a9fe:a9fe]", "[64:ff9b:1::a9fe:a9fe]", "[2002:a9fe:a9fe::]", "[::ffff:0:169.254.169.254]",
    "[2001:0:a9fe:a9fe::]", "[::ffff:127.0.0.1]", "[::ffff:0:127.0.0.1]",
    # IPv6
    "[::1]", "[::]", "[fe80::1]", "[fe80::a9fe:a9fe%25eth0]", "[fd00:ec2::254]", "[fd00:ec2::23]", "[fd20:ce::254]",
    "[fd00:42::42]", "[ff02::1]",
    # Cloud platforms
    "168.63.129.16", "100.100.100.200", "192.0.0.192", "169.254.170.2",
    # Names
    "localhost", "LOCALHOST.", "anything.localhost", "metadata.google.internal", "METADATA.google.internal.", "metadata",
)

# Refused where a proxy looks the host up, because no name is written like this.
REFUSED_THROUGH_A_PROXY = (
    "169.254.169.254.", "169.254.169.254..", "169.254.169.25%34", "169.254.169.25%2534", "1%2569.254.169.254",
    "0xa9fea9fe.", "169.254.169.0xfe", "a.example.8", "metadata.google.internal..", "metadata.google.\u2170nternal",
    "169.254.0169.254", "0169.0254.0169.0254", "[fe80::a9fe:a9fe%25nosuch]", "[::ffff:169.254.169.254%25nosuch]",
    "a..example.com", "a" * 64 + ".example.com",
)

AMBIGUOUS_URLS = (
    "http://a.example.com\\@169.254.169.254/",
    "http://169.254.169.254\\@a.example.com/",
    "http://a.example.com@169.254.169.254/",
    "http://169.254.169.254@a.example.com/",
    "http://a.example.com:80@169.254.169.254:80/",
    "http://a.example.com#@169.254.169.254/",
    "http://169.254.169.254#@a.example.com/",
    "http://a.example.com?@169.254.169.254/",
    "http://169.254.169.254?@a.example.com/",
    "http://a.example.com%2f@169.254.169.254/",
    "http://169.254.169.254%2f@a.example.com/",
    "http://169.254.169.254%00.a.example.com/",
    "http://169.254.169.254%0d%0aHost:%20a.example.com/",
    "http://a.example.com;@169.254.169.254/",
    "http://a.example.com @169.254.169.254/",
    "http://a.example.com\t@169.254.169.254/",
    "http://a.example.com\n@169.254.169.254/",
    "http://169.254.169.254\r\nHost: a.example.com/",
    " http://169.254.169.254/",
    "http:///169.254.169.254/",
    "http:/169.254.169.254/",
    "http:169.254.169.254/",
    "http:\\\\169.254.169.254\\",
    "//169.254.169.254/",
    "HTTP://169.254.169.254/",
    "http://169.254.169.254:80:a.example.com/",
    "http://[::ffff:169.254.169.254]@a.example.com/",
    "http://a.example.com[::1]/",
    "http://169.254.169.254?#",
    "http://169.254.169.254/#",
    "http://169.254.169.254/?x=",
)


def _allowed(host):
    try:
        return ipaddress.ip_address(host).is_global
    except ValueError:
        return host in NAMES


class TestRefusedAddresses(DojoTestCase):
    def _get(self, url, **kwargs):
        with configured_url_session() as session:
            return session.get(url, timeout=5, **kwargs)

    def test_refused_hosts(self):
        for host in REFUSED_HOSTS:
            with self.subTest(host), network() as server:
                with self.assertRaises(requests.exceptions.RequestException):
                    self._get(f"http://{host}/")
                self.assertEqual(server.asked_for, [])

    def test_ambiguous_urls(self):
        for url in AMBIGUOUS_URLS:
            with self.subTest(url), network(NAMES) as server:
                try:
                    self._get(url)
                except (requests.exceptions.RequestException, ValueError):
                    self.assertEqual(server.asked_for, [])
                self.assertLessEqual(set(server.asked_for), {PUBLIC})

    def test_ambiguous_urls_through_a_proxy(self):
        with network(NAMES | {"proxy.example.com": ["10.0.0.9"]}) as server:
            for url in (*AMBIGUOUS_URLS, *(f"http://{host}/" for host in REFUSED_HOSTS)):
                with self.subTest(url):
                    server.received.clear()
                    try:
                        self._get(url, proxies={"http": "http://proxy.example.com:3128"})
                    except (requests.exceptions.RequestException, ValueError):
                        self.assertEqual(server.received, [])
                    for _method, target, _headers, _body in server.received:
                        self.assertTrue(_allowed(urlsplit(target).hostname), target)
                        self.assertTrue(_allowed(parse_url(target).host), target)
                        self.assertNotIn("\\", target)

    def test_hosts_left_to_a_proxy(self):
        proxies = dict.fromkeys(("http", "https"), "http://proxy.example.com:3128")
        with network({"proxy.example.com": ["10.0.0.9"]}) as server:
            for scheme in ("http", "https"):
                for host in (*REFUSED_HOSTS, *REFUSED_THROUGH_A_PROXY):
                    with self.subTest(host, scheme=scheme):
                        with self.assertRaises(requests.exceptions.InvalidURL):
                            self._get(f"{scheme}://{host}/", proxies=proxies)
                        self.assertEqual(server.received, [])
                for host, sent in (
                    ("a.example.com", "a.example.com"), ("a.example.com.", "a.example.com."), ("a_b.example.com", "a_b.example.com"),
                    ("8.example.com", "8.example.com"), ("b\u00fccher.example.com", "xn--bcher-kva.example.com"),
                    (PUBLIC, PUBLIC), ("[2001:4860:4860::8888]", "[2001:4860:4860::8888]"),
                ):
                    with self.subTest(host, scheme=scheme):
                        server.received.clear()
                        with suppress(requests.exceptions.ConnectionError):  # No secure connection follows
                            self._get(f"{scheme}://{host}/", proxies=proxies)
                        self.assertEqual({target for _method, target, *_rest in server.received}, {
                            f"http://{sent}/" if scheme == "http" else f"{sent}:443",
                        })
                        server.received.clear()

    def test_redirects(self):
        locations = [f"http://{host}/" for host in REFUSED_HOSTS if host.isascii() and "%" not in host]
        locations += ["//169.254.169.254/", "http:\\\\169.254.169.254/", "http://a.example.com@169.254.169.254/"]
        for status in (301, 302, 303, 307, 308):
            for location in locations if status == 302 else locations[:1]:
                with self.subTest(location, status=status), network(NAMES, {"/": answer(status, f"Location: {location}")}) as server:
                    with suppress(requests.exceptions.RequestException):
                        self._get("http://a.example.com/")
                    self.assertEqual(set(server.asked_for), {PUBLIC})

    def test_a_redirect_after_an_allowed_redirect(self):
        answers = {"/": answer(302, "Location: /two"), "/two": answer(302, "Location: http://169.254.169.254/")}
        with network(NAMES, answers) as server:
            with self.assertRaises(ConfiguredUrlNotAllowed):
                self._get("http://a.example.com/")
            self.assertEqual([target for _method, target, *_rest in server.received], ["/", "/two"])

    def test_other_schemes(self):
        for location in ("file:///etc/passwd", "ftp://169.254.169.254/", "gopher://169.254.169.254/", "dict://127.0.0.1/"):
            with self.subTest(location), network(NAMES, {"/": answer(302, f"Location: {location}")}) as server:
                with self.assertRaises(requests.exceptions.RequestException):
                    self._get(location)
                with self.assertRaises(requests.exceptions.RequestException):
                    self._get("http://a.example.com/")
                self.assertEqual(server.asked_for, [PUBLIC])

    def test_a_name_that_changes_its_answer(self):
        for answers in ([PUBLIC, "169.254.169.254"], [PUBLIC, "127.0.0.1", PUBLIC], ["169.254.169.254", PUBLIC]):
            with self.subTest(answers), network({"a.example.com": answers}) as server:
                with self.assertRaises(ConfiguredUrlNotAllowed):
                    self._get("http://a.example.com/")
                self.assertEqual(server.asked_for, [])

    def test_the_address_connected_to_is_the_one_that_was_checked(self):
        with network({"a.example.com": [PUBLIC, PUBLIC, "169.254.169.254"]}) as server:
            self.assertEqual(self._get("http://a.example.com/").status_code, 200)
            self.assertEqual(server.asked_for, [PUBLIC])

    def test_every_address_of_a_name_is_tried(self):
        several = (("10.0.0.4", "10.0.0.5"), ("fd12::4", "10.0.0.5"), ("10.0.0.4", "fd12::4", "10.0.0.5"))
        for addresses, failure in product(several, (ConnectionRefusedError, TimeoutError)):
            names = {"a.example.com": [addresses]}
            with self.subTest(addresses, failure=failure), network(names, down=addresses[:-1], failure=failure) as server:
                self.assertEqual(self._get("http://a.example.com/").status_code, 200)
                self.assertEqual(server.asked_for, list(addresses))
                self.assertEqual(server.received[0][2]["host"], "a.example.com")

    def test_no_address_of_a_name_answers(self):
        addresses = ("10.0.0.4", "10.0.0.5")
        with network({"a.example.com": [addresses]}, down=addresses) as server:
            with self.assertRaises(requests.exceptions.ConnectionError):
                self._get("http://a.example.com/")
            self.assertEqual(server.asked_for, list(addresses))

    def test_a_name_with_a_refused_address_among_others(self):
        for addresses in ((PUBLIC, "169.254.169.254"), ("169.254.169.254", PUBLIC), ("10.0.0.5", PUBLIC, "127.0.0.1")):
            with self.subTest(addresses), network({"a.example.com": [addresses]}, down=(PUBLIC, "10.0.0.5")) as server:
                with self.assertRaises(ConfiguredUrlNotAllowed):
                    self._get("http://a.example.com/")
                self.assertEqual(server.asked_for, [])

    def test_a_second_request_on_the_same_session(self):
        with network({"a.example.com": [PUBLIC, PUBLIC, "169.254.169.254"]}) as server, configured_url_session() as session:
            self.assertEqual(session.get("http://a.example.com/", timeout=5).status_code, 200)
            with self.assertRaises(ConfiguredUrlNotAllowed):
                session.get("http://a.example.com/", timeout=5)
            self.assertEqual(server.asked_for, [PUBLIC])

    def test_a_host_header_does_not_change_the_address(self):
        with network(NAMES) as server, self.assertRaises(ConfiguredUrlNotAllowed):
            self._get("http://169.254.169.254/", headers={"Host": "a.example.com"})
        self.assertEqual(server.asked_for, [])
