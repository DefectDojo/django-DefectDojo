import socket
from unittest.mock import patch

import requests
import urllib3.connection

from dojo.utils_ssrf import (
    SSRFError,
    SSRFResolutionError,
    _PrivateAllowedHTTPConnection,  # noqa: PLC2701
    _SSRFSafeAdapter,  # noqa: PLC2701
    _SSRFSafeHTTPConnection,  # noqa: PLC2701
    make_ssrf_safe_session,
    validate_url_for_ssrf,
)
from unittests.dojo_test_case import DojoTestCase


def _addr_info(ip, port=80):
    """Build a minimal getaddrinfo-style return value for a single IP."""
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))]


_MIXED_ADDR_INFO = [
    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 80)),
    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.1.1", 80)),
]


class TestValidateUrlForSsrf(DojoTestCase):

    @patch("dojo.utils_ssrf.socket.getaddrinfo", return_value=_addr_info("8.8.8.8"))
    def test_valid_public_url_does_not_raise(self, mock_getaddrinfo):
        validate_url_for_ssrf("http://example.com/api")  # should not raise

    def test_file_scheme_raises(self):
        with self.assertRaisesRegex(SSRFError, "not permitted"):
            validate_url_for_ssrf("file:///etc/passwd")

    def test_gopher_scheme_raises(self):
        with self.assertRaisesRegex(SSRFError, "not permitted"):
            validate_url_for_ssrf("gopher://example.com")

    def test_no_hostname_raises(self):
        with self.assertRaisesRegex(SSRFError, "no hostname"):
            validate_url_for_ssrf("http://")

    def test_loopback_ip_raises(self):
        with self.assertRaisesRegex(SSRFError, "non-public address"):
            validate_url_for_ssrf("http://127.0.0.1/")

    def test_private_class_c_raises(self):
        with self.assertRaisesRegex(SSRFError, "non-public address"):
            validate_url_for_ssrf("http://192.168.1.1/")

    def test_private_class_a_raises(self):
        with self.assertRaisesRegex(SSRFError, "non-public address"):
            validate_url_for_ssrf("http://10.0.0.1/")

    def test_link_local_raises(self):
        with self.assertRaisesRegex(SSRFError, "non-public address"):
            validate_url_for_ssrf("http://169.254.1.1/")

    @patch("dojo.utils_ssrf.socket.getaddrinfo", side_effect=socket.gaierror("Name or service not known"))
    def test_unresolvable_hostname_raises(self, mock_getaddrinfo):
        with self.assertRaisesRegex(SSRFError, "Unable to resolve"):
            validate_url_for_ssrf("http://nonexistent.invalid/")

    @patch("dojo.utils_ssrf.socket.getaddrinfo", return_value=_MIXED_ADDR_INFO)
    def test_multi_address_with_private_ip_raises(self, mock_getaddrinfo):
        with self.assertRaisesRegex(SSRFError, "non-public address"):
            validate_url_for_ssrf("http://example.com/")


# Refused whether or not private networks are allowed.
_ALWAYS_REFUSED = {
    "loopback": "127.0.0.1",
    "IPv6 loopback": "[::1]",
    "link-local": "169.254.169.254",
    "IPv6 link-local": "[fe80::1]",
    "unspecified": "0.0.0.0",  # noqa: S104 - a destination, not a bind address
    "IPv6 unspecified": "[::]",
    "multicast": "224.0.0.1",
    "IPv6 multicast": "[ff0e::1]",
    "broadcast": "255.255.255.255",
    "reserved": "240.0.0.1",
    "IPv4-mapped link-local": "[::ffff:169.254.169.254]",
    "IPv4-mapped loopback": "[::ffff:127.0.0.1]",
    "IPv4-compatible loopback": "[::127.0.0.1]",
    "NAT64 link-local": "[64:ff9b::169.254.169.254]",
    "NAT64 loopback": "[64:ff9b::127.0.0.1]",
    "6to4 loopback": "[2002:7f00:1::]",
    "IPv4-translated link-local": "[::ffff:0:169.254.169.254]",
    "Azure platform": "168.63.129.16",
    "Alibaba Cloud platform": "100.100.100.200",
    "AWS platform": "[fd00:ec2::254]",
    "AWS platform, second address": "[fd00:ec2::23]",
    "Google Cloud platform": "[fd20:ce::254]",
    "Oracle Cloud platform": "[fd00:c1::a9fe:a9fe]",
}
_PRIVATE = {
    "10/8": "10.0.0.5",
    "172.16/12": "172.20.0.5",
    "192.168/16": "192.168.1.5",
    "shared address space": "100.64.0.5",
    "IPv6 unique local": "[fd12:3456::5]",
    "IPv6 site-local": "[fec0::5]",
    "IPv4-mapped private": "[::ffff:10.0.0.5]",
    "NAT64 private": "[64:ff9b::10.0.0.5]",
}
_PUBLIC = {
    "IPv4": "8.8.8.8",
    "IPv6": "[2001:4860:4860::8888]",
    "IPv4-mapped": "[::ffff:8.8.8.8]",
    "NAT64": "[64:ff9b::8.8.8.8]",
}


class TestPermittedAddresses(DojoTestCase):

    """Address literals, so nothing is looked up and nothing is contacted."""

    def test_always_refused(self):
        for label, host in _ALWAYS_REFUSED.items():
            for allow_private in (False, True):
                with self.subTest(label, allow_private=allow_private), self.assertRaisesRegex(SSRFError, "non-public address"):
                    validate_url_for_ssrf(f"http://{host}/", allow_private=allow_private)

    def test_private_networks_only_when_allowed(self):
        for label, host in _PRIVATE.items():
            with self.subTest(label):
                validate_url_for_ssrf(f"http://{host}/", allow_private=True)
                with self.assertRaisesRegex(SSRFError, "non-public address"):
                    validate_url_for_ssrf(f"http://{host}/")

    def test_public_addresses(self):
        for label, host in _PUBLIC.items():
            for allow_private in (False, True):
                with self.subTest(label, allow_private=allow_private):
                    validate_url_for_ssrf(f"https://{host}/", allow_private=allow_private)

    def test_refused_names(self):
        with patch("dojo.utils_ssrf.socket.getaddrinfo", return_value=_addr_info("8.8.8.8")):
            for name in ("localhost", "LOCALHOST.", "app.localhost", "metadata.google.internal"):
                with self.subTest(name), self.assertRaisesRegex(SSRFError, "stands for a non-public address"):
                    validate_url_for_ssrf(f"http://{name}/", allow_private=True)

    def test_port_out_of_range(self):
        with self.assertRaisesRegex(SSRFError, "Malformed URL"):
            validate_url_for_ssrf("http://8.8.8.8:99999/")

    @patch("dojo.utils_ssrf.socket.getaddrinfo", side_effect=socket.gaierror("Name or service not known"))
    def test_unresolved_name_is_told_apart(self, mock_getaddrinfo):
        with self.assertRaises(SSRFResolutionError):
            validate_url_for_ssrf("http://nonexistent.invalid/")


class TestMakeSsrfSafeSession(DojoTestCase):

    def test_returns_requests_session(self):
        session = make_ssrf_safe_session()
        self.assertIsInstance(session, requests.Session)

    def test_http_and_https_mounted_with_safe_adapter(self):
        session = make_ssrf_safe_session()
        self.assertIsInstance(session.get_adapter("http://example.com"), _SSRFSafeAdapter)
        self.assertIsInstance(session.get_adapter("https://example.com"), _SSRFSafeAdapter)


class TestConnectionAddressPinning(DojoTestCase):

    """The address the socket connects to must be the address that was checked."""

    def _connect_with(self, addr_infos):
        """Run _new_conn() and report the address urllib3 was handed."""
        seen = {}

        def capture(conn):
            seen["dns_host"] = conn._dns_host

        conn = _SSRFSafeHTTPConnection(host="example.com", port=80)
        with patch("dojo.utils_ssrf.socket.getaddrinfo", side_effect=addr_infos), \
             patch.object(urllib3.connection.HTTPConnection, "_new_conn", capture):
            conn._new_conn()
        return conn, seen["dns_host"]

    def test_second_lookup_cannot_redirect_the_connection(self):
        # A rebinding resolver answers public first, then loopback. Only the
        # first answer is checked, so only the first answer may be used.
        _conn, dns_host = self._connect_with([_addr_info("8.8.8.8"), _addr_info("127.0.0.1")])
        self.assertEqual(dns_host, "8.8.8.8")

    def test_hostname_restored_after_connecting(self):
        conn, _dns_host = self._connect_with([_addr_info("8.8.8.8")])
        self.assertEqual(conn.host, "example.com")

    @patch("dojo.utils_ssrf.socket.getaddrinfo", return_value=_addr_info("127.0.0.1"))
    def test_private_address_blocked_at_socket_creation(self, mock_getaddrinfo):
        conn = _SSRFSafeHTTPConnection(host="rebind.invalid", port=80)
        with self.assertRaisesRegex(SSRFError, "non-public address"):
            conn._new_conn()

    def test_private_networks_only_when_allowed_at_socket_creation(self):
        with patch("dojo.utils_ssrf.socket.getaddrinfo", return_value=_addr_info("10.0.0.5")), \
             patch.object(urllib3.connection.HTTPConnection, "_new_conn", lambda conn: conn._dns_host):
            self.assertEqual(_PrivateAllowedHTTPConnection(host="hooks.internal", port=80)._new_conn(), "10.0.0.5")
            with self.assertRaisesRegex(SSRFError, "non-public address"):
                _SSRFSafeHTTPConnection(host="hooks.internal", port=80)._new_conn()


def _redirect_to(location):
    def send(adapter, request, **kwargs):
        response = requests.Response()
        response.status_code = 302
        response.headers["Location"] = location
        response.url = request.url
        response.request = request
        response._content = b""
        return response
    return send


class TestProxiedRequests(DojoTestCase):

    """A proxy bypasses the pinned connections, so every hop is checked before it is sent."""

    def _proxied_session(self):
        session = make_ssrf_safe_session()
        session.proxies = {"http": "http://proxy.invalid:3128", "https": "http://proxy.invalid:3128"}
        return session

    def test_private_target_blocked_through_proxy(self):
        with self.assertRaisesRegex(SSRFError, "non-public address"):
            self._proxied_session().get("http://127.0.0.1/", timeout=1)

    def test_private_https_target_blocked_through_proxy(self):
        # An https target goes through the proxy's CONNECT tunnel: still checked before it is sent.
        with self.assertRaisesRegex(SSRFError, "non-public address"):
            self._proxied_session().get("https://127.0.0.1/", timeout=1)

    def test_public_target_answered_through_proxy(self):
        def ok(adapter, request, **kwargs):
            response = requests.Response()
            response.status_code = 200
            response.url = request.url
            response.request = request
            response._content = b"ok"
            return response

        with patch("dojo.utils_ssrf.socket.getaddrinfo", return_value=_addr_info("8.8.8.8")), \
             patch.object(requests.adapters.HTTPAdapter, "send", ok):
            response = self._proxied_session().get("http://example.com/", timeout=1)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.content, b"ok")

    def test_each_redirect_hop_checked_before_send(self):
        """The proxy setting is incidental: HTTPAdapter.send is patched, so this checks the hop guard in send()."""
        real_getaddrinfo = socket.getaddrinfo

        def public_example_com(host, *args, **kwargs):
            return _addr_info("8.8.8.8") if host == "example.com" else real_getaddrinfo(host, *args, **kwargs)

        with patch("dojo.utils_ssrf.socket.getaddrinfo", side_effect=public_example_com), \
             patch.object(requests.adapters.HTTPAdapter, "send", _redirect_to("http://127.0.0.1/internal")), \
             self.assertRaisesRegex(SSRFError, "non-public address"):
            self._proxied_session().get("http://example.com/", timeout=1)

    def test_unresolved_name_left_to_the_proxy_only_when_asked(self):
        def ok(adapter, request, **kwargs):
            response = requests.Response()
            response.status_code = 200
            response.url = request.url
            response.request = request
            response._content = b"ok"
            return response

        proxies = {"http": "http://proxy.invalid:3128"}
        with patch("dojo.utils_ssrf.socket.getaddrinfo", side_effect=socket.gaierror("Name or service not known")), \
             patch.object(requests.adapters.HTTPAdapter, "send", ok):
            session = make_ssrf_safe_session(proxy_may_resolve=True)
            self.assertEqual(session.get("http://example.com/", timeout=1, proxies=proxies).status_code, 200)
            with self.assertRaisesRegex(SSRFError, "stands for a non-public address"):
                session.get("http://metadata.google.internal/", timeout=1, proxies=proxies)
            with self.subTest("no proxy"), self.assertRaises(SSRFResolutionError):
                session.get("http://example.com/", timeout=1, proxies={"http": None})
            with self.subTest("default"), self.assertRaises(SSRFResolutionError):
                make_ssrf_safe_session().get("http://example.com/", timeout=1, proxies=proxies)
