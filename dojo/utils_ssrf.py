"""
SSRF (Server-Side Request Forgery) protection utilities.

Provides a requests.Session that validates outbound URLs against private/reserved
IP ranges at socket-creation time, closing the DNS rebinding (TOCTOU) window that
exists when validation is performed only as a pre-flight step.

Through an HTTP proxy the session never opens a socket to the target, so the
socket-level check does not run. There every request (each redirect hop included)
gets the pre-flight check in the adapter's send() instead. The proxy resolves the
name again, so through a proxy the DNS rebinding window stays open.

Usage:
    from dojo.utils_ssrf import make_ssrf_safe_session, validate_url_for_ssrf, SSRFError

    # Pre-flight validation (raises SSRFError with a human-readable message):
    validate_url_for_ssrf(url)

    # Safe session (validates at socket-creation time on every request; through a
    # proxy, a pre-flight check on every request instead):
    session = make_ssrf_safe_session()
    response = session.get(url)

Both take allow_private=True for a URL an administrator configures, which may well point
at a service on the deployment's own network. Loopback, link-local, multicast, reserved
and cloud platform addresses are refused either way.

For such a URL, configured_url_session() reads DD_OUTBOUND_BLOCK_PRIVATE_NETWORKS and raises
requests exceptions, and guard_configured_url_session() does the same to a session a client
library made for itself:

    with configured_url_session() as session:
        response = session.post(url)
"""

import contextlib
import ipaddress
import re
import socket
from urllib.parse import urlparse

import requests
import urllib3.connection
import urllib3.connectionpool
from django.conf import settings
from requests.adapters import DEFAULT_POOLBLOCK, DEFAULT_POOLSIZE, HTTPAdapter
from requests.utils import select_proxy
from urllib3.exceptions import ConnectTimeoutError, NewConnectionError


class SSRFError(ValueError):

    """Raised when a URL is determined to be unsafe for server-side requests."""


class SSRFResolutionError(SSRFError):

    """Raised when a hostname does not resolve, so there is no address to check."""


class ConfiguredUrlNotAllowed(requests.exceptions.InvalidURL):

    """A URL an administrator configured points at an address requests are not sent to."""


# For the person who configured the URL. The SSRFError has the detail, for the log.
URL_NOT_ALLOWED = (
    "This address is not allowed. Loopback, link-local and reserved addresses cannot be used, "
    "nor private networks where this server blocks them."
)

_ALLOWED_SCHEMES = frozenset({"http", "https"})

# Networks a deployment uses for its own services, reachable with allow_private.
_PRIVATE_NETWORKS = tuple(ipaddress.ip_network(cidr) for cidr in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "198.18.0.0/15", "fc00::/7", "fec0::/10",
))

# Addresses reserved by cloud platforms.
_PLATFORM_NETWORKS = tuple(ipaddress.ip_network(cidr) for cidr in (
    "168.63.129.16/32",  # Azure
    "100.100.100.200/32",  # Alibaba Cloud
    "fd00:ec2::/32",  # AWS
    "fd20:ce::254/128",  # Google Cloud
    "fd00:c1::a9fe:a9fe/128",  # Oracle Cloud
    "fd00:42::42/128",  # Scaleway
))

# Names reserved the same way.
_REFUSED_NAMES = frozenset({
    "localhost", "metadata", "metadata.google.internal", "metadata.goog",
    "instance-data", "instance-data.ec2.internal",
})

# A name as a proxy is given it. One that ends in a number is an address in another form.
_PLAIN_NAME = re.compile(r"[a-z0-9_-]{1,63}(\.[a-z0-9_-]{1,63})*", re.IGNORECASE | re.ASCII)
_NUMBER = re.compile(r"[0-9]*|0x[0-9a-f]*", re.IGNORECASE | re.ASCII)

# IPv6 ranges whose last four bytes are an IPv4 address: NAT64, IPv4-compatible and IPv4-translated.
_IPV4_IN_IPV6_NETWORKS = tuple(ipaddress.ip_network(cidr) for cidr in ("64:ff9b::/96", "::/96", "::ffff:0:0:0/96"))


def _unwrap_ipv4(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Return the IPv4 address an IPv6 address stands for, or the address itself."""
    if ip.version == 6:
        if ip.ipv4_mapped is not None:
            return ip.ipv4_mapped
        # ::1 and :: are in ::/96 too, and unwrap to addresses that are refused as well.
        if any(ip in network for network in _IPV4_IN_IPV6_NETWORKS):
            return ipaddress.IPv4Address(ip.packed[12:])
    return ip


def _is_allowed(ip: ipaddress.IPv4Address | ipaddress.IPv6Address, *, allow_private: bool) -> bool:
    ip = _unwrap_ipv4(ip)
    if ip.is_multicast or any(ip in network for network in _PLATFORM_NETWORKS):
        return False
    if any(ip in network for network in _PRIVATE_NETWORKS):
        return allow_private
    # ip.is_global is False for loopback, link-local (169.254.x.x), reserved, and
    # unspecified addresses.
    return ip.is_global


def _check_ip(ip_str: str, *, allow_private: bool = False) -> None:
    """Raise SSRFError if requests to the IP address are not permitted."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError as exc:
        msg = f"Cannot parse IP address: {ip_str!r}"
        raise SSRFError(msg) from exc

    if not _is_allowed(ip, allow_private=allow_private):
        msg = (
            f"Blocked: URL resolved to non-public address {ip}. "
            f"Requests to {'' if allow_private else 'private, '}loopback, link-local, or reserved "
            "addresses are not permitted."
        )
        raise SSRFError(msg)


def _resolve_and_check(hostname: str, port: int, *, allow_private: bool = False) -> list[str]:
    """Resolve hostname, verify every returned address is permitted, and return them in order."""
    name = hostname.lower().rstrip(".")
    if name in _REFUSED_NAMES or name.endswith(".localhost"):
        msg = f"Blocked: hostname {hostname!r} stands for a non-public address."
        raise SSRFError(msg)

    try:
        addr_infos = socket.getaddrinfo(
            hostname, port, socket.AF_UNSPEC, socket.SOCK_STREAM,
        )
    except (socket.gaierror, UnicodeError) as exc:
        msg = f"Unable to resolve hostname {hostname!r}: {exc}"
        raise SSRFResolutionError(msg) from exc

    if not addr_infos:
        msg = f"No addresses returned for hostname {hostname!r}"
        raise SSRFResolutionError(msg)

    addresses = list(dict.fromkeys(sockaddr[0] for _family, _type, _proto, _canon, sockaddr in addr_infos))
    for address in addresses:
        _check_ip(address, allow_private=allow_private)

    return addresses


def _check_proxied_host(hostname: str, *, allow_private: bool = False) -> None:
    """Raise SSRFError unless a host that is left to a proxy is a plain name or a permitted address."""
    name = hostname.rstrip(".")
    try:
        ipaddress.ip_address(name)
    except ValueError:
        if not _PLAIN_NAME.fullmatch(name) or _NUMBER.fullmatch(name.rpartition(".")[2]):
            msg = f"Blocked: {hostname!r} is not a plain name or a standard address."
            raise SSRFError(msg) from None
    else:
        _check_ip(name, allow_private=allow_private)


def validate_url_for_ssrf(url: str, *, allow_private: bool = False) -> None:
    """
    Pre-flight SSRF validation for a URL.

    Checks:
    - Scheme is http or https (blocks file://, gopher://, etc.)
    - Every resolved IP address is globally routable (blocks RFC 1918,
      loopback 127.x, link-local 169.254.x.x, and other reserved ranges).
      With allow_private, private networks are permitted as well.

    Raises SSRFError with a descriptive message if the URL is unsafe, and its
    subclass SSRFResolutionError if the hostname does not resolve.
    This is a best-effort pre-flight check; use make_ssrf_safe_session() for
    socket-level enforcement that also mitigates DNS rebinding.
    """
    try:
        parsed = urlparse(url)
        explicit_port = parsed.port
    except Exception as exc:
        msg = f"Malformed URL: {url!r}"
        raise SSRFError(msg) from exc

    if parsed.scheme not in _ALLOWED_SCHEMES:
        msg = (
            f"URL scheme {parsed.scheme!r} is not permitted. "
            "Only 'http' and 'https' are allowed."
        )
        raise SSRFError(msg)

    hostname = parsed.hostname
    if not hostname:
        msg = f"URL has no hostname: {url!r}"
        raise SSRFError(msg)

    port = explicit_port or (443 if parsed.scheme == "https" else 80)
    _resolve_and_check(hostname, port, allow_private=allow_private)


# ---------------------------------------------------------------------------
# urllib3 connection subclasses — the hostname is resolved once, every address
# it returns is checked, and the socket is then opened against those checked
# addresses, each in turn until one answers. urllib3 never resolves the name a
# second time, so there is no window in which the answer can change.
# ---------------------------------------------------------------------------

class _SSRFSafePinnedConnection:
    allow_private = False

    def _new_conn(self) -> socket.socket:
        hostname = self._dns_host
        *others, last = _resolve_and_check(hostname, self.port, allow_private=self.allow_private)
        try:
            for address in others:
                self._dns_host = address
                with contextlib.suppress(NewConnectionError, ConnectTimeoutError):
                    return super()._new_conn()
            self._dns_host = last
            return super()._new_conn()
        finally:
            # urllib3 reads self.host for the Host header, TLS SNI and certificate
            # verification after this returns, so put the hostname back.
            self._dns_host = hostname


class _SSRFSafeHTTPConnection(_SSRFSafePinnedConnection, urllib3.connection.HTTPConnection):
    pass


class _SSRFSafeHTTPSConnection(_SSRFSafePinnedConnection, urllib3.connection.HTTPSConnection):
    pass


class _SSRFSafeHTTPConnectionPool(urllib3.connectionpool.HTTPConnectionPool):
    ConnectionCls = _SSRFSafeHTTPConnection


class _SSRFSafeHTTPSConnectionPool(urllib3.connectionpool.HTTPSConnectionPool):
    ConnectionCls = _SSRFSafeHTTPSConnection


_SAFE_POOL_CLASSES = {
    "http": _SSRFSafeHTTPConnectionPool,
    "https": _SSRFSafeHTTPSConnectionPool,
}


class _PrivateAllowedHTTPConnection(_SSRFSafeHTTPConnection):
    allow_private = True


class _PrivateAllowedHTTPSConnection(_SSRFSafeHTTPSConnection):
    allow_private = True


class _PrivateAllowedHTTPConnectionPool(urllib3.connectionpool.HTTPConnectionPool):
    ConnectionCls = _PrivateAllowedHTTPConnection


class _PrivateAllowedHTTPSConnectionPool(urllib3.connectionpool.HTTPSConnectionPool):
    ConnectionCls = _PrivateAllowedHTTPSConnection


_PRIVATE_ALLOWED_POOL_CLASSES = {
    "http": _PrivateAllowedHTTPConnectionPool,
    "https": _PrivateAllowedHTTPSConnectionPool,
}


class _SSRFSafeAdapter(HTTPAdapter):

    """
    A requests HTTPAdapter that injects SSRF-safe connection classes into the
    urllib3 pool manager so that IP validation happens at socket-creation time
    on every request, including after redirects.
    """

    def __init__(self, *args, allow_private: bool = False, proxy_may_resolve: bool = False, **kwargs):
        # HTTPAdapter.__init__ calls init_poolmanager, which reads allow_private.
        self._allow_private = allow_private
        self._proxy_may_resolve = proxy_may_resolve
        super().__init__(*args, **kwargs)

    def init_poolmanager(self, connections, maxsize, block=DEFAULT_POOLBLOCK, **pool_kwargs):
        super().init_poolmanager(connections, maxsize, block, **pool_kwargs)
        # Replace the pool classes after the manager is created.
        # pool_classes_by_scheme is a plain dict on the instance, so this
        # only affects this adapter's pool manager.
        self.poolmanager.pool_classes_by_scheme = (
            _PRIVATE_ALLOWED_POOL_CLASSES if self._allow_private else _SAFE_POOL_CLASSES
        )

    def send(self, request, stream=False, timeout=None, verify=True, cert=None, proxies=None):  # noqa: FBT002 - HTTPAdapter's signature
        # Through a proxy urllib3 never opens a socket to the target, so the pinned
        # connections above do not run. requests calls send() for every redirect hop.
        try:
            validate_url_for_ssrf(request.url, allow_private=self._allow_private)
        except SSRFResolutionError:
            if not (self._proxy_may_resolve and select_proxy(request.url, proxies)):
                raise
        if select_proxy(request.url, proxies):
            _check_proxied_host(urlparse(request.url).hostname, allow_private=self._allow_private)
        return super().send(request, stream=stream, timeout=timeout, verify=verify, cert=cert, proxies=proxies)


def make_ssrf_safe_session(*, allow_private: bool = False, proxy_may_resolve: bool = False) -> requests.Session:
    """
    Return a requests.Session with SSRF protection applied at the socket level.

    Every outbound request made through this session will have its resolved IP
    validated against the private/reserved range blocklist immediately before
    the OS socket is opened, preventing both:
    - Direct requests to internal IP ranges
    - DNS rebinding attacks

    Through a proxy no socket is opened to the target, so each request (each
    redirect hop included) is checked with a pre-flight resolve in send() instead.
    The proxy resolves the name again, so that path does not close DNS rebinding.

    allow_private permits private networks, for URLs an administrator configures.
    proxy_may_resolve hands the proxy a name this host cannot resolve, for deployments
    where only the proxy can resolve external names. Without it such a request is refused.
    """
    return _mount(requests.Session(), _SSRFSafeAdapter(
        pool_maxsize=DEFAULT_POOLSIZE, allow_private=allow_private, proxy_may_resolve=proxy_may_resolve,
    ))


def _mount(session: requests.Session, adapter: HTTPAdapter) -> requests.Session:
    """Send everything the session requests through the adapter, replacing any it already has."""
    session.adapters.clear()
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    return session


class _ConfiguredUrlAdapter(_SSRFSafeAdapter):

    """
    The adapter for URLs an administrator configures.

    Private networks are permitted unless DD_OUTBOUND_BLOCK_PRIVATE_NETWORKS is on, and a name
    only the proxy can resolve is left to the proxy. A refusal is a requests exception, so the
    code that handles a failed request handles it too.
    """

    def __init__(self):
        super().__init__(
            pool_maxsize=DEFAULT_POOLSIZE,
            allow_private=not settings.OUTBOUND_BLOCK_PRIVATE_NETWORKS,
            proxy_may_resolve=True,
        )

    def send(self, request, *args, **kwargs):
        try:
            return super().send(request, *args, **kwargs)
        except SSRFResolutionError as exc:
            raise requests.exceptions.ConnectionError(str(exc), request=request) from exc
        except SSRFError as exc:
            raise ConfiguredUrlNotAllowed(str(exc), request=request) from exc


def guard_configured_url_session(session: requests.Session) -> requests.Session:
    """
    Check every address a session connects to, for a client library that makes its own session.

    :raises ConfiguredUrlNotAllowed: From the session's requests, when the URL or a redirect
        leads to an address that is not permitted.
    """
    return _mount(session, _ConfiguredUrlAdapter())


def configured_url_session() -> requests.Session:
    """Return a session for URLs an administrator configures. See guard_configured_url_session()."""
    return guard_configured_url_session(requests.Session())


def describe_request_failure(error: Exception) -> str:
    """
    Describe a failed request to a configured URL, for an alert, a stored note or a page.

    Each kind of failure has a fixed sentence. The log has the original.
    """
    match error:
        case ConfiguredUrlNotAllowed():
            return URL_NOT_ALLOWED
        case requests.exceptions.HTTPError(response=requests.Response(status_code=status_code)):
            return f"Response status code: {status_code}"
        case requests.exceptions.Timeout():
            return "The request timed out."
        case requests.exceptions.SSLError():
            return "A secure connection could not be established."
        case requests.exceptions.ConnectionError():
            return "The connection failed."
        case requests.exceptions.RequestException():
            return "The request could not be completed."
        case _:
            return str(error)
