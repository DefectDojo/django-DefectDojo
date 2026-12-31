"""
A stand-in for the network, for tests of the addresses requests are sent to.

Every connection opened inside network() lands on a server on this machine, whatever address
was asked for, so nothing outside it is contacted.
"""

import errno
import ipaddress
import os
import socket
import socketserver
import threading
from contextlib import contextmanager, suppress
from unittest.mock import patch

# The body of an answer, which only the log keeps.
ANSWER = "answer-7f3a"


class Handler(socketserver.StreamRequestHandler):

    """Reads one HTTP request, records it, and writes the answer set for its path."""

    def handle(self):
        request_line = self.rfile.readline().decode()
        if not request_line.strip():
            return
        method, target, _version = request_line.split()
        headers = {}
        while (line := self.rfile.readline().decode().strip()):
            name, _, value = line.partition(":")
            headers[name.lower()] = value.strip()
        body = self.rfile.read(int(headers.get("content-length", 0)))
        self.server.received.append((method, target, headers, body))
        path = "/" + target.split("://", 1)[-1].partition("/")[2]
        self.wfile.write(self.server.answers.get(path, answer(200)))


def answer(status, *headers, body=ANSWER):
    lines = [f"HTTP/1.1 {status} Status", f"Content-Length: {len(body)}", "Connection: close", *headers]
    return ("\r\n".join(lines) + "\r\n\r\n" + body).encode()


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self):
        super().__init__(("127.0.0.1", 0), Handler)
        self.received = []
        self.answers = {}
        self.asked_for = []


@contextmanager
def network(names=None, answers=None, down=()):
    """
    Resolve names from a table, and open every connection on a local server.

    A name has one answer per lookup, and the last one is repeated. A tuple is an answer of several addresses.
    Addresses in ``down`` refuse the connection.
    """
    names = names or {}
    lookups = dict.fromkeys(names, 0)

    def getaddrinfo(host, port, *args, **kwargs):
        with suppress(OSError):
            # The system resolver reads numbers as addresses too.
            host = socket.inet_ntoa(socket.inet_aton(host))
        try:
            found = (str(ipaddress.ip_address(host)),)
        except ValueError:
            found = ()
        if host in names:
            answers_for_name = names[host]
            found = answers_for_name[min(lookups[host], len(answers_for_name) - 1)]
            found = (found,) if isinstance(found, str) else found
            lookups[host] += 1
        if not found or "%" in host:  # The zone after a "%" is an interface this host does not have
            raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")
        return [
            (socket.AF_INET6 if ":" in address else socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, port))
            for address in found
        ]

    with Server() as server:
        server.answers.update(answers or {})

        def create_connection(address, *args, **kwargs):
            server.asked_for.append(address[0])
            if address[0] in down:
                raise ConnectionRefusedError(errno.ECONNREFUSED, "Connection refused")
            sock = socket.socket()
            sock.settimeout(5)
            sock.connect(server.server_address)
            return sock

        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
        no_proxy = dict.fromkeys(("http_proxy", "https_proxy", "all_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"), "")
        try:
            with (
                patch.dict(os.environ, no_proxy | {"no_proxy": "", "NO_PROXY": ""}),
                patch("socket.getaddrinfo", getaddrinfo),
                patch("urllib3.util.connection.create_connection", create_connection),
            ):
                yield server
        finally:
            server.shutdown()


# URLs that are refused: (URL, names, answers).
NOT_ALLOWED = {
    "loopback": ("http://127.0.0.1:8080/", {}, {}),
    "link-local": ("http://169.254.169.254/latest/", {}, {}),
    "IPv4 inside IPv6": ("http://[64:ff9b::169.254.169.254]/", {}, {}),
    "a name for it": ("http://hooks.example.com/", {"hooks.example.com": ["169.254.169.254"]}, {}),
    "a name that changes": ("http://hooks.example.com/", {"hooks.example.com": ["8.8.8.8", "127.0.0.1"]}, {}),
}
REDIRECTED = (
    "http://hooks.example.com/start",
    {"hooks.example.com": ["8.8.8.8"]},
    {"/start": answer(307, "Location: http://169.254.169.254/latest/")},
)
REFUSAL = "This address is not allowed"
