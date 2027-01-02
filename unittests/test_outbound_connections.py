"""
Code that connects to another server uses the shared session in dojo.utils_ssrf.

Everything else that opens a connection is listed here with the reason.
"""

import ast
import re
from collections import Counter
from pathlib import Path

from django.conf import settings

from unittests.dojo_test_case import DojoTestCase

# What opens a connection, by module. "*" is every name in it.
_HTTP_VERBS = {"get", "post", "put", "patch", "delete", "head", "options", "request", "stream"}
OPENS_CONNECTIONS = {
    "aiohttp": {"*"},
    "anthropic": {"*"},
    "asyncio": {"open_connection"},
    "azure": {"*"},
    "boto3": {"*"},
    "botocore.session": {"*"},
    "django_auth_ldap.backend": {"LDAPBackend"},
    "dns": {"*"},
    "feedparser": {"parse"},
    "ftplib": {"*"},
    "git": {"Repo"},
    "github": {"Github", "GithubIntegration", "MainClass"},
    "gitlab": {"Gitlab"},
    "google.auth": {"*"},
    "google.cloud": {"*"},
    "googleapiclient": {"*"},
    "grpc": {"insecure_channel", "secure_channel"},
    "http.client": {"HTTPConnection", "HTTPSConnection"},
    "httpcore": {"*"},
    "httpx": _HTTP_VERBS | {"AsyncClient", "AsyncHTTPTransport", "Client", "HTTPTransport"},
    "imaplib": {"*"},
    "jira": {"JIRA", "client"},
    "jwt": {"PyJWKClient"},
    "ldap": {"initialize", "ldapobject", "open"},
    "ldap3": {"*"},
    "msal": {"*"},
    "openai": {"*"},
    "paramiko": {"*"},
    "poplib": {"*"},
    "pycurl": {"*"},
    "requests": _HTTP_VERBS | {"Session", "api", "session", "sessions"},
    "requests.adapters": {"HTTPAdapter"},
    "requests_oauthlib": {"*"},
    "saml2": {"*"},
    "slack_sdk": {"*"},
    "smtplib": {"*"},
    "social_core.backends": {"*"},
    "socket": {"create_connection", "socket"},
    "telnetlib": {"*"},
    "urllib.request": {"*"},
    "urllib3": {
        "HTTPConnectionPool", "HTTPSConnectionPool", "PoolManager", "ProxyManager", "connection", "connection_from_url",
        "connectionpool", "poolmanager", "proxy_from_url", "request",
    },
    "weasyprint": {"HTML"},
    "websocket": {"*"},
    "websockets": {"*"},
    "xmlrpc.client": {"*"},
}

# Programs that connect to an address they are given, and what runs a program.
_PROGRAMS = {"curl", "dig", "ftp", "git", "nc", "nslookup", "openssl", "ping", "scp", "sftp", "ssh", "telnet", "wget"}
_RUNS_A_PROGRAM = re.compile(
    r"(?:subprocess|os|asyncio)\.(?:\w*exec\w*|\w*shell|\w*spawn\w*|call|check_\w+|Popen|popen|run|system)",
)
_IMPORTS_A_MODULE = {"importlib.import_module", "__import__"}

# Where the check is made.
CHECKED = "dojo/utils_ssrf.py"

# Why each connection may be opened without it, and how many times the file does so.
ALLOWED = {
    "The address is fixed in the code": {
        "dojo/announcement/os_message.py": 1,
        "dojo/github/services.py": 5,
        "dojo/management/commands/import_github_languages.py": 1,
        "dojo/notifications/helper.py": 2,  # Slack
        "dojo/product/ui/views.py": 1,  # GitHub
    },
    "The client checks every address itself: AddressCheckedJIRA": {
        "dojo/jira/helper.py": 1,
    },
}


def _dotted(node):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    return [node.id, *reversed(parts)] if isinstance(node, ast.Name) else None


def _opens_a_connection(name):
    for module, names in OPENS_CONNECTIONS.items():
        if name.startswith(module + "."):
            return "*" in names or name[len(module) + 1:].split(".")[0] in names
    return False


def _by_name(called, node):
    """Return what a call reaches through a string: a module it imports by name, or a program it runs."""
    text = node.args[0] if node.args else None
    if isinstance(text, ast.List | ast.Tuple) and text.elts:
        text = text.elts[0]
    if not isinstance(text, ast.Constant) or not isinstance(text.value, str):
        return None
    if called in _IMPORTS_A_MODULE:
        module = text.value
        return module if any(f"{module}.".startswith(f"{name}.") for name in OPENS_CONNECTIONS) else None
    program = (text.value.split() or [""])[0].rsplit("/", 1)[-1]
    return program if _RUNS_A_PROGRAM.fullmatch(called) and program in _PROGRAMS else None


def connections_opened(source):
    """Return the name of everything in the source that opens a connection, once per use."""
    tree = ast.parse(source)
    aliases, annotations = {}, set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for item in node.names:
                aliases[item.asname or item.name.split(".")[0]] = item.name if item.asname else item.name.split(".")[0]
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            aliases.update({item.asname or item.name: f"{node.module}.{item.name}" for item in node.names})
        for annotation in (getattr(node, "annotation", None), getattr(node, "returns", None)):
            if annotation is not None:
                annotations.update(ast.walk(annotation))
    found, inner = [], set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and (parts := _dotted(node.func)):
            called = ".".join([aliases.get(parts[0], parts[0]), *parts[1:]])
            if name := _by_name(called, node):
                found.append(name)
        if not isinstance(node, ast.Attribute | ast.Name) or node in inner or node in annotations:
            continue
        if isinstance(node, ast.Attribute):
            inner.update(ast.walk(node.value) if _dotted(node) else ())
        parts = _dotted(node)
        if parts and parts[0] in aliases:
            name = ".".join([aliases[parts[0]], *parts[1:]])
            if _opens_a_connection(name):
                found.append(name)
    return found


class TestOutboundConnections(DojoTestCase):
    def test_every_connection_is_checked_or_accounted_for(self):
        root = Path(settings.DOJO_ROOT).parent
        found = Counter()
        for path in sorted((root / "dojo").rglob("*.py")):
            name = path.relative_to(root).as_posix()
            if name != CHECKED and "/migrations/" not in name:
                found[name] += len(connections_opened(path.read_text(encoding="utf-8")))
        allowed = {path: count for files in ALLOWED.values() for path, count in files.items()}
        self.assertEqual(
            {path: count for path, count in found.items() if count},
            allowed,
            "The connections opened to other servers changed. If a person can type the address, or part of it, use "
            "configured_url_session() or guard_configured_url_session() from dojo.utils_ssrf. If nobody can, record "
            "it in ALLOWED under the reason.",
        )

    def test_what_is_found(self):
        for source, expected in (
            ("import requests\nrequests.post(url)", ["requests.post"]),
            ("import requests as r\nr.Session().get(url)", ["requests.Session"]),
            ("from requests import get as fetch\nfetch(url)", ["requests.get"]),
            ("from requests.sessions import Session\nclass Mine(Session): pass", ["requests.sessions.Session"]),
            ("import requests\nsend = requests.post", ["requests.post"]),
            ("import urllib.request\nurllib.request.urlopen(url)", ["urllib.request.urlopen"]),
            ("def fetch(url):\n    import httpx\n    return httpx.get(url)", ["httpx.get"]),
            ("from jira import JIRA\nJIRA(url)\nJIRA(url)", ["jira.JIRA", "jira.JIRA"]),
            ("import importlib\nimportlib.import_module('requests').get(url)", ["requests"]),
            ("import subprocess\nsubprocess.run(['/usr/bin/curl', url])", ["curl"]),
            ("from subprocess import check_output as run\nrun(('git', 'clone', url))", ["git"]),
            ("import os\nos.system('wget -q ' + url); os.system('wget -q x')", ["wget"]),
            ("import subprocess\nsubprocess.run(['pg_dump', name])", []),
            ("from importlib import import_module\nimport_module('dojo.urls')", []),
            ("import requests\ntry: pass\nexcept requests.exceptions.Timeout: pass", []),
            ("import requests\ndef fetch() -> requests.Session: pass", []),
            ("from urllib.parse import urlparse\nurlparse(url)", []),
        ):
            with self.subTest(source):
                self.assertEqual(connections_opened(source), expected)
