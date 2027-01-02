import importlib.util
import itertools
import re
from pathlib import Path

from django.test import SimpleTestCase, TestCase
from django.urls import resolve, reverse

import dojo

# Built in two parts so this file does not carry the marker itself (deprecation-ledger/reconcile.py).
MARKER = "# TODO: " + "Delete this after the move to Locations"
DOJO_ROOT = Path(dojo.__file__).resolve().parent
LOCATIONS_BRANCH = re.compile(r"^\s*if locations_enabled\(\):\s*$")


class TestLocationsRetirementMarkers(SimpleTestCase):

    """The marker flags Endpoint code a later sweep deletes, so it never sits on the Locations side."""

    def test_no_marker_opens_a_locations_enabled_branch(self):
        misplaced = []
        for path in sorted(DOJO_ROOT.rglob("*.py")):
            lines = path.read_text(encoding="utf-8").splitlines()
            for number, (line, following) in enumerate(itertools.pairwise(lines), start=1):
                if LOCATIONS_BRANCH.match(line) and following.strip() == MARKER:
                    misplaced.append(f"{path.relative_to(DOJO_ROOT.parent)}:{number + 1}")
        self.assertEqual(misplaced, [], "a marker on live Locations code: move it to the Endpoint branch")


class TestEndpointPagesRemoved(SimpleTestCase):

    """The Locations-off Endpoint pages are gone: the Location pages in dojo.url.ui serve their URL names."""

    def test_the_endpoint_ui_packages_are_gone(self):
        self.assertIsNone(importlib.util.find_spec("dojo.endpoint.views"))
        self.assertIsNone(importlib.util.find_spec("dojo.endpoint.ui"))

    def test_no_module_imports_the_endpoint_ui_package(self):
        importers = [
            str(path.relative_to(DOJO_ROOT.parent))
            for path in sorted(DOJO_ROOT.rglob("*.py"))
            if "dojo.endpoint.ui" in path.read_text(encoding="utf-8")
        ]
        self.assertEqual(importers, [])


class TestEndpointUrlNamesServeLocations(TestCase):

    """The URLConf reads system settings when it loads, so resolving runs with the database."""

    def test_the_endpoint_url_names_resolve_to_the_location_pages(self):
        for name, args in (
            ("endpoint", ()),
            ("endpoint_host", ()),
            ("vulnerable_endpoints", ()),
            ("vulnerable_endpoint_hosts", ()),
            ("view_endpoint", (1,)),
            ("edit_endpoint", (1,)),
            ("delete_endpoint", (1,)),
            ("add_endpoint", (1,)),
            ("import_endpoint_meta", (1,)),
            ("endpoints_status_bulk", (1,)),
            ("endpoint_report", (1,)),
            ("endpoint_migrate", ()),
        ):
            with self.subTest(name=name):
                self.assertEqual(resolve(reverse(name, args=args)).func.__module__, "dojo.url.ui.views")
