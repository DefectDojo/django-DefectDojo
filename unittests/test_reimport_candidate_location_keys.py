"""
A reimport reads each matching candidate's locations once, not once per incoming finding.

Many scanners report one issue on many hosts under one matching key, so every incoming finding
of that issue is offered every existing finding of it as a candidate. order_reimport_candidates
asks of each candidate whether it already covers the incoming finding's locations, and used to
parse the candidate's locations again for every incoming finding: quadratic in the number of
hosts, all of it in Python with no query to show for it. A 4 MB report spent minutes there.
"""

import json
from unittest.mock import patch

from crum import impersonate
from django.core.files.base import ContentFile
from django.test import override_settings
from django.utils import timezone

from dojo.finding import deduplication
from dojo.importers.default_importer import DefaultImporter
from dojo.importers.default_reimporter import DefaultReImporter
from dojo.location.feature import locations_enabled
from dojo.models import (
    Development_Environment,
    Dojo_User,
    Engagement,
    Finding,
    Product,
    Product_Type,
    User,
    UserContactInfo,
)
from dojo.tools.generic.json_parser import GenericJSONParser

from .dojo_test_case import DojoTestCase

SCAN_TYPE = "Generic Findings Import"
HOSTS = 12


def _report(hosts):
    """One issue on ``hosts`` hosts: every finding shares the matching key, only its endpoint differs."""
    findings = [
        {
            "title": "Same issue on many hosts",
            "severity": "High",
            "description": "The same issue, reported once per host.",
            "endpoints": [f"https://host{index}.example.com/login"],
        }
        for index in range(hosts)
    ]
    return ContentFile(json.dumps({"findings": findings}).encode(), name="report.json")


def _hosts_by_finding(test):
    """Each finding of ``test`` and the hosts it holds, read from its endpoints or its URL locations."""
    hosts = {}
    for finding in Finding.objects.filter(test=test).order_by("id"):
        if locations_enabled():
            hosts[finding.id] = sorted(url.host for url in deduplication.finding_locations(finding.locations.all()))
        else:
            hosts[finding.id] = sorted(finding.endpoints.values_list("host", flat=True))
    return hosts


def _finding(*urls):
    """An unsaved finding reporting ``urls``, built as the generic parser builds it (endpoints or locations)."""
    data = {"findings": [{"title": "t", "severity": "High", "description": "d", "endpoints": list(urls)}]}
    if not urls:
        del data["findings"][0]["endpoints"]
    return GenericJSONParser()._get_test_json(data).findings[0]


class TestLocationsCovered(DojoTestCase):

    """``locations_covered``: every location the new finding reports is already on the existing one."""

    def test_an_existing_finding_with_every_location_and_more_covers(self):
        new = _finding("https://a.example.com/login")
        existing = _finding("https://a.example.com/login", "https://b.example.com/login")
        self.assertTrue(deduplication.locations_covered(new, existing))

    def test_a_new_finding_with_a_location_the_existing_one_lacks_is_not_covered(self):
        new = _finding("https://a.example.com/login", "https://b.example.com/login")
        existing = _finding("https://a.example.com/login")
        self.assertFalse(deduplication.locations_covered(new, existing))

    def test_disjoint_locations_are_not_covered(self):
        new = _finding("https://a.example.com/login")
        existing = _finding("https://b.example.com/login")
        self.assertFalse(deduplication.locations_covered(new, existing))

    def test_an_existing_finding_with_no_location_covers_nothing(self):
        self.assertFalse(deduplication.locations_covered(_finding("https://a.example.com/login"), _finding()))

    def test_a_new_finding_with_no_location_is_covered(self):
        self.assertTrue(deduplication.locations_covered(_finding(), _finding("https://a.example.com/login")))

    @override_settings(DEDUPE_ALGO_ENDPOINT_FIELDS=["host"])
    def test_only_the_configured_fields_are_compared(self):
        new = _finding("https://a.example.com/other")
        existing = _finding("https://a.example.com/login")
        self.assertTrue(deduplication.locations_covered(new, existing))

    @override_settings(DEDUPE_ALGO_ENDPOINT_FIELDS=["host", "path"])
    def test_a_compared_field_that_differs_is_not_covered(self):
        new = _finding("https://a.example.com/other")
        existing = _finding("https://a.example.com/login")
        self.assertFalse(deduplication.locations_covered(new, existing))

    @override_settings(DEDUPE_ALGO_ENDPOINT_FIELDS=[])
    def test_with_no_fields_to_compare_everything_is_covered(self):
        new = _finding("https://a.example.com/login")
        existing = _finding("https://b.example.com/login")
        self.assertTrue(deduplication.locations_covered(new, existing))


class TestReimportCandidateLocationKeys(DojoTestCase):

    def setUp(self):
        super().setUp()
        self.lead, _ = User.objects.get_or_create(username="admin")
        UserContactInfo.objects.get_or_create(user=self.lead, defaults={"block_execution": True})
        # Off, so the import keeps one active finding per host instead of marking the rest duplicates.
        self.system_settings(enable_deduplication=False)
        self.system_settings(enable_product_grade=False)
        product_type, _ = Product_Type.objects.get_or_create(name="test")
        product, _ = Product.objects.get_or_create(
            name="ReimportCandidateLocationKeys", description="Test", prod_type=product_type,
        )
        self.engagement, _ = Engagement.objects.get_or_create(
            name="Test Engagement", product=product,
            target_start=timezone.now(), target_end=timezone.now(),
        )
        Development_Environment.objects.get_or_create(name="Development")

    def _options(self, **target):
        return {
            **target, "user": self.lead,
            "environment": Development_Environment.objects.get(name="Development"), "lead": self.lead, "scan_date": None,
            "minimum_severity": "Info", "active": True, "verified": True,
            "force_sync": True, "scan_type": SCAN_TYPE,
        }

    def _import(self):
        with impersonate(Dojo_User.objects.get(username="admin")):
            self.test, *_ = DefaultImporter(**self._options(engagement=self.engagement)).process_scan(_report(HOSTS))

    def _reimport(self):
        with impersonate(Dojo_User.objects.get(username="admin")):
            return DefaultReImporter(**self._options(test=self.test)).process_scan(_report(HOSTS))

    def test_each_candidates_locations_are_read_once_per_reimport(self):
        self._import()
        findings = Finding.objects.filter(test=self.test)
        self.assertEqual(HOSTS, findings.count())
        before = _hosts_by_finding(self.test)
        self.assertEqual(
            {f"host{index}.example.com" for index in range(HOSTS)},
            {host for hosts in before.values() for host in hosts},
        )
        self.assertTrue(all(len(hosts) == 1 for hosts in before.values()), before)
        self.assertEqual(1, findings.values("hash_code").distinct().count(), "the findings must share one matching key")

        with patch.object(
            deduplication, "_comparable_locations", wraps=deduplication._comparable_locations,
        ) as comparable_locations:
            self._reimport()

        # Every incoming finding is read once and every candidate once. Reading every candidate
        # again for every incoming finding took 2 * HOSTS * HOSTS calls; none would mean the
        # locations were never compared.
        self.assertLessEqual(comparable_locations.call_count, 2 * HOSTS)
        self.assertGreaterEqual(comparable_locations.call_count, HOSTS)
        # And each host's finding matched itself again: no finding gained another host's
        # location, none was created, and every one stayed open.
        self.assertEqual(before, _hosts_by_finding(self.test))
        self.assertEqual(HOSTS, Finding.objects.filter(test=self.test, active=True).count())
