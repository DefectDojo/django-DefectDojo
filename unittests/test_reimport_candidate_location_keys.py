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
from django.utils import timezone

from dojo.finding import deduplication
from dojo.importers.default_importer import DefaultImporter
from dojo.importers.default_reimporter import DefaultReImporter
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
        self.assertEqual(1, findings.values("hash_code").distinct().count(), "the findings must share one matching key")

        with patch.object(
            deduplication, "_comparable_locations", wraps=deduplication._comparable_locations,
        ) as comparable_locations:
            self._reimport()

        # Every incoming finding is read once and every candidate once. Reading every candidate
        # again for every incoming finding took 2 * HOSTS * HOSTS calls.
        self.assertLessEqual(comparable_locations.call_count, 2 * HOSTS)
        # And the outcome is unchanged: each host's finding matched itself again.
        self.assertEqual(HOSTS, Finding.objects.filter(test=self.test).count())
        self.assertEqual(HOSTS, Finding.objects.filter(test=self.test, active=True).count())
