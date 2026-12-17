"""
Tests for bulk location creation and association (open-source, URL-only).

Covers:
- AbstractLocation.bulk_get_or_create (on URL)
- LocationManager._bulk_get_or_create_locations (URL-only)
- LocationManager.record_locations_for_finding + persist (accumulator pattern)
- Query efficiency
"""

import hashlib
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.db import connection
from django.test import override_settings
from django.test.utils import CaptureQueriesContext
from django.utils import timezone

from dojo.finding.deduplication import (
    are_locations_duplicates,
    finding_locations,
    get_finding_models_for_deduplication,
)
from dojo.importers.location_manager import LocationManager
from dojo.location.models import Location, LocationFindingReference, LocationProductReference
from dojo.location.status import FindingLocationStatus, ProductLocationStatus
from dojo.models import Engagement, Finding, Product, Product_Type, Test, Test_Type
from dojo.tools.locations import LocationAssociationData, LocationData
from dojo.url.models import URL, HyperlinkParser
from unittests.dojo_test_case import DojoTestCase, skip_unless_v2, skip_unless_v3

User = get_user_model()


def _make_url(host, path=""):
    url = URL(protocol="https", host=host, path=path)
    url.clean()
    return url


_finding_counter = 0


def _make_finding():
    global _finding_counter  # noqa: PLW0603
    _finding_counter += 1
    now = timezone.now()
    user, _ = User.objects.get_or_create(username="bulk_test_user", defaults={"is_active": True})
    pt, _ = Product_Type.objects.get_or_create(name="Bulk Test Type")
    product = Product.objects.create(name=f"Bulk Test Product {_finding_counter}", description="test", prod_type=pt)
    eng = Engagement.objects.create(product=product, target_start=now, target_end=now)
    tt, _ = Test_Type.objects.get_or_create(name="Bulk Test")
    test = Test.objects.create(engagement=eng, test_type=tt, target_start=now, target_end=now)
    return Finding.objects.create(test=test, title="Bulk Test Finding", severity="Medium", reporter=user)


# ---------------------------------------------------------------------------
# AbstractLocation.bulk_get_or_create (URL)
# ---------------------------------------------------------------------------
@skip_unless_v3
class TestBulkGetOrCreateURL(DojoTestCase):

    def test_all_new(self):
        urls = [_make_url(f"oss-new-{i}.example.com") for i in range(5)]
        saved = URL.bulk_get_or_create(urls)

        self.assertEqual(len(saved), 5)
        self.assertTrue(all(s.pk is not None for s in saved))
        self.assertTrue(all(s.location_id is not None for s in saved))
        self.assertEqual(URL.objects.filter(pk__in=[s.pk for s in saved]).count(), 5)

    def test_all_existing(self):
        originals = [URL.get_or_create_from_object(_make_url(f"oss-existing-{i}.example.com")) for i in range(3)]

        urls = [_make_url(f"oss-existing-{i}.example.com") for i in range(3)]
        saved = URL.bulk_get_or_create(urls)

        self.assertEqual(len(saved), 3)
        self.assertEqual({s.pk for s in saved}, {o.pk for o in originals})

    def test_mixed_new_and_existing(self):
        existing = URL.get_or_create_from_object(_make_url("oss-mixed-existing.example.com"))

        urls = [
            _make_url("oss-mixed-existing.example.com"),
            _make_url("oss-mixed-new.example.com"),
        ]
        saved = URL.bulk_get_or_create(urls)

        self.assertEqual(len(saved), 2)
        self.assertEqual(saved[0].pk, existing.pk)
        self.assertIsNotNone(saved[1].pk)

    def test_duplicates_in_input(self):
        urls = [
            _make_url("oss-dupe.example.com"),
            _make_url("oss-dupe.example.com"),
            _make_url("oss-unique.example.com"),
        ]
        saved = URL.bulk_get_or_create(urls)

        self.assertEqual(len(saved), 3)
        self.assertEqual(saved[0].pk, saved[1].pk)
        self.assertNotEqual(saved[2].pk, saved[0].pk)
        self.assertEqual(URL.objects.filter(host__in=["oss-dupe.example.com", "oss-unique.example.com"]).count(), 2)

    def test_preserves_association_data_on_new(self):
        url = _make_url("oss-assoc-new.example.com")
        url._association_data = LocationAssociationData(
            relationship_type="owned_by",
            relationship_data={"file_path": "/src/main.py"},
        )

        saved = URL.bulk_get_or_create([url])

        self.assertEqual(saved[0].get_association_data().relationship_type, "owned_by")

    def test_copies_association_data_to_existing(self):
        URL.get_or_create_from_object(_make_url("oss-assoc-existing.example.com"))

        url = _make_url("oss-assoc-existing.example.com")
        url._association_data = LocationAssociationData(relationship_type="used_by")

        saved = URL.bulk_get_or_create([url])

        self.assertEqual(saved[0].get_association_data().relationship_type, "used_by")

    def test_empty_input(self):
        self.assertEqual(URL.bulk_get_or_create([]), [])

    def test_parent_location_created(self):
        saved = URL.bulk_get_or_create([_make_url("oss-parent.example.com")])

        loc = Location.objects.get(pk=saved[0].location_id)
        self.assertEqual(loc.location_type, "url")
        self.assertIn("oss-parent.example.com", loc.location_value)

    def test_transaction_atomicity(self):
        initial_count = Location.objects.count()
        urls = [_make_url("oss-atomic.example.com")]

        with patch.object(URL.objects, "bulk_create", side_effect=Exception("boom")), \
             self.assertRaisesMessage(Exception, "boom"):
            URL.bulk_get_or_create(urls)

        self.assertEqual(Location.objects.count(), initial_count)

    def test_recovers_when_row_committed_concurrently(self):
        """
        A concurrent writer that commits the same identity_hash between our
        existence check and our INSERT must not abort the batch.

        Reproduces the production failure (``duplicate key value violates unique
        constraint "..._identity_hash_key"`` raised out of an entire scan import):
        the pre-existing row is hidden from the FIRST existence lookup only, so
        the code attempts to INSERT a duplicate and hits the real DB unique
        constraint, then must re-resolve the existing row and still create the
        genuinely-new one instead of raising.
        """
        existing = URL.get_or_create_from_object(_make_url("oss-race-existing.example.com"))
        incoming = [
            _make_url("oss-race-existing.example.com"),  # committed by a "concurrent" writer
            _make_url("oss-race-new.example.com"),  # genuinely new
        ]

        original_lookup = URL._existing_by_identity_hash
        state = {"calls": 0}

        def racing_lookup(hashes):
            state["calls"] += 1
            result = original_lookup(hashes)
            if state["calls"] == 1:
                # Simulate the row not yet being visible when we first checked
                result.pop(existing.identity_hash, None)
            return result

        with patch.object(URL, "_existing_by_identity_hash", side_effect=racing_lookup):
            saved = URL.bulk_get_or_create(incoming)

        by_hash = {s.identity_hash: s for s in saved}
        # Order preserved and every input resolved to a saved instance
        self.assertEqual(len(saved), 2)
        self.assertTrue(all(s.pk is not None and s.location_id is not None for s in saved))
        # The raced row resolves to the ORIGINAL, with no duplicate created
        self.assertEqual(by_hash[existing.identity_hash].pk, existing.pk)
        self.assertEqual(URL.objects.filter(identity_hash=existing.identity_hash).count(), 1)
        # The genuinely-new row was still created
        self.assertNotEqual(by_hash[incoming[1].identity_hash].pk, existing.pk)
        # No orphaned parent Location rows left behind by the rolled-back batch
        orphan_urls = (
            Location.objects.filter(location_type="url")
            .exclude(pk__in=URL.objects.values("location_id"))
            .exists()
        )
        self.assertFalse(orphan_urls)


# ---------------------------------------------------------------------------
# LocationManager._bulk_get_or_create_locations (URL-only)
# ---------------------------------------------------------------------------
@skip_unless_v3
class TestBulkGetOrCreateLocations(DojoTestCase):

    def test_supported_location_types_includes_url(self):
        supported = LocationManager.get_supported_location_types()
        self.assertIn("url", supported)
        self.assertIs(supported["url"], URL)

    def test_url_only(self):
        urls = [_make_url("oss-loc-mgr.example.com")]
        saved = LocationManager._bulk_get_or_create_locations(urls)

        self.assertEqual(len(saved), 1)
        self.assertIsInstance(saved[0], URL)

    def test_handles_cleaned_location_data(self):
        loc_data = LocationData(type="url", data={"url": "https://oss-from-data.example.com/api"})
        cleaned = LocationManager.clean_unsaved_locations([loc_data])
        saved = LocationManager._bulk_get_or_create_locations(cleaned)

        self.assertEqual(len(saved), 1)
        self.assertIsInstance(saved[0], URL)
        self.assertEqual(saved[0].host, "oss-from-data.example.com")

    def test_empty_input(self):
        self.assertEqual(LocationManager._bulk_get_or_create_locations([]), [])

    def test_clean_keeps_the_last_copy_of_a_duplicate_in_last_reported_order(self):
        # Regression: a set kept the FIRST of two equal locations, while _persist_locations keeps the last.
        first = _make_url("oss-dup.example.com", "a")
        other = _make_url("oss-other.example.com")
        last = _make_url("oss-dup.example.com", "a")

        cleaned = LocationManager.clean_unsaved_locations([first, other, last])

        self.assertEqual(len(cleaned), 2)
        self.assertIs(cleaned[0], other)
        self.assertIs(cleaned[1], last, msg="the last copy of a duplicate is the one kept")


# ---------------------------------------------------------------------------
# LocationManager.persist — ref creation details
# ---------------------------------------------------------------------------
@skip_unless_v3
class TestPersistRefCreation(DojoTestCase):

    def test_uses_association_data(self):
        finding = _make_finding()
        product = finding.test.engagement.product
        url = _make_url("oss-refs-assoc.example.com")
        url._association_data = LocationAssociationData(
            relationship_type="owned_by",
            relationship_data={"file_path": "/app/main.py"},
        )

        mgr = LocationManager(product)
        mgr.record_locations_for_finding(finding, [url])
        mgr.persist()

        ref = LocationFindingReference.objects.get(finding=finding)
        self.assertEqual(ref.relationship, "owned_by")
        self.assertEqual(ref.relationship_data, {"file_path": "/app/main.py"})


# ---------------------------------------------------------------------------
# LocationManager.persist — per-finding reported host (association data)
# ---------------------------------------------------------------------------
def _reported_host_location(host, ips, hostname=None):
    return LocationData.url(
        host=host,
        protocol="tcp",
        port=22,
        association=LocationAssociationData.reported_host(hostname=hostname or host, ips=ips),
    )


@skip_unless_v3
class TestPersistReportedHost(DojoTestCase):

    def setUp(self):
        super().setUp()
        self.finding = _make_finding()
        self.product = self.finding.test.engagement.product

    def _second_finding(self):
        return Finding.objects.create(
            test=self.finding.test, title="Reported host finding 2", severity="High", reporter=self.finding.reporter,
        )

    def _persist(self, finding, locations):
        mgr = LocationManager(self.product)
        mgr.record_locations_for_finding(finding, locations)
        mgr.persist()

    def test_new_ref_carries_the_reported_host(self):
        self._persist(self.finding, [_reported_host_location("rh-new.example.com", ["192.0.2.10", "2001:db8::1"])])

        ref = LocationFindingReference.objects.get(finding=self.finding)
        self.assertEqual("", ref.relationship)
        self.assertEqual(
            {"reported_host": {"hostname": "rh-new.example.com", "ip": ["192.0.2.10", "2001:db8::1"]}},
            ref.relationship_data,
        )
        # The location is the one the host alone gives: the IPs are not part of it.
        self.assertEqual("rh-new.example.com", ref.location.url.host)

    def test_findings_sharing_a_location_each_keep_their_own_reported_host(self):
        second = self._second_finding()
        mgr = LocationManager(self.product)
        mgr.record_locations_for_finding(self.finding, [_reported_host_location("rh-shared.example.com", ["192.0.2.10"])])
        mgr.record_locations_for_finding(second, [_reported_host_location("rh-shared.example.com", ["192.0.2.20"])])
        mgr.persist()

        first_ref = LocationFindingReference.objects.get(finding=self.finding)
        second_ref = LocationFindingReference.objects.get(finding=second)
        self.assertEqual(first_ref.location_id, second_ref.location_id)
        self.assertEqual(["192.0.2.10"], first_ref.relationship_data["reported_host"]["ip"])
        self.assertEqual(["192.0.2.20"], second_ref.relationship_data["reported_host"]["ip"])

    def test_the_product_reference_does_not_carry_a_reported_host(self):
        self._persist(self.finding, [_reported_host_location("rh-product.example.com", ["192.0.2.40"])])

        product_ref = LocationProductReference.objects.get(product=self.product)
        self.assertNotIn("reported_host", product_ref.relationship_data or {})
        finding_ref = LocationFindingReference.objects.get(finding=self.finding)
        self.assertEqual(["192.0.2.40"], finding_ref.relationship_data["reported_host"]["ip"])

    def test_a_shared_location_never_lends_one_findings_reported_host_to_another(self):
        """A finding whose own location carries no association gets none of another finding's reported host."""
        second = self._second_finding()
        mgr = LocationManager(self.product)
        mgr.record_locations_for_finding(self.finding, [_reported_host_location("rh-lend.example.com", ["192.0.2.50"])])
        mgr.record_locations_for_finding(second, [LocationData.url(host="rh-lend.example.com", protocol="tcp", port=22)])
        mgr.persist()

        second_ref = LocationFindingReference.objects.get(finding=second)
        self.assertEqual(LocationFindingReference.objects.get(finding=self.finding).location_id, second_ref.location_id)
        self.assertNotIn("reported_host", second_ref.relationship_data or {})

    def test_location_reported_without_a_hostname_has_no_reported_host(self):
        self._persist(self.finding, [LocationData.url(host="192.0.2.30", protocol="tcp", port=22)])

        ref = LocationFindingReference.objects.get(finding=self.finding)
        self.assertEqual({}, ref.relationship_data)

    def test_reimport_refreshes_the_reported_host_and_keeps_other_keys(self):
        self._persist(self.finding, [_reported_host_location("rh-reimport.example.com", ["192.0.2.10"])])
        ref = LocationFindingReference.objects.get(finding=self.finding)
        other_keys = {
            "superseded_by": 12345,
            "superseded_at": "2026-01-01T00:00:00+00:00",
            "drift_reason": "placeholder",
        }
        LocationFindingReference.objects.filter(id=ref.id).update(
            relationship_data={**ref.relationship_data, **other_keys},
        )

        self._persist(self.finding, [_reported_host_location("rh-reimport.example.com", ["192.0.2.11", "2001:db8::1"])])

        ref.refresh_from_db()
        self.assertEqual(
            {
                **other_keys,
                "reported_host": {"hostname": "rh-reimport.example.com", "ip": ["192.0.2.11", "2001:db8::1"]},
            },
            ref.relationship_data,
        )
        self.assertEqual(1, LocationFindingReference.objects.filter(finding=self.finding).count())

    def test_reimport_adds_the_reported_host_to_a_ref_that_had_none(self):
        self._persist(self.finding, [LocationData.url(host="rh-added.example.com", protocol="tcp", port=22)])
        ref = LocationFindingReference.objects.get(finding=self.finding)
        LocationFindingReference.objects.filter(id=ref.id).update(relationship_data={"drift_reason": "placeholder"})

        self._persist(self.finding, [_reported_host_location("rh-added.example.com", ["192.0.2.12"])])

        ref.refresh_from_db()
        self.assertEqual(
            {"drift_reason": "placeholder", "reported_host": {"hostname": "rh-added.example.com", "ip": ["192.0.2.12"]}},
            ref.relationship_data,
        )

    def test_reimport_without_a_reported_host_removes_the_stale_one_and_keeps_other_keys(self):
        """A reported host a later report no longer carries is removed, so a stale pair does not read as current."""
        self._persist(self.finding, [_reported_host_location("rh-stale.example.com", ["192.0.2.13"])])
        ref = LocationFindingReference.objects.get(finding=self.finding)
        LocationFindingReference.objects.filter(id=ref.id).update(
            relationship_data={**ref.relationship_data, "drift_reason": "placeholder"},
        )

        self._persist(self.finding, [LocationData.url(host="rh-stale.example.com", protocol="tcp", port=22)])

        ref.refresh_from_db()
        self.assertEqual({"drift_reason": "placeholder"}, ref.relationship_data)
        self.assertEqual(1, LocationFindingReference.objects.filter(finding=self.finding).count())

    def test_reimport_without_a_reported_host_on_either_side_writes_nothing(self):
        location = LocationData.url(host="rh-none.example.com", protocol="tcp", port=22)
        self._persist(self.finding, [location])

        with CaptureQueriesContext(connection) as ctx:
            self._persist(self.finding, [location])

        updates = [
            query["sql"] for query in ctx.captured_queries
            if query["sql"].lstrip().upper().startswith("UPDATE") and "locationfindingreference" in query["sql"]
        ]
        self.assertEqual([], updates)

    def test_last_report_of_a_ref_in_one_batch_decides_its_reported_host(self):
        """The same ref reported with a host and then without one in one batch ends with none."""
        self._persist(self.finding, [_reported_host_location("rh-last.example.com", ["192.0.2.16"])])

        mgr = LocationManager(self.product)
        mgr.record_locations_for_finding(self.finding, [_reported_host_location("rh-last.example.com", ["192.0.2.17"])])
        mgr.record_locations_for_finding(self.finding, [LocationData.url(host="rh-last.example.com", protocol="tcp", port=22)])
        mgr.persist()

        ref = LocationFindingReference.objects.get(finding=self.finding)
        self.assertNotIn("reported_host", ref.relationship_data)

    def test_reimport_with_the_same_reported_host_writes_nothing(self):
        location = _reported_host_location("rh-same.example.com", ["192.0.2.14"])
        self._persist(self.finding, [location])

        with CaptureQueriesContext(connection) as ctx:
            self._persist(self.finding, [location])

        updates = [
            query["sql"] for query in ctx.captured_queries
            if query["sql"].lstrip().upper().startswith("UPDATE") and "locationfindingreference" in query["sql"]
        ]
        self.assertEqual([], updates)

    def test_reimport_refresh_is_one_batched_update(self):
        findings = [self.finding, self._second_finding(), self._second_finding()]
        for index, finding in enumerate(findings):
            self._persist(finding, [_reported_host_location(f"rh-batch-{index}.example.com", ["192.0.2.15"])])

        mgr = LocationManager(self.product)
        for index, finding in enumerate(findings):
            mgr.record_locations_for_finding(
                finding, [_reported_host_location(f"rh-batch-{index}.example.com", [f"192.0.2.{50 + index}"])],
            )
        with CaptureQueriesContext(connection) as ctx:
            mgr.persist()

        updates = [
            query["sql"] for query in ctx.captured_queries
            if query["sql"].lstrip().upper().startswith("UPDATE") and "locationfindingreference" in query["sql"]
        ]
        self.assertEqual(1, len(updates))
        for index, finding in enumerate(findings):
            ref = LocationFindingReference.objects.get(finding=finding)
            self.assertEqual([f"192.0.2.{50 + index}"], ref.relationship_data["reported_host"]["ip"])


# ---------------------------------------------------------------------------
# End-to-end: record + persist
# ---------------------------------------------------------------------------
@skip_unless_v3
class TestRecordAndPersist(DojoTestCase):

    def test_full_pipeline(self):
        finding = _make_finding()
        product = finding.test.engagement.product

        loc_data = [
            LocationData(type="url", data={"url": "https://oss-e2e-1.example.com/api"}),
            LocationData(type="url", data={"url": "https://oss-e2e-2.example.com/api"}),
        ]

        mgr = LocationManager(product)
        mgr.record_locations_for_finding(finding, loc_data)
        mgr.persist()

        self.assertEqual(LocationFindingReference.objects.filter(finding=finding).count(), 2)
        self.assertEqual(LocationProductReference.objects.filter(product=product).count(), 2)

    def test_empty_locations(self):
        finding = _make_finding()
        product = finding.test.engagement.product

        mgr = LocationManager(product)
        mgr.record_locations_for_finding(finding, [])
        mgr.persist()

        self.assertEqual(LocationFindingReference.objects.filter(finding=finding).count(), 0)

    def test_idempotent(self):
        finding = _make_finding()
        product = finding.test.engagement.product
        loc_data = [LocationData(type="url", data={"url": "https://oss-idempotent.example.com"})]

        mgr = LocationManager(product)
        mgr.record_locations_for_finding(finding, loc_data)
        mgr.persist()
        mgr.record_locations_for_finding(finding, loc_data)
        mgr.persist()

        self.assertEqual(LocationFindingReference.objects.filter(finding=finding).count(), 1)

    def test_multiple_findings_single_persist(self):
        finding1 = _make_finding()
        product = finding1.test.engagement.product
        # Create second finding on the same product/engagement/test
        finding2 = Finding.objects.create(
            test=finding1.test, title="Bulk Test Finding 2", severity="High", reporter=finding1.reporter,
        )

        mgr = LocationManager(product)
        mgr.record_locations_for_finding(finding1, [
            LocationData(type="url", data={"url": "https://oss-multi-1.example.com"}),
        ])
        mgr.record_locations_for_finding(finding2, [
            LocationData(type="url", data={"url": "https://oss-multi-2.example.com"}),
        ])
        mgr.persist()

        self.assertEqual(LocationFindingReference.objects.filter(finding=finding1).count(), 1)
        self.assertEqual(LocationFindingReference.objects.filter(finding=finding2).count(), 1)
        self.assertEqual(LocationProductReference.objects.filter(product=product).count(), 2)

    def test_locations_are_cleaned_during_persist(self):
        """
        Verify that locations go through clean() normalization when persisted.

        URL.clean() normalizes protocol/host to lowercase and sets default ports.
        If clean isn't called, the raw input values would be stored as-is.
        """
        finding = _make_finding()
        product = finding.test.engagement.product

        # Create a URL with uppercase protocol and host — clean() should normalize these
        loc_data = [LocationData(type="url", data={
            "protocol": "HTTPS",
            "host": "UPPERCASE.EXAMPLE.COM",
            "path": "api/v1",
        })]
        mgr = LocationManager(product)
        mgr.record_locations_for_finding(finding, loc_data)
        mgr.persist()

        saved_url = URL.objects.get(host="uppercase.example.com")
        # Protocol should be lowercased
        self.assertEqual(saved_url.protocol, "https")
        # Host should be lowercased
        self.assertEqual(saved_url.host, "uppercase.example.com")
        # Default HTTPS port should be set
        self.assertEqual(saved_url.port, 443)


# ---------------------------------------------------------------------------
# EndpointManager: verify clean is called during record_for_finding
# ---------------------------------------------------------------------------
@skip_unless_v2
class TestEndpointCleanOnRecord(DojoTestCase):

    def test_endpoints_are_cleaned_during_record_for_finding(self):
        """
        Verify that EndpointManager.record_for_finding() runs clean() on endpoints.

        Endpoint.clean() validates format (not normalize case). An endpoint with
        an invalid protocol should trigger a warning log but still be recorded
        (DefectDojo stores broken endpoints with a warning). An endpoint with a
        valid protocol should pass through clean() without error.
        """
        # Keep imports here for reasy removal of this entire test in the future, once endpoints is gone
        from dojo.importers.endpoint_manager import EndpointManager  # noqa: PLC0415
        from dojo.models import Endpoint  # noqa: PLC0415

        pt, _ = Product_Type.objects.get_or_create(name="EP Clean Test Type")
        product = Product.objects.create(name="EP Clean Test Product", description="t", prod_type=pt)

        mgr = EndpointManager(product)

        finding = _make_finding()
        # Valid endpoint + one with empty protocol (clean sets it to None)
        ep_valid = Endpoint(protocol="https", host="good.example.com")
        ep_empty_proto = Endpoint(protocol="", host="empty-proto.example.com")
        finding.unsaved_endpoints = [ep_valid, ep_empty_proto]

        mgr.record_for_finding(finding)

        # clean() should have set empty protocol to None
        self.assertEqual(ep_valid.protocol, "https")
        self.assertIsNone(ep_empty_proto.protocol)


# ---------------------------------------------------------------------------
# Query efficiency
# ---------------------------------------------------------------------------
@skip_unless_v3
class TestBulkQueryEfficiency(DojoTestCase):

    def test_bulk_fewer_queries_than_locations(self):
        urls = [_make_url(f"oss-perf-{i}.example.com") for i in range(50)]

        with CaptureQueriesContext(connection) as ctx:
            URL.bulk_get_or_create(urls)

        # Expected: ~3 queries (SELECT existing, INSERT parents, INSERT subtypes)
        self.assertLess(len(ctx.captured_queries), 10)


# ---------------------------------------------------------------------------
# Status update query efficiency
# ---------------------------------------------------------------------------
@skip_unless_v3
class TestStatusUpdateQueryEfficiency(DojoTestCase):

    """
    Verify that persist() flushes status updates with a bounded number of queries,
    regardless of how many findings were recorded (not O(n)).
    """

    def _setup_findings_with_mitigated_refs(self, count: int):
        """Create `count` findings in a single product, each with a mitigated LocationFindingReference."""
        # Single product for all findings
        first_finding = _make_finding()
        product = first_finding.test.engagement.product
        test = first_finding.test
        reporter = first_finding.reporter

        findings = [first_finding]
        findings.extend(
            Finding.objects.create(
                test=test, title=f"Status Test Finding {i}", severity="Medium", reporter=reporter,
            )
            for i in range(count - 1)
        )

        # Create one mitigated LocationFindingReference per finding
        for i, finding in enumerate(findings):
            saved = URL.bulk_get_or_create([_make_url(f"oss-status-{i}.example.com")])
            LocationFindingReference.objects.create(
                location=saved[0].location,
                finding=finding,
                status=FindingLocationStatus.Mitigated,
            )
        return findings, product

    def test_reactivate_for_many_findings_is_bulk(self):
        findings, product = self._setup_findings_with_mitigated_refs(count=20)
        mgr = LocationManager(product)
        for finding in findings:
            mgr.record_reactivations_for_finding(finding)

        with CaptureQueriesContext(connection) as ctx:
            mgr.persist()

        # Expected: 1 SELECT (gather ref IDs) + 1 UPDATE (reactivate)
        #         + 1 SELECT (affected location_ids) + 1 SELECT (still-active check) + up to 1 UPDATE (product refs)
        self.assertLess(len(ctx.captured_queries), 8, ctx.captured_queries)

    def test_update_location_status_for_many_findings_is_bulk(self):
        findings, product = self._setup_findings_with_mitigated_refs(count=20)
        reporter = findings[0].reporter
        mgr = LocationManager(product)

        # Simulate reimport "matched finding" flow: new finding with no unsaved locations => mitigate all
        for finding in findings:
            new_finding = Finding(title=finding.title, severity=finding.severity, test=finding.test, is_mitigated=True)
            new_finding.unsaved_locations = []
            mgr.update_location_status(finding, new_finding, reporter)

        with CaptureQueriesContext(connection) as ctx:
            mgr.persist()

        # Expected: 1 SELECT (partial-status fetch) + 1 UPDATE (mitigate)
        #         + 1 SELECT (affected location_ids) + 1 SELECT (still-active check) + up to 1 UPDATE (product refs)
        self.assertLess(len(ctx.captured_queries), 8, ctx.captured_queries)

    def test_partial_status_update_reactivates_matching_mitigates_rest(self):
        """
        When a reimported finding is NOT mitigated, locations still present in
        the report should be reactivated, and locations absent from the report
        should be mitigated.
        """
        finding = _make_finding()
        product = finding.test.engagement.product

        # Create three locations, all currently mitigated on this finding
        url_kept = _make_url("kept.example.com")
        url_also_kept = _make_url("also-kept.example.com")
        url_gone = _make_url("gone.example.com")
        saved = URL.bulk_get_or_create([url_kept, url_also_kept, url_gone])

        refs = [
            LocationFindingReference.objects.create(
                location=loc.location,
                finding=finding,
                status=FindingLocationStatus.Mitigated,
            )
            for loc in saved
        ]

        # Simulate a reimport where the new finding is active and only has two of the three locations
        new_finding = Finding(
            title=finding.title, severity=finding.severity,
            test=finding.test, is_mitigated=False,
        )
        new_finding.unsaved_locations = [
            LocationData(type="url", data={"url": "https://kept.example.com"}),
            LocationData(type="url", data={"url": "https://also-kept.example.com"}),
        ]

        mgr = LocationManager(product)
        mgr.update_location_status(finding, new_finding, finding.reporter)
        mgr.persist()

        # Refresh from DB
        for ref in refs:
            ref.refresh_from_db()

        # The two locations still in the report should be reactivated
        self.assertEqual(refs[0].status, FindingLocationStatus.Active)
        self.assertEqual(refs[1].status, FindingLocationStatus.Active)
        # The location no longer in the report should be mitigated
        self.assertEqual(refs[2].status, FindingLocationStatus.Mitigated)

    def test_product_ref_mitigated_when_all_finding_refs_mitigated(self):
        """When all finding refs for a location are mitigated, the product ref should become mitigated."""
        finding = _make_finding()
        product = finding.test.engagement.product

        url = _make_url("product-status-test.example.com")
        saved = URL.bulk_get_or_create([url])
        loc = saved[0]

        # Create active finding ref and active product ref
        LocationFindingReference.objects.create(
            location=loc.location, finding=finding, status=FindingLocationStatus.Active,
        )
        product_ref = LocationProductReference.objects.create(
            location=loc.location, product=product, status=ProductLocationStatus.Active,
        )

        # Mitigate the finding
        mgr = LocationManager(product)
        mgr.record_mitigations_for_finding(finding, finding.reporter)
        mgr.persist()

        product_ref.refresh_from_db()
        self.assertEqual(product_ref.status, ProductLocationStatus.Mitigated)

    def test_product_ref_stays_active_when_some_finding_refs_still_active(self):
        """When at least one finding ref is active, the product ref should stay active."""
        finding1 = _make_finding()
        product = finding1.test.engagement.product
        finding2 = Finding.objects.create(
            test=finding1.test, title="Second Finding", severity="Medium", reporter=finding1.reporter,
        )

        url = _make_url("shared-location.example.com")
        saved = URL.bulk_get_or_create([url])
        loc = saved[0]

        # Two findings share the same location, both active
        LocationFindingReference.objects.create(
            location=loc.location, finding=finding1, status=FindingLocationStatus.Active,
        )
        LocationFindingReference.objects.create(
            location=loc.location, finding=finding2, status=FindingLocationStatus.Active,
        )
        product_ref = LocationProductReference.objects.create(
            location=loc.location, product=product, status=ProductLocationStatus.Active,
        )

        # Mitigate only the first finding — second is still active
        mgr = LocationManager(product)
        mgr.record_mitigations_for_finding(finding1, finding1.reporter)
        mgr.persist()

        product_ref.refresh_from_db()
        self.assertEqual(product_ref.status, ProductLocationStatus.Active)

    def test_product_ref_reactivated_when_finding_ref_reactivated(self):
        """When a finding ref is reactivated, the product ref should become active."""
        finding = _make_finding()
        product = finding.test.engagement.product

        url = _make_url("reactivate-product.example.com")
        saved = URL.bulk_get_or_create([url])
        loc = saved[0]

        # Start with everything mitigated
        LocationFindingReference.objects.create(
            location=loc.location, finding=finding, status=FindingLocationStatus.Mitigated,
        )
        product_ref = LocationProductReference.objects.create(
            location=loc.location, product=product, status=ProductLocationStatus.Mitigated,
        )

        # Reactivate the finding
        mgr = LocationManager(product)
        mgr.record_reactivations_for_finding(finding)
        mgr.persist()

        product_ref.refresh_from_db()
        self.assertEqual(product_ref.status, ProductLocationStatus.Active)


# ---------------------------------------------------------------------------
# URL string memoization + clean-once (locations import perf regression)
# ---------------------------------------------------------------------------
@skip_unless_v3
class TestURLStringMemo(DojoTestCase):

    def test_str_memoized_for_unchanged_fields(self):
        url = _make_url("memo.example.com", "a/b")
        first = str(url)
        with patch.object(HyperlinkParser, "unparse", autospec=True) as mock_unparse:
            self.assertEqual(str(url), first)
            mock_unparse.assert_not_called()

    def test_str_recomputed_after_field_change(self):
        url = _make_url("memo-one.example.com")
        before = str(url)
        url.host = "memo-two.example.com"
        after = str(url)
        self.assertNotEqual(before, after)
        self.assertIn("memo-two.example.com", after)

    def test_identity_hash_matches_rendered_string(self):
        url = _make_url("memo-hash.example.com", "x")
        expected = hashlib.blake2b(str(url).encode(), digest_size=32).hexdigest()
        self.assertEqual(url.identity_hash, expected)


@skip_unless_v3
class TestCleanedUnsavedLocationsMemo(DojoTestCase):

    def test_cleaning_runs_once_per_unsaved_list(self):
        finding = _make_finding()
        finding.unsaved_locations = [LocationData.url(url="https://memo-once.example.com/a")]
        first = LocationManager.cleaned_unsaved_locations(finding)
        with patch.object(LocationManager, "clean_unsaved_locations") as mock_clean:
            second = LocationManager.cleaned_unsaved_locations(finding)
            mock_clean.assert_not_called()
        self.assertIs(first, second)

    def test_reassigned_list_is_recleaned(self):
        finding = _make_finding()
        finding.unsaved_locations = [LocationData.url(url="https://memo-a.example.com/")]
        first = LocationManager.cleaned_unsaved_locations(finding)
        finding.unsaved_locations = [LocationData.url(url="https://memo-b.example.com/")]
        second = LocationManager.cleaned_unsaved_locations(finding)
        self.assertNotEqual([str(u) for u in first], [str(u) for u in second])

    def test_record_for_finding_reuses_prior_clean(self):
        """The hash-code pass cleans first; record_for_finding must not clean again."""
        finding = _make_finding()
        finding.unsaved_locations = [LocationData.url(url="https://memo-rec.example.com/a")]
        manager = LocationManager(finding.test.engagement.product)
        LocationManager.cleaned_unsaved_locations(finding)
        with patch.object(LocationManager, "clean_unsaved_locations") as mock_clean:
            manager.record_for_finding(finding)
            mock_clean.assert_not_called()
        manager.persist()
        self.assertEqual(finding.locations.count(), 1)


@skip_unless_v3
class TestBulkGetOrCreateSkipsReclean(DojoTestCase):

    def test_cleaned_urls_are_not_recleaned(self):
        urls = [_make_url("noreclean.example.com")]
        with patch.object(URL, "clean", autospec=True) as mock_clean:
            saved = URL.bulk_get_or_create(urls)
            mock_clean.assert_not_called()
        self.assertIsNotNone(saved[0].pk)

    def test_uncleaned_urls_are_still_cleaned(self):
        url = URL(protocol="https", host="RECLEAN.example.com")
        saved = URL.bulk_get_or_create([url])
        self.assertEqual(saved[0].host, "reclean.example.com")
        self.assertTrue(saved[0].identity_hash)


@skip_unless_v3
class TestDedupeLocationAccess(DojoTestCase):

    def _finding_with_location(self, host):
        finding = _make_finding()
        manager = LocationManager(finding.test.engagement.product)
        finding.unsaved_locations = [LocationData.url(url=f"https://{host}/login")]
        manager.record_for_finding(finding)
        manager.persist()
        return finding

    @override_settings(DEDUPE_ALGO_ENDPOINT_FIELDS=["host", "path"])
    def test_loader_prefetches_locations_for_pair_comparison(self):
        f1 = self._finding_with_location("dedupe-prefetch.example.com")
        f2 = self._finding_with_location("dedupe-prefetch.example.com")
        loaded = get_finding_models_for_deduplication([f1.id, f2.id])
        with self.assertNumQueries(0):
            self.assertTrue(are_locations_duplicates(loaded[0], loaded[1]))

    def test_finding_locations_skips_non_url_locations(self):
        """A dependency/code Location has no `url` reverse row; it must be skipped, not crash."""
        finding = self._finding_with_location("mixed-loc.example.com")
        dep_location = Location.objects.create(location_type="dependency", location_value="pkg:pypi/x@1.0")
        LocationFindingReference.objects.create(
            location=dep_location, finding=finding, status=FindingLocationStatus.Active,
        )
        urls = finding_locations(finding.locations.select_related("location__url").all())
        self.assertEqual(len(urls), 1)

    @override_settings(DEDUPE_ALGO_ENDPOINT_FIELDS=["host", "path"])
    def test_unsaved_finding_comparison_uses_unsaved_locations(self):
        saved = self._finding_with_location("unsaved-cmp.example.com")
        saved = get_finding_models_for_deduplication([saved.id])[0]
        unsaved = Finding(test=saved.test, title="preview", severity="Medium")
        unsaved.unsaved_locations = [LocationData.url(url="https://unsaved-cmp.example.com/login")]
        self.assertTrue(are_locations_duplicates(unsaved, saved))

    @override_settings(DEDUPE_ALGO_ENDPOINT_FIELDS=["host", "path"])
    def test_mismatched_locations_are_not_duplicates(self):
        f1 = self._finding_with_location("host-a.example.com")
        f2 = self._finding_with_location("host-b.example.com")
        loaded = get_finding_models_for_deduplication([f1.id, f2.id])
        self.assertFalse(are_locations_duplicates(loaded[0], loaded[1]))


# ---------------------------------------------------------------------------
# Recording locations before the finding is written
# ---------------------------------------------------------------------------
@skip_unless_v3
class TestRecordBeforeFindingIsSaved(DojoTestCase):

    """
    Locations must be recordable for a finding that has not been written yet.

    An importer that buffers inserts and writes them in bulk at a batch boundary records a
    finding's locations while it is still unsaved. That used to be impossible for a reason
    unrelated to locations: the accumulator was a dict keyed by the finding, and Django's
    Model.__hash__ raises on an instance with no primary key. Nothing about persisting
    locations needs the finding hashable -- persist() runs after the findings are written --
    so the accumulator holds pairs instead.
    """

    def _unsaved_finding_on_a_real_product(self):
        """A Finding with a real test/product but deliberately never saved."""
        saved = _make_finding()
        return Finding(test=saved.test, title="Unsaved", severity="Medium", reporter=saved.reporter), saved

    def test_recording_for_an_unsaved_finding_does_not_raise(self):
        unsaved, saved = self._unsaved_finding_on_a_real_product()
        mgr = LocationManager(saved.test.engagement.product)

        self.assertIsNone(unsaved.pk, "premise: the finding under test must be unsaved")
        mgr.record_locations_for_finding(unsaved, [_make_url("unsaved-record.example.com")])

        self.assertEqual(len(mgr._locations_by_finding), 1)
        recorded_finding, recorded_locations = mgr._locations_by_finding[0]
        self.assertIs(recorded_finding, unsaved)
        self.assertEqual(len(recorded_locations), 1)

    def test_repeated_records_for_one_unsaved_finding_coalesce(self):
        """record_for_finding() records twice (unsaved_locations, then extras) for one finding."""
        unsaved, saved = self._unsaved_finding_on_a_real_product()
        mgr = LocationManager(saved.test.engagement.product)

        mgr.record_locations_for_finding(unsaved, [_make_url("coalesce-a.example.com")])
        mgr.record_locations_for_finding(unsaved, [_make_url("coalesce-b.example.com")])

        self.assertEqual(len(mgr._locations_by_finding), 1, "one finding must occupy one slot")
        self.assertEqual(len(mgr._locations_by_finding[0][1]), 2)

    def test_two_distinct_unsaved_findings_do_not_collide(self):
        """
        Identity keying, not equality keying.

        Two unsaved findings are `==` to each other under Django's Model.__eq__ (both have
        pk None), so an equality-keyed accumulator would merge their locations. Keying on
        object identity keeps them apart.
        """
        first, saved = self._unsaved_finding_on_a_real_product()
        second = Finding(test=saved.test, title="Unsaved two", severity="Medium", reporter=saved.reporter)
        mgr = LocationManager(saved.test.engagement.product)

        mgr.record_locations_for_finding(first, [_make_url("distinct-a.example.com")])
        mgr.record_locations_for_finding(second, [_make_url("distinct-b.example.com")])

        self.assertEqual(len(mgr._locations_by_finding), 2)
        self.assertEqual([entry[0] for entry in mgr._locations_by_finding], [first, second])

    def test_locations_recorded_before_the_write_persist_after_it(self):
        """The end-to-end shape a batched writer needs: record unsaved, write, then persist."""
        unsaved, saved = self._unsaved_finding_on_a_real_product()
        product = saved.test.engagement.product
        mgr = LocationManager(product)

        mgr.record_locations_for_finding(unsaved, [_make_url("deferred-write.example.com", "/api")])
        # The buffered write happens here, exactly as a batched writer would flush it.
        unsaved.save()
        mgr.persist()

        refs = LocationFindingReference.objects.filter(finding=unsaved)
        self.assertEqual(refs.count(), 1)
        self.assertEqual(refs.first().location.url.host, "deferred-write.example.com")

    def test_accumulators_are_cleared_together(self):
        """A stale slot index would point past the end of the emptied pair list."""
        unsaved, saved = self._unsaved_finding_on_a_real_product()
        mgr = LocationManager(saved.test.engagement.product)

        mgr.record_locations_for_finding(unsaved, [_make_url("cleared.example.com")])
        unsaved.save()
        mgr.persist()

        self.assertEqual(mgr._locations_by_finding, [])
        self.assertEqual(mgr._location_slot_by_finding, {})

        # A second cycle on the same manager must start from a clean slate, not reuse a slot.
        again = Finding(test=saved.test, title="Second cycle", severity="Medium", reporter=saved.reporter)
        mgr.record_locations_for_finding(again, [_make_url("second-cycle.example.com")])
        self.assertEqual(len(mgr._locations_by_finding), 1)
        self.assertIs(mgr._locations_by_finding[0][0], again)


# ---------------------------------------------------------------------------
# A LocationFindingReference is built against a finding during the import batch, then
# bulk-inserted in persist(). If that finding is removed between the record and the insert
# -- a delete landing mid-import, or a finding dropped from the batch -- its finding_id
# points at a dojo_finding row that no longer exists. Django declares foreign keys
# DEFERRABLE INITIALLY DEFERRED on PostgreSQL, so the constraint is only validated at
# COMMIT, surfacing there as a 500 naming dojo_locationfindingreference, past every handler
# that knew what the import was doing. Drop such references before the insert so the
# surviving findings still get theirs. This mirrors the EnhancedFinding companion guard.
# ---------------------------------------------------------------------------
@skip_unless_v3
class TestPersistDropsOrphanFindingRefs(DojoTestCase):

    """A finding reference for a finding that no longer exists is dropped, not written."""

    def test_reference_for_a_deleted_finding_is_dropped(self):
        surviving = _make_finding()
        product = surviving.test.engagement.product
        doomed = Finding.objects.create(
            test=surviving.test, title="Doomed Finding", severity="High", reporter=surviving.reporter,
        )

        mgr = LocationManager(product)
        mgr.record_locations_for_finding(
            surviving, [LocationData(type="url", data={"url": "https://orphan-survivor.example.com"})],
        )
        mgr.record_locations_for_finding(
            doomed, [LocationData(type="url", data={"url": "https://orphan-doomed.example.com"})],
        )

        # The finding is removed between the record and the persist -- the orphan-ref window.
        doomed_pk = doomed.pk
        Finding.objects.filter(pk=doomed_pk).delete()

        # Must not raise, and must not write a reference for the finding that is gone.
        mgr.persist()

        self.assertFalse(
            LocationFindingReference.objects.filter(finding_id=doomed_pk).exists(),
            f"a reference for the deleted finding (id {doomed_pk}) must not be written",
        )
        self.assertEqual(
            LocationFindingReference.objects.filter(finding=surviving).count(), 1,
            "the reference for the finding that still exists must be written",
        )

    def test_all_findings_present_is_unchanged(self):
        """Control: when every finding still exists, every reference is written."""
        finding = _make_finding()
        product = finding.test.engagement.product

        mgr = LocationManager(product)
        mgr.record_locations_for_finding(
            finding, [LocationData(type="url", data={"url": "https://orphan-control.example.com"})],
        )
        mgr.persist()

        self.assertEqual(LocationFindingReference.objects.filter(finding=finding).count(), 1)
