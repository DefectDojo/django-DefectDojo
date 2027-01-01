from __future__ import annotations

import logging
from itertools import groupby
from operator import itemgetter
from typing import TYPE_CHECKING, NamedTuple

from django.core.exceptions import ValidationError
from django.db import transaction
from django.db.models import F
from django.utils import timezone

from dojo.importers.base_location_manager import BaseLocationManager
from dojo.location.models import AbstractLocation, Location, LocationFindingReference, LocationProductReference
from dojo.location.status import FindingLocationStatus, ProductLocationStatus
from dojo.tags import inheritance as tag_inheritance
from dojo.tools.locations import HOST_OS_KEY, REPORTED_HOST_KEY, LocationAssociationData, LocationData
from dojo.url.models import URL

if TYPE_CHECKING:
    from dojo.models import Dojo_User, Finding, Product

logger = logging.getLogger(__name__)

# relationship_data keys that describe what one finding's report said about a location (the host's other names, its
# operating system). They belong to that finding's reference only, never to a shared location or a product reference.
PER_FINDING_KEYS = (REPORTED_HOST_KEY, HOST_OS_KEY)


# Unsaved locations coming from parsers. These might be existing AbstractLocations (when linking
# existing endpoints) or LocationData objects sent by the parser.
UnsavedLocation = LocationData | AbstractLocation


# Entry for status update; status will be determined by comparing locations between existing and new findings
class StatusUpdateEntry(NamedTuple):
    existing_finding: Finding
    new_finding: Finding
    user: Dojo_User


def new_finding_ref_status(finding: Finding) -> str:
    """
    The status of a finding ref an import creates: Mitigated when the report marks the finding mitigated.

    Every other finding (inactive, unverified, duplicate, false positive, out of scope, risk accepted) gets an Active
    ref, as imports always have. A false positive or out of scope finding is saved with is_mitigated set, so those
    are excluded explicitly.
    """
    if finding.is_mitigated and not (finding.false_p or finding.out_of_scope or finding.risk_accepted):
        return FindingLocationStatus.Mitigated
    return FindingLocationStatus.Active


class LocationManager(BaseLocationManager):

    def __init__(self, product: Product) -> None:
        super().__init__(product)
        # Findings paired with their cleaned locations, in first-recorded order.
        #
        # A list of pairs rather than a dict keyed by the finding, because a Finding that has not
        # been written yet has no primary key and Django's Model.__hash__ raises on it
        # ("Model instances without primary key value are unhashable"). Keying by the object would
        # therefore forbid recording locations for a finding before it is saved -- and with it any
        # importer that buffers inserts to write them in bulk at a batch boundary. Nothing here
        # needs the object to be hashable: both consumers in _persist_locations() simply iterate,
        # and they run inside persist(), by which point the findings are written. The tag
        # accumulator threaded through finding_post_processing() already uses this same shape.
        self._locations_by_finding: list[tuple[Finding, list[AbstractLocation]]] = []
        # Slot index into the list above so repeated records for one finding coalesce, keyed by
        # object identity rather than by the finding itself for the reason above. id() is safe
        # here specifically because the list holds a strong reference to every finding recorded,
        # so no entry can be collected and have its id reused while this accumulator is live.
        self._location_slot_by_finding: dict[int, int] = {}
        # All locations needing product refs (finding-associated + product-only), cleaned at record time
        self._product_locations: list[AbstractLocation] = []
        # Status update entries, which we'll use at persist-time to determine Location statuses by comparing
        # existing vs new finding entries.
        self._status_updates: list[StatusUpdateEntry] = []
        # IDs of finding refs to reactivate
        self._refs_to_reactivate: list[int] = []
        # IDs of finding refs to mitigate, by the associated user
        self._refs_to_mitigate: dict[int, Dojo_User] = {}

    # ------------------------------------------------------------------
    # Accumulation methods (no DB hits)
    # ------------------------------------------------------------------

    def record_locations_for_finding(
        self,
        finding: Finding,
        locations: list[UnsavedLocation],
    ) -> None:
        """Record locations to be associated with a finding (and its product). Flushed by persist()."""
        if locations:
            self._record_cleaned_locations(finding, self.clean_unsaved_locations(locations))

    def _record_cleaned_locations(
        self,
        finding: Finding,
        cleaned: list[AbstractLocation],
    ) -> None:
        """Record locations that have already been through clean_unsaved_locations()."""
        if cleaned:
            slot = self._location_slot_by_finding.get(id(finding))
            if slot is None:
                self._location_slot_by_finding[id(finding)] = len(self._locations_by_finding)
                self._locations_by_finding.append((finding, list(cleaned)))
            else:
                self._locations_by_finding[slot][1].extend(cleaned)
            self._product_locations.extend(cleaned)

    def update_location_status(
        self,
        existing_finding: Finding,
        new_finding: Finding,
        user: Dojo_User,
    ) -> None:
        """Defer status update to persist(). No DB access at record time."""
        self._status_updates.append(StatusUpdateEntry(existing_finding, new_finding, user))

    # ------------------------------------------------------------------
    # Unified interface (shared with EndpointManager)
    # ------------------------------------------------------------------

    def clean_unsaved(self, finding: Finding) -> None:
        """Clean the unsaved locations on this finding."""
        self.cleaned_unsaved_locations(finding)

    def record_for_finding(self, finding: Finding, extra_locations: list[UnsavedLocation] | None = None) -> None:
        """Record locations from the finding + any form-added extras for later batch creation."""
        self._record_cleaned_locations(finding, self.cleaned_unsaved_locations(finding))
        if extra_locations:
            self.record_locations_for_finding(finding, extra_locations)

    def update_status(self, existing_finding: Finding, new_finding: Finding, user: Dojo_User) -> None:
        """Accumulate status changes (mitigate/reactivate) based on old vs new finding."""
        self.update_location_status(existing_finding, new_finding, user)

    def record_reactivations_for_finding(self, finding: Finding) -> None:
        """Defer reactivation to persist(). No DB access at record time."""
        self._refs_to_reactivate.append(finding.id)

    def record_mitigations_for_finding(self, finding: Finding, user: Dojo_User) -> None:
        """Defer mitigation to persist(). No DB access at record time."""
        self._refs_to_mitigate[finding.id] = user

    def get_locations_for_tagging(self, findings: list[Finding]):
        """Return queryset of locations to apply tags to."""
        return Location.objects.filter(findings__finding__in=findings).distinct()

    def get_location_tag_fallback(self, finding: Finding):
        """Return iterable of taggable locations for per-instance fallback."""
        return [ref.location for ref in finding.locations.all()]

    def serialize_extra_locations(self, locations: list) -> dict:
        """Serialize extra locations for import history."""
        return {"locations": [str(loc) for loc in locations]} if locations else {}

    # ------------------------------------------------------------------
    # Persist — flush all accumulated operations to DB
    # ------------------------------------------------------------------

    def persist(self) -> None:
        """Persist all accumulated location operations to the database."""
        # Both steps below already short-circuit when their accumulators are empty, so with
        # nothing buffered the only cost of proceeding is an empty transaction -- inside an
        # outer atomic block that is a SAVEPOINT/RELEASE pair, i.e. two queries to do
        # nothing. persist() is called unconditionally at every batch boundary and again by
        # close_old_findings, so those pairs are paid on imports that touched no location at
        # all. The condition is the union of the two inner guards.
        if not (
            self._product_locations
            or self._status_updates
            or self._refs_to_reactivate
            or self._refs_to_mitigate
        ):
            return
        with transaction.atomic():
            self._persist_locations()
            self._persist_status_updates()

    def _persist_locations(self) -> None:
        """Bulk get/create all locations and their finding/product refs."""
        # _product_locations contains all locations to persist: associate with finding -> associate with product
        if not self._product_locations:
            return

        # Locations are already cleaned at record time (in record_locations_for_finding). Deduplicate the
        # full set — _product_locations is the superset of all locations (finding-associated + product-only).
        all_locations = list({(type(loc), loc.identity_hash): loc for loc in self._product_locations}.values())
        if not all_locations:
            self._clear_location_accumulators()
            return

        # Bulk persist all locations to the database
        saved = self._bulk_get_or_create_locations(all_locations)

        # Build a lookup from (type, identity_hash) -> saved location for finding ref creation.
        # identity_hash is only unique per concrete type, so we key by both.
        saved_by_key: dict[tuple[type, str], AbstractLocation] = {
            (type(loc), loc.identity_hash): loc for loc in saved
        }

        # Lists for bulk creation
        all_finding_refs = []
        # Existing finding refs whose per-finding data this report changes, by id (the last report of a ref wins)
        refs_to_refresh: dict[int, LocationFindingReference] = {}
        all_product_refs = []
        # List of all location IDs, for querying existing refs
        all_location_ids = [loc.location_id for loc in saved]

        # Determine necessary finding refs to create. A finding the report already marks mitigated gets a Mitigated
        # ref, so it does not leave an Active ref behind (see new_finding_ref_status).
        if self._locations_by_finding:
            all_finding_ids = [finding.id for finding, _ in self._locations_by_finding]
            # Strictly speaking this returns more rows than we need (it's the cross of the location/finding lists rather
            # than scoped per-finding), but more straightforward than constructing a per-finding lookup. We won't create
            # any unwanted associations below anyway.
            # The refs already in the database, with their id and relationship data so a reimport can refresh the
            # per-finding data on them (see _refresh_per_finding_data).
            existing_finding_refs: dict[tuple[int, int, int], tuple[int, dict]] = {
                (finding_id, location_id, test_id): (ref_id, relationship_data)
                for ref_id, finding_id, location_id, test_id, relationship_data in LocationFindingReference.objects.filter(
                    location_id__in=all_location_ids,
                    finding_id__in=all_finding_ids,
                ).values_list("id", "finding_id", "location_id", "test_id", "relationship_data")
            }
            existing_finding_ref_keys: set[tuple[int, int, int]] = set(existing_finding_refs)

            for finding, cleaned_locations in self._locations_by_finding:
                test_id = self.attribution_test_id(finding)
                status = new_finding_ref_status(finding)
                # Locations were already cleaned at record time — identity_hash is set, so we can
                # look up the persisted location directly.
                for location in cleaned_locations:
                    saved_loc = saved_by_key[type(location), location.identity_hash]
                    finding_ref_key = (finding.id, saved_loc.location_id, test_id)
                    # The saved location is shared by every finding that reports it, so its association data is one
                    # finding's copy for all of them. This finding's own cleaned instance carries the data its report
                    # gave; use that, and the shared copy only when this instance has none, without the per-finding
                    # keys, which belong to the finding that reported them.
                    if hasattr(location, "_association_data"):
                        assoc = location.get_association_data()
                    else:
                        assoc = self._without_per_finding_data(saved_loc.get_association_data())
                    if finding_ref_key in existing_finding_refs:
                        self._refresh_per_finding_data(existing_finding_refs, finding_ref_key, assoc, refs_to_refresh)
                    elif finding_ref_key not in existing_finding_ref_keys:
                        all_finding_refs.append(LocationFindingReference(
                            location_id=saved_loc.location_id,
                            finding=finding,
                            test_id=test_id,
                            status=status,
                            relationship=assoc.relationship_type,
                            relationship_data=dict(assoc.relationship_data),
                        ))
                        existing_finding_ref_keys.add(finding_ref_key)
        all_finding_refs = self._drop_finding_refs_for_missing_findings(all_finding_refs)

        # Determine necessary product refs to create. A product ref is Active unless every new finding ref to its
        # location is Mitigated; a location recorded for the product alone stays Active, as before.
        new_ref_statuses: dict[int, set[str]] = {}
        for ref in all_finding_refs:
            new_ref_statuses.setdefault(ref.location_id, set()).add(ref.status)
        newly_active = {
            location_id for location_id, statuses in new_ref_statuses.items()
            if FindingLocationStatus.Active in statuses
        }
        existing_product_refs: dict[int, str] = dict(
            LocationProductReference.objects.filter(
                location_id__in=all_location_ids,
                product=self._product,
            ).values_list("location_id", "status"),
        )
        for location in saved:
            if location.location_id not in existing_product_refs:
                # The per-finding data is one finding's; a product reference does not carry it.
                assoc = self._without_per_finding_data(location.get_association_data())
                status = (
                    ProductLocationStatus.Mitigated
                    if location.location_id in new_ref_statuses and location.location_id not in newly_active
                    else ProductLocationStatus.Active
                )
                all_product_refs.append(LocationProductReference(
                    location_id=location.location_id,
                    product=self._product,
                    status=status,
                    relationship=assoc.relationship_type,
                    relationship_data=assoc.relationship_data,
                ))
                existing_product_refs[location.location_id] = status
        # A new Active finding ref makes its location Active on the product again.
        product_refs_to_reactivate = {
            location_id for location_id in newly_active
            if existing_product_refs.get(location_id) == ProductLocationStatus.Mitigated
        }

        # Bulk create references
        if all_finding_refs:
            LocationFindingReference.objects.bulk_create(
                all_finding_refs, batch_size=1000, ignore_conflicts=True,
            )
        if all_product_refs:
            LocationProductReference.objects.bulk_create(
                all_product_refs, batch_size=1000, ignore_conflicts=True,
            )
        if refs_to_refresh:
            LocationFindingReference.objects.bulk_update(
                list(refs_to_refresh.values()), ["relationship_data"], batch_size=1000,
            )
        if product_refs_to_reactivate:
            LocationProductReference.objects.filter(
                location_id__in=product_refs_to_reactivate,
                product=self._product,
                status=ProductLocationStatus.Mitigated,
            ).update(status=ProductLocationStatus.Active)

        # Trigger bulk tag inheritance only when the Location's product
        # membership actually changed. New product refs are the only thing
        # that can add a Product to a Location's inherited-tags target set
        # (new finding refs are always to findings in `self._product`, so
        # they don't introduce a new Product); skipping when `all_product_refs`
        # is empty avoids the through-table read on no-change reimports.
        if all_product_refs:
            new_ref_location_ids = {ref.location_id for ref in all_product_refs}
            tag_inheritance.apply_inherited_tags_for_locations(
                [loc.location for loc in saved if loc.location_id in new_ref_location_ids],
                product=self._product,
            )

        # Clear accumulators
        self._clear_location_accumulators()

    @staticmethod
    def _without_per_finding_data(assoc: LocationAssociationData) -> LocationAssociationData:
        """``assoc`` without the per-finding keys, which are never shared through a location or onto a product."""
        if not any(key in assoc.relationship_data for key in PER_FINDING_KEYS):
            return assoc
        data = {key: value for key, value in assoc.relationship_data.items() if key not in PER_FINDING_KEYS}
        return LocationAssociationData(relationship_type=assoc.relationship_type, relationship_data=data)

    @staticmethod
    def _refresh_per_finding_data(
        existing_finding_refs: dict[tuple[int, int, int], tuple[int, dict]],
        finding_ref_key: tuple[int, int, int],
        assoc: LocationAssociationData,
        refs_to_refresh: dict[int, LocationFindingReference],
    ) -> None:
        """
        Queue an existing finding ref when this report gives a different reported host or host OS for it.

        Only the per-finding keys change, so every other key in the ref's relationship data (written by other code)
        survives. A report that names a different reported host replaces it; a report that names none removes the one
        the ref holds, which describes the host as an earlier report saw it and would otherwise read as current. A
        report that omits the host OS (e.g. no OS detection this time) keeps the stored value. ``existing_finding_refs``
        is updated with the new data so a later report of the same ref in this batch compares against it.
        """
        ref_id, relationship_data = existing_finding_refs[finding_ref_key]
        current = relationship_data if isinstance(relationship_data, dict) else {}
        merged = {key: value for key, value in current.items() if key != REPORTED_HOST_KEY}
        reported_host = assoc.relationship_data.get(REPORTED_HOST_KEY)
        if reported_host:
            merged[REPORTED_HOST_KEY] = reported_host
        host_os = assoc.relationship_data.get(HOST_OS_KEY)
        if host_os:
            merged[HOST_OS_KEY] = host_os
        if merged == current:
            return
        existing_finding_refs[finding_ref_key] = (ref_id, merged)
        refs_to_refresh[ref_id] = LocationFindingReference(id=ref_id, relationship_data=merged)

    @staticmethod
    def _drop_finding_refs_for_missing_findings(
        finding_refs: list[LocationFindingReference],
    ) -> list[LocationFindingReference]:
        """
        Return the references whose finding still exists, dropping any orphaned ones.

        A ``LocationFindingReference`` is built against a finding during the import batch and
        inserted later in :meth:`_persist_locations`. If that finding is removed between the
        build and the insert -- a delete landing mid-import, or a finding dropped from the
        batch -- its ``finding_id`` points at a ``dojo_finding`` row that no longer exists.
        Django declares foreign keys ``DEFERRABLE INITIALLY DEFERRED`` on PostgreSQL, so the
        constraint is only validated at COMMIT, surfacing there as a 500 naming
        ``dojo_locationfindingreference`` long past this call. Checked before the write, the
        surviving findings still get their references while the orphans are dropped -- the
        same guard the ``EnhancedFinding`` companion write uses.

        A reference whose ``finding_id`` is unresolved (``None``) is kept: that is a caller
        bug, left for the database to report clearly rather than silently dropped here.
        """
        if not finding_refs:
            return finding_refs

        from dojo.models import Finding  # noqa: PLC0415 -- lazy import, avoids circular dependency

        finding_ids = {ref.finding_id for ref in finding_refs if ref.finding_id is not None}
        if not finding_ids:
            return finding_refs

        present = set(Finding._base_manager.filter(pk__in=finding_ids).values_list("pk", flat=True))
        missing = finding_ids - present
        if not missing:
            return finding_refs

        logger.warning(
            "Dropping %d LocationFindingReference row(s) whose finding no longer exists "
            "(finding ids %s); a finding was removed mid-import.",
            len(missing),
            sorted(missing),
        )
        return [ref for ref in finding_refs if ref.finding_id not in missing]

    def _clear_location_accumulators(self) -> None:
        """
        Reset the location accumulators together.

        The slot index is derived from the pair list, so clearing one without the other would
        leave stale slots pointing past the end of the list.
        """
        self._locations_by_finding.clear()
        self._location_slot_by_finding.clear()
        self._product_locations.clear()

    def _persist_status_updates(self) -> None:
        """
        Bulk persist finding/product ref statuses.

        Throughout the (re)import process, we've tracked three types of status changes: locations to mitigate, locations
        to reactivate, and locations whose statuses need to be evaluated at this time by comparing locations between
        existing findings and new findings.

        To start, this method processes the comparisons between existing/new findings. If the new finding is Mitigated,
        then all existing locations are added to the 'to mitigate' set. Otherwise, locations that are in both the new
        finding and existing finding are added to the 'to reactivate' set, and locations that are on the existing
        finding but not the new finding are added to the 'to mitigate' set.

        Next, all locations in the 'to reactivate' set are bulk set to Active, and all locations in the 'to mitigate'
        set are bulk set to Mitigated.

        Finally, product associations are updated: if any location associated with a finding on this product is Active,
        the LocationProductReference object is set to Active; otherwise, it is set to Mitigated.

        Every change is limited to the rows attributed to the test being (re)imported (see attribution_test_id), so a
        reimport never mitigates a location that another test still reports on the same finding.
        """
        # Short-circuit if nothing to do
        if not (self._status_updates or self._refs_to_reactivate or self._refs_to_mitigate):
            return

        # List of statuses we'll skip processing changes for
        special_statuses = [
            FindingLocationStatus.FalsePositive,
            FindingLocationStatus.RiskAccepted,
            FindingLocationStatus.OutOfScope,
        ]

        # The set of LocationFindingReference IDs to reactivate
        ref_ids_to_reactivate: set[int] = set()
        # The set of LocationFindingReference IDs to mitigate, and the user to associate with it
        ref_ids_to_mitigate: dict[int, Dojo_User] = {}

        # Process status updates determined by comparing existing/new findings
        if self._status_updates:
            # Look up all the existing LocationFindingReference objects and store per-Finding
            test_by_finding = {
                upd.existing_finding.id: self.attribution_test_id(upd.existing_finding) for upd in self._status_updates
            }
            refs_by_finding: dict[int, list[LocationFindingReference]] = {}
            for ref in (
                LocationFindingReference.objects
                .filter(finding_id__in=test_by_finding.keys())
                .exclude(status__in=special_statuses)
                .select_related("location")
            ):
                if ref.test_id == test_by_finding[ref.finding_id]:
                    refs_by_finding.setdefault(ref.finding_id, []).append(ref)

            # Next: for each StatusUpdateEntry, determine what we should do with the existing refs
            for existing_finding, new_finding, user in self._status_updates:
                finding_refs = refs_by_finding.get(existing_finding.id, [])
                if new_finding.is_mitigated:
                    # The new finding is mitigated, so mitigate all existing (non-special) refs
                    ref_ids_to_mitigate.update({r.id: user for r in finding_refs})
                else:
                    # The new finding is not mitigated; we need to reactivate locations that are in the new finding and
                    # mitigate statuses that are NOT in the new finding.
                    new_loc_values = {
                        str(loc) for loc in self.cleaned_unsaved_locations(new_finding)
                    }
                    for ref in finding_refs:
                        if ref.location.location_value in new_loc_values:
                            ref_ids_to_reactivate.add(ref.id)
                        else:
                            ref_ids_to_mitigate[ref.id] = user

        # Update the "reactivate set" with the IDs of existing LocationFindingReference objects we need to reactivate
        if self._refs_to_reactivate:
            ref_ids_to_reactivate.update(
                self._scope_to_attributed_test(
                    LocationFindingReference.objects.filter(
                        finding_id__in=self._refs_to_reactivate,
                        status=FindingLocationStatus.Mitigated,
                    ),
                ).values_list("id", flat=True),
            )

        # Update the "mitigate set" with the IDs of existing LocationFindingReference objects we need to mitigate.
        # Note we exclude LocationFindingReferences that currently have one of the special statuses.
        if self._refs_to_mitigate:
            ref_ids_to_mitigate.update({
                ref_id: self._refs_to_mitigate[finding_id]
                for ref_id, finding_id in self._scope_to_attributed_test(
                    LocationFindingReference.objects.filter(
                        finding_id__in=self._refs_to_mitigate.keys(),
                    ),
                ).exclude(status__in=special_statuses).values_list("id", "finding_id")
            })

        # Hoorah we finally get around to actually updating stuff
        now = timezone.now()
        # Track all updated LocationFindingReference IDs so we can update the corresponding LocationProductReferences
        # as necessary: if any LocationFindingReference is Active, the LocationProductReferences will be set to Active;
        # otherwise, they will be set to Mitigated.
        all_affected_ref_ids: set[int] = set()

        # Update Mitigated => Active ("reactivate")
        if ref_ids_to_reactivate:
            LocationFindingReference.objects.filter(
                id__in=ref_ids_to_reactivate,
                status=FindingLocationStatus.Mitigated,
            ).update(
                auditor=None,
                audit_time=now,
                status=FindingLocationStatus.Active,
            )
            all_affected_ref_ids |= ref_ids_to_reactivate

        # Update ~Mitigated => Mitigated
        if ref_ids_to_mitigate:
            # Flip (ref_id -> user) to (user -> set[ref_id]) for per-user bulk updates
            ref_ids_per_user: dict[Dojo_User, set[int]] = {}
            for ref_id, user in ref_ids_to_mitigate.items():
                ref_ids_per_user.setdefault(user, set()).add(ref_id)
            # Update per user
            for user, ref_ids in ref_ids_per_user.items():
                LocationFindingReference.objects.filter(
                    id__in=ref_ids,
                ).exclude(
                    status=FindingLocationStatus.Mitigated,
                ).update(
                    auditor=user,
                    audit_time=now,
                    status=FindingLocationStatus.Mitigated,
                )
                all_affected_ref_ids |= ref_ids

        # Propagate to product refs: if any finding ref for this location on this product is Active, product ref is
        # Active; otherwise Mitigated.
        if all_affected_ref_ids:
            # Grab the location IDs for all the LocationFindingReferences we updated
            affected_location_ids = set(
                LocationFindingReference.objects.filter(
                    id__in=all_affected_ref_ids,
                ).values_list("location_id", flat=True),
            )
            # Look up all affected LocationFindingReferences that are now Active and associated with this product
            # through the "finding.test.engagement.product" chain
            locations_still_active = set(
                LocationFindingReference.objects.filter(
                    location_id__in=affected_location_ids,
                    finding__test__engagement__product=self._product,
                    status=FindingLocationStatus.Active,
                ).values_list("location_id", flat=True),
            )
            # Diff the two; this leaves IDs of locations that should be set to Mitigated at the product level
            locations_now_mitigated = affected_location_ids - locations_still_active

            # Update LocationProductReferences to Active for any locations associated with this product that have an
            # Active LocationFindingReference
            if locations_still_active:
                LocationProductReference.objects.filter(
                    location_id__in=locations_still_active,
                    product=self._product,
                ).exclude(status=ProductLocationStatus.Active).update(
                    status=ProductLocationStatus.Active,
                )
            # Update LocationProductReferences to Mitigated for any locations associated with this product that have no
            # Active LocationFindingReferences
            if locations_now_mitigated:
                LocationProductReference.objects.filter(
                    location_id__in=locations_now_mitigated,
                    product=self._product,
                ).exclude(status=ProductLocationStatus.Mitigated).update(
                    status=ProductLocationStatus.Mitigated,
                )

        # Clear accumulators
        self._status_updates.clear()
        self._refs_to_reactivate.clear()
        self._refs_to_mitigate.clear()

    def _scope_to_attributed_test(self, refs):
        """Limit ``refs`` to the rows attributed to the test being imported (each finding's own test if unset)."""
        if self._test_id is not None:
            return refs.filter(test_id=self._test_id)
        return refs.filter(test_id=F("finding__test_id"))

    # ------------------------------------------------------------------
    # Type registry
    # ------------------------------------------------------------------

    @classmethod
    def get_supported_location_types(cls) -> dict[str, type[AbstractLocation]]:
        """Return a mapping of location type string to AbstractLocation subclass."""
        return {URL.get_location_type(): URL}

    # ------------------------------------------------------------------
    # Cleaning / conversion utilities
    # ------------------------------------------------------------------

    @classmethod
    def make_abstract_locations(cls, locations: list[UnsavedLocation]) -> list[AbstractLocation]:
        """Converts the list of unsaved locations (AbstractLocation/LocationData objects) to a list of AbstractLocations."""
        supported_types = cls.get_supported_location_types()
        abstract_locations = []

        for location in locations:
            if isinstance(location, AbstractLocation):
                abstract_locations.append(location)
            elif isinstance(location, LocationData) and (loc_cls := supported_types.get(location.type)):
                try:
                    abstract_location = loc_cls.from_location_data(location)
                except (ValidationError, ValueError):
                    logger.debug("Skipping invalid location data: %s", location)
                    continue
                # The parser's per-finding reference data rides the instance; persist reads it through
                # get_association_data() for this finding's reference.
                if location.association:
                    abstract_location._association_data = location.association
                abstract_locations.append(abstract_location)
            else:
                logger.debug(f"Could not create AbstractLocation from type: {type(location)}")

        return abstract_locations

    @classmethod
    def clean_unsaved_locations(
        cls,
        locations: list[UnsavedLocation],
    ) -> list[AbstractLocation]:
        """
        Convert locations represented as LocationData dataclasses to the appropriate AbstractLocation type, then clean
        them. For any endpoints that fail this validation process, log a message that broken locations are being stored.

        Of two equal locations (the same type and value, but possibly different descriptive fields such as a
        dependency's component type) the LAST one reported is kept, as _persist_locations does across calls. The
        result is in last-reported order.
        """
        # Walk backwards so the first copy seen is the last one reported. The key is what AbstractLocation equality
        # compares (type and rendered value), rendered once per location rather than on every hash and comparison.
        seen: set[tuple[type, str]] = set()
        deduplicated: list[AbstractLocation] = []
        for location in reversed(cls.make_abstract_locations(locations)):
            key = (type(location), str(location))
            if key not in seen:
                seen.add(key)
                deduplicated.append(location)
        deduplicated.reverse()
        locations = deduplicated
        for location in locations:
            try:
                location.clean()
            except ValidationError as e:
                logger.warning("DefectDojo is storing broken locations because cleaning wasn't successful: %s", e)
        return locations

    @classmethod
    def cleaned_unsaved_locations(cls, finding: Finding) -> list[AbstractLocation]:
        """
        Clean finding.unsaved_locations exactly once per finding and memoize the result.

        The import pipeline needs the cleaned list several times per finding — hash_code
        computation (Finding.get_locations), recording for persistence, and reimport
        status comparison. Cleaning converts LocationData to model instances and
        re-parses/re-hashes every URL, so repeating it is pure CPU waste and was the
        dominant cost of a locations-on import for endpoint-heavy reports. The memo is
        keyed on the identity of the raw list, so code that assigns a fresh
        unsaved_locations list gets a fresh clean; mutating the list in place after the
        first clean is not supported (no in-tree caller does).
        """
        raw = finding.unsaved_locations
        cached = getattr(finding, "_cleaned_unsaved_locations_cache", None)
        if cached is not None and cached[0] is raw:
            return cached[1]
        cleaned = cls.clean_unsaved_locations(raw)
        finding._cleaned_unsaved_locations_cache = (raw, cleaned)
        return cleaned

    # ------------------------------------------------------------------
    # Bulk internals
    # ------------------------------------------------------------------

    @classmethod
    def _bulk_get_or_create_locations(cls, locations: list[AbstractLocation]) -> list[AbstractLocation]:
        """
        Bulk get-or-create a (possibly heterogeneous) list of AbstractLocations.

        The input list may contain a mix of AbstractLocation instances. This method
        groups them by concrete type, delegates each group to that type's bulk_get_or_create,
        then reassembles results in the original input order.
        """
        if not locations:
            return []

        # Keying function: group by the (Python) identity of the concrete class (e.g., URL vs Dependency).
        # Using id() because class objects aren't sortable.
        def type_id(x: tuple[int, AbstractLocation]) -> int:
            return id(type(x[1]))

        saved = []
        # Sort by type, tracking the original index via enumerate so we can restore order later
        locations_with_idx = sorted(enumerate(locations), key=type_id)
        # Now group by type
        locations_by_type = groupby(locations_with_idx, key=type_id)
        for _, grouped_locations_with_idx in locations_by_type:
            # Split into parallel lists: original indices and the homogeneous location objects
            indices, grouped_locations = zip(*grouped_locations_with_idx, strict=True)
            # Determine the concrete AbstractLocation subclass (URL, Dependency, etc.)
            loc_cls = type(grouped_locations[0])
            # Delegate to the per-type bulk_get_or_create on AbstractLocation
            saved_locations = loc_cls.bulk_get_or_create(grouped_locations)
            # Pair each result back with its original index
            saved.extend((idx, saved_loc) for idx, saved_loc in zip(indices, saved_locations, strict=True))

        # Restore the original input ordering
        saved.sort(key=itemgetter(0))
        return [loc for _, loc in saved]
