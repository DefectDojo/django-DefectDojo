from __future__ import annotations

import hashlib
from typing import TYPE_CHECKING, Self

from django.contrib.postgres.indexes import GinIndex
from django.contrib.postgres.search import SearchVector
from django.core.validators import MinLengthValidator
from django.db import IntegrityError, transaction
from django.db.models import (
    CASCADE,
    RESTRICT,
    BigIntegerField,
    CharField,
    DateTimeField,
    Exists,
    ForeignKey,
    Index,
    JSONField,
    Model,
    OneToOneField,
    OuterRef,
    PositiveIntegerField,
    Q,
    QuerySet,
    TextChoices,
    UniqueConstraint,
    UUIDField,
)
from django.utils.translation import gettext_lazy as _
from django_tagulous.models import TagField

from dojo.base_models.base import BaseModel, BaseModelWithoutTimeMeta
from dojo.base_models.validators import validate_not_empty
from dojo.location.manager import (
    HookedLocationFindingReferenceManager,
    HookedLocationProductReferenceManager,
    LocationFindingReferenceManager,
    LocationFindingReferenceQueryset,
    LocationManager,
    LocationProductReferenceManager,
    LocationProductReferenceQueryset,
    LocationQueryset,
)
from dojo.location.status import FindingLocationStatus, ProductLocationStatus
from dojo.models import Dojo_User, Finding, Product, copy_model_util
from dojo.tools.locations import LocationAssociationData

if TYPE_CHECKING:
    from collections.abc import Iterable
    from datetime import datetime

    from dojo.models import Test
    from dojo.tools.locations import LocationData


class Location(BaseModel):

    """Internal metadata for a location. Managed automatically by subclasses."""

    location_type = CharField(
        verbose_name=_("Location type"),
        max_length=12,
        null=False,
        blank=False,
        editable=False,
        validators=[validate_not_empty],
        help_text=_("The type of location that is stored. This field is automatically managed"),
    )
    location_value = CharField(
        verbose_name=_("Location Value"),
        max_length=2048,
        null=False,
        blank=False,
        editable=False,
        validators=[validate_not_empty],
        help_text=_("The string representation of a given location. This field is automatically managed"),
    )
    tags = TagField(
        verbose_name=_("Tags"),
        blank=True,
        force_lowercase=True,
        related_name="location_tags",
        help_text=_("A tag that can be used to differentiate a Location"),
    )
    inherited_tags = TagField(
        blank=True,
        force_lowercase=True,
        help_text=_("Internal use tags sepcifically for maintaining parity with product. This field will be present as a subset in the tags field"),
    )

    objects = LocationManager().from_queryset(LocationQueryset)()

    def __str__(self):
        return self.location_value

    def _tags_are_readable(self):
        # List querysets annotate this once per page (annotate_tags_readable); otherwise one EXISTS.
        from dojo.location.queries import TAGS_READABLE_ANNOTATION, location_tags_readable  # noqa: PLC0415
        readable = getattr(self, TAGS_READABLE_ANNOTATION, None)
        if readable is None:
            # Cached on the instance: a serializer reads both tag sets, and each would repeat the check.
            readable = location_tags_readable(self)
            setattr(self, TAGS_READABLE_ANNOTATION, readable)
        return readable

    @property
    def readable_tags(self):
        """Tags on this row, or none of them when another product also labels the row."""
        if not self._tags_are_readable():
            return []
        return list(self.tags.all())

    @property
    def readable_inherited_tags(self):
        """The inherited subset of :attr:`readable_tags`."""
        if not self._tags_are_readable():
            return []
        return list(self.inherited_tags.all())

    def status_from_finding(self, finding: Finding) -> str:
        """Determine the status the reference should carry based on the status of the finding"""
        # Set the default status to Active to be on the safe side
        status = FindingLocationStatus.Active
        # First determine the status based on the finding status
        finding_status = finding.status()
        if any(f_status in finding_status for f_status in ["Mitigated", "Inactive", "Duplicate"]):
            status = FindingLocationStatus.Mitigated
        elif "False Positive" in finding_status:
            status = FindingLocationStatus.FalsePositive
        elif "Risk Accepted" in finding_status:
            status = FindingLocationStatus.RiskAccepted
        return status

    def status_from_product(self, product: Product) -> str:
        """Determine the status the reference should carry based on the status of the product"""
        # Set the default status to non vulnerable by default
        status = ProductLocationStatus.Mitigated
        # First determine the status based on the number of findings present
        if self.findings.filter(
            finding__test__engagement__product=product,
            status=FindingLocationStatus.Active,
        ).exists():
            status = ProductLocationStatus.Active
        return status

    def associate_with_finding(
        self,
        finding: Finding,
        status: FindingLocationStatus | None = None,
        auditor: Dojo_User | None = None,
        audit_time: datetime | None = None,
        relationship: str = "",
        relationship_data: dict | None = None,
        test: Test | None = None,
    ) -> LocationFindingReference:
        """
        Get or create a LocationFindingReference for this location and finding.
        Also associates the related product.

        The reference is attributed to ``test``, or to the finding's own test when none is given.
        """
        test_id = test.id if test is not None else finding.test_id
        # Check if there is an existing reference for this finding, location and test
        # If this method is being used to set the status
        existing = LocationFindingReference.objects.filter(
            location=self,
            finding=finding,
            test_id=test_id,
        ).first()
        if existing is not None:
            return existing
        # Determine the status
        if status is None:
            status = self.status_from_finding(finding)
        # Setup some context aware updated fields
        context_fields = {
            "status": status,
            "relationship": relationship,
            "relationship_data": relationship_data if relationship_data is not None else {},
        }
        # Check for an auditor
        if auditor is not None:
            context_fields["auditor"] = auditor
        # Check for an audit timestamp
        if audit_time is not None:
            context_fields["audit_time"] = audit_time
        # Determine if we need to update
        # Ensure atomicity to prevent race conditions
        with transaction.atomic():
            # Associate the finding with the location
            reference = LocationFindingReference.objects.update_or_create(
                location=self,
                finding=finding,
                test_id=test_id,
                defaults=context_fields,
            )[0]
            # Now associate the product for this finding (already uses update_or_create)
            self.associate_with_product(finding.test.engagement.product)

            return reference

    def associate_with_product(
        self,
        product: Product,
        status: ProductLocationStatus | None = None,
        relationship: str = "",
        relationship_data: dict | None = None,
    ) -> LocationProductReference:
        """Get or create a LocationProductReference for this location and product"""
        # Check if there is an existing reference for this finding and location
        # If this method is being used to set the status
        if LocationProductReference.objects.filter(
            location=self,
            product=product,
        ).exists():
            return LocationProductReference.objects.get(
                location=self,
                product=product,
            )
        if status is None:
            status = self.status_from_product(product)
        # Use a transaction for safety in concurrent scenarios
        with transaction.atomic():
            return LocationProductReference.objects.update_or_create(
                location=self,
                product=product,
                defaults={
                    "status": status,
                    "relationship": relationship,
                    "relationship_data": relationship_data if relationship_data is not None else {},
                },
            )[0]

    @classmethod
    def associate_many_with_finding(cls, finding: Finding, location_ids: Iterable[int]) -> list[LocationFindingReference]:
        """
        Link ``finding`` to each of ``location_ids``, as ``associate_with_finding`` does one location at a time.

        The rows written are the ones ``associate_with_finding`` writes with its defaults: a reference attributed to
        the finding's own test, with the status the finding's status gives it, and a reference from the finding's
        product to each location the product had none to, Active when the location has an Active reference on a
        finding of that product. A location the finding already has a reference to for its test is left as it is.

        The reads and writes take a fixed number of queries however many locations are linked. Each new reference
        is announced with ``post_save`` as a single save announces it, with the per-row tag inheritance held back
        and run once for every location at the end. When a concurrent writer creates one of the rows first, every
        location is linked one at a time through ``associate_with_finding`` instead, which tolerates that.
        """
        location_ids = list(dict.fromkeys(location_ids))
        if not location_ids:
            return []
        test_id = finding.test_id
        linked = set(
            LocationFindingReference.objects.filter(
                finding=finding, test_id=test_id, location_id__in=location_ids,
            ).values_list("location_id", flat=True),
        )
        locations = cls.objects.in_bulk([location_id for location_id in location_ids if location_id not in linked])
        to_link = [locations[location_id] for location_id in location_ids if location_id in locations]
        if not to_link:
            return []
        product = finding.test.engagement.product
        status = to_link[0].status_from_finding(finding)
        unlinked_to_product = {location.id for location in to_link} - set(
            LocationProductReference.objects.filter(
                product=product, location__in=to_link,
            ).values_list("location_id", flat=True),
        )
        # status_from_product, read before the writes: the new reference makes a location Active for the product
        # when it is Active itself, otherwise an Active reference on another of the product's findings does.
        active_in_product = set()
        if unlinked_to_product and status != FindingLocationStatus.Active:
            active_in_product = set(
                LocationFindingReference.objects.filter(
                    location_id__in=unlinked_to_product,
                    finding__test__engagement__product=product,
                    status=FindingLocationStatus.Active,
                ).values_list("location_id", flat=True),
            )
        try:
            with transaction.atomic():
                references = LocationFindingReference.objects.bulk_create([
                    LocationFindingReference(
                        location=location,
                        finding=finding,
                        test_id=test_id,
                        status=status,
                        relationship="",
                        relationship_data={},
                    )
                    for location in to_link
                ])
                product_references = LocationProductReference.objects.bulk_create([
                    LocationProductReference(
                        location=location,
                        product=product,
                        status=(
                            ProductLocationStatus.Active
                            if status == FindingLocationStatus.Active or location.id in active_in_product
                            else ProductLocationStatus.Mitigated
                        ),
                        relationship="",
                        relationship_data={},
                    )
                    for location in to_link
                    if location.id in unlinked_to_product
                ])
                cls._announce_new_references([*references, *product_references], to_link, product)
        except IntegrityError:
            # A concurrent writer created one of the rows first: link each location as a single association does.
            return [location.associate_with_finding(finding) for location in to_link]
        return references

    @staticmethod
    def _announce_new_references(references: list, locations: list[Location], product: Product) -> None:
        """Send each new reference's ``post_save``, then sync the locations' inherited tags once for all of them."""
        from django.db.models.signals import post_save  # noqa: PLC0415

        from dojo.tags.inheritance import (  # noqa: PLC0415
            apply_inherited_tags_for_locations,
            suppress_tag_inheritance,
        )

        with suppress_tag_inheritance():
            for reference in references:
                post_save.send(
                    sender=type(reference),
                    instance=reference,
                    created=True,
                    update_fields=None,
                    raw=False,
                    using=reference._state.db,
                )
        apply_inherited_tags_for_locations(locations, product=product)

    def disassociate_from_finding(
        self,
        finding: Finding,
    ) -> None:
        with transaction.atomic():
            LocationFindingReference.objects.filter(
                location=self,
                finding=finding,
            ).delete()

    def disassociate_from_product(
        self,
        product: Product,
    ) -> None:
        with transaction.atomic():
            LocationProductReference.objects.filter(
                location=self,
                product=product,
            ).delete()

    @property
    def active_annotated_findings(self):
        """
        This is a hack used exclusively to generate endpoint reports where findings
        are fetched from the findings rather than the findings being fetched directly.
        """
        # If we prefetched refs, expose the actual Finding objects
        if hasattr(self, "_active_annotated_findings"):
            return [ref.finding for ref in self._active_annotated_findings]
        return []

    def all_related_products(self) -> QuerySet[Product]:
        direct_match = LocationProductReference.objects.filter(
            product_id=OuterRef("pk"),
            location=self,
        )
        finding_match = LocationFindingReference.objects.filter(
            location=self,
            finding__test__engagement__product_id=OuterRef("pk"),
        )
        return Product.objects.annotate(
            _has_direct_location=Exists(direct_match),
            _has_finding_location=Exists(finding_match),
        ).filter(
            Q(_has_direct_location=True) | Q(_has_finding_location=True),
        )

    def iter_related_products(self) -> list[Product]:
        """
        Prefetch-friendly equivalent of `all_related_products()`.

        Walks `self.products.all()` (LocationProductReference) and
        `self.findings.all()` (LocationFindingReference -> Finding -> Test ->
        Engagement -> Product) via Django related managers, so a caller that
        already issued

            Location.objects.filter(...).prefetch_related(
                "products__product__tags",
                "findings__finding__test__engagement__product__tags",
            )

        gets every Product (and its tags) in 0 extra queries per Location.

        Use this method from bulk paths where many Locations are processed at
        once. The original `all_related_products()` still issues a single
        EXISTS-based query and is kept for per-instance signal paths where
        prefetching is not possible.
        """
        seen: set[int] = set()
        result: list[Product] = []
        for ref in self.products.all():
            if ref.product_id not in seen:
                seen.add(ref.product_id)
                result.append(ref.product)
        for ref in self.findings.all():
            product = ref.finding.test.engagement.product
            if product.id not in seen:
                seen.add(product.id)
                result.append(product)
        return result

    def products_to_inherit_tags_from(self) -> list[Product]:
        from dojo.utils import get_system_setting  # noqa: PLC0415
        # System-wide setting is cached — short-circuit before reading the
        # per-product flag on every related product.
        products = self.all_related_products()
        if get_system_setting("enable_product_tag_inheritance"):
            return products
        return [product for product in products if product.enable_product_tag_inheritance]

    class Meta:
        verbose_name = "Locations - Location"
        verbose_name_plural = "Locations - Locations"
        indexes = [
            Index(fields=["location_type"]),
            Index(fields=["location_value"]),
            # Global search (pro/search/): weighted tsvector FTS + trigram fuzzy match.
            GinIndex(
                SearchVector("location_value", weight="A", config="english")
                + SearchVector("location_type", weight="B", config="english"),
                name="dojo_location_fts_gin",
            ),
            GinIndex(fields=["location_value"], opclasses=["gin_trgm_ops"], name="dojo_location_locval_trgm"),
        ]


class AbstractLocation(BaseModelWithoutTimeMeta):
    location = OneToOneField(
        Location,
        on_delete=CASCADE,
        editable=False,
        null=False,
        related_name="%(class)s",
    )
    identity_hash = CharField(
        null=False,
        blank=False,
        max_length=64,
        editable=False,
        unique=True,
        db_index=True,
        validators=[MinLengthValidator(64)],
        help_text=_("The hash of the location for uniqueness"),
    )

    class Meta:
        abstract = True

    def __hash__(self) -> int:
        return hash(str(self))

    def __eq__(self, other: object) -> bool:
        return isinstance(other, type(self)) and str(self) == str(other)

    def clean(self, *args: list, **kwargs: dict) -> None:
        self.set_identity_hash()
        super().clean(*args, **kwargs)

    @classmethod
    def get_location_type(cls) -> str:
        """Return the type of location (e.g., 'url')."""
        msg = "Subclasses must implement get_location_type"
        raise NotImplementedError(msg)

    def get_location_value(self) -> str:
        """Return the string representation of this location."""
        msg = "Subclasses must implement get_location_value"
        raise NotImplementedError(msg)

    @staticmethod
    def create_location_from_value(value: str) -> Self:
        """
        Dynamically create a Location and subclass instance based on location_type
        and location_value. Uses parse_string_value from the correct subclass.
        """
        msg = "Subclasses must implement create_location_from_value"
        raise NotImplementedError(msg)

    def set_identity_hash(self):
        self.identity_hash = hashlib.blake2b(str(self).encode(), digest_size=32).hexdigest()

    def pre_save_logic(self):
        """Automatically create or update the associated Location."""
        location_value = self.get_location_value()
        location_type = self.get_location_type()

        if not hasattr(self, "location"):
            self.location = Location.objects.create(
                location_type=location_type,
                location_value=location_value,
            )
        else:
            self.location.location_type = location_type
            self.location.location_value = location_value
            self.location.save(update_fields=["location_type", "location_value"])

    @classmethod
    def from_location_data(cls, location_data: LocationData) -> Self:
        """
        Checks that the given LocationData object represents this type, then calls #_from_location_data_impl() to build
        one based on its contents. Saving boilerplate checking is all.
        """
        if location_data.type != cls.get_location_type():
            error_message = f"Cannot create instance of {cls} from LocationData of type {location_data.type}"
            raise ValueError(error_message)
        return cls._from_location_data_impl(location_data)

    @classmethod
    def _from_location_data_impl(cls, location_data: LocationData) -> Self:
        """Given a LocationData object trusted to represent this type, build a Location object from its contents."""
        msg = "Subclasses must implement _from_location_data_impl"
        raise NotImplementedError(msg)

    def get_association_data(self) -> LocationAssociationData:
        """
        Return the LocationAssociationData associated with this AbstractLocation. For convenience, if one does not
        exist, this returns an empty (falsey) LocationAssociationData that defaults to the empty values expected by
        the backing ReferenceDataMixin models.
        """
        return getattr(self, "_association_data", LocationAssociationData())

    @classmethod
    def get_or_create_from_object(cls, location: Self) -> Self:
        """Given an object of this type, this method should get/create the object and return it."""
        msg = "Subclasses must implement get_or_create_from_object"
        raise NotImplementedError(msg)

    # Upper bound on the concurrent-writer recovery retries in
    # bulk_get_or_create. Each pass shrinks the batch to only the rows still
    # missing, so the loop makes progress every iteration; the cap guards
    # against pathological churn rather than being expected to be reached.
    _BULK_CREATE_MAX_ATTEMPTS = 3

    @classmethod
    def _existing_by_identity_hash(cls, hashes: list[str]) -> dict[str, Self]:
        """Map identity_hash -> already-saved instance for the given hashes."""
        return {
            obj.identity_hash: obj
            for obj in cls.objects.filter(identity_hash__in=hashes).select_related("location")
        }

    @classmethod
    def bulk_get_or_create(cls, locations: Iterable[Self], *, created_out: list[Self] | None = None) -> list[Self]:
        """
        Get or create multiple locations in bulk.

        For each location, looks up by identity_hash. Creates missing ones using
        bulk_create for both the parent Location rows and the subtype rows.
        Returns the full list of saved instances (existing + newly created),
        in the same order as the input. Duplicate inputs map to the same saved instance.

        If ``created_out`` is given, the instances created by THIS call (those absent
        before it, deduplicated by identity_hash) are appended to it. A chunked backfill
        can sum ``len(created_out)`` per chunk to report the distinct locations it created
        without holding a set of every location id for the whole run — the accumulator
        that otherwise grows with the corpus and OOMs a large migration.

        identity_hash is a global singleton, so two imports that reference the same
        package (Dependency) or endpoint (URL) race to create the same row. Creation
        tolerates that race — see ``_bulk_create_tolerating_races`` — rather than
        letting one importer abort the other's whole scan import.
        """
        if not locations:
            return []

        # Create the list of hashes of the supplied locations; we will also use this to reconstruct the initial ordering
        # of locations we return (which would otherwise be lost if duplicates are represented in `locations`).
        hashes = []
        for loc in locations:
            # Sanity check the given locations list is homogenous
            if not isinstance(loc, cls):
                error_message = f"Invalid location type; expected {cls} but got {type(loc)}"
                raise TypeError(error_message)
            # A set identity_hash means the instance already went through clean()
            # (locations are hashed only there) — re-cleaning would repeat idna/URL
            # normalization work per row for nothing. Callers that mutate a location
            # after cleaning it must re-clean before passing it in.
            if not loc.identity_hash:
                loc.clean()
            hashes.append(loc.identity_hash)

        # Look up existing objects, grouping by hash
        existing_by_hash = cls._existing_by_identity_hash(hashes)

        # Determine which locations still need creating, deduplicated by hash.
        to_create: dict[str, Self] = {}
        for loc in locations:
            if loc.identity_hash in existing_by_hash:
                # Preserve association data from the input onto the existing saved object, in case we're associating
                # existing locations with findings/products
                saved = existing_by_hash[loc.identity_hash]
                if hasattr(loc, "_association_data") and not hasattr(saved, "_association_data"):
                    saved._association_data = loc._association_data
            elif loc.identity_hash not in to_create:
                # First occurrence of a not-yet-persisted hash in this batch
                to_create[loc.identity_hash] = loc

        # Create 'em (tolerating a concurrent writer that beats us to some rows)
        if to_create:
            existing_by_hash.update(cls._bulk_create_tolerating_races(to_create))
            if created_out is not None:
                # to_create holds one entry per hash absent at the start of this call,
                # i.e. exactly the new distinct locations. Single-writer migrations see no
                # races, so this is the set this run created. (A concurrent writer that
                # beat us to a row would leave it counted here but resolved to the other
                # writer's instance — immaterial to a single-threaded backfill.)
                created_out.extend(to_create.values())

        # Return in input order
        return [existing_by_hash[h] for h in hashes]

    @classmethod
    def _bulk_create_tolerating_races(cls, to_create: dict[str, Self]) -> dict[str, Self]:
        """
        Bulk create the given subtype rows (keyed by identity_hash), tolerating a
        concurrent writer that commits some of the same identity_hashes first.

        Parent Location rows and their subtype rows are created together inside a
        savepoint. A unique-constraint collision aborts the whole INSERT, so the
        savepoint rolls back — the batch's parent Locations included, leaving no
        orphaned rows — and the enclosing transaction stays usable. We then
        re-resolve the rows the concurrent writer committed, drop them from the
        batch, and retry only the genuine remainder.

        Without this, one racing import raised IntegrityError out of the whole
        persist() and aborted the entire scan import: identity_hash is a global
        singleton, so two imports referencing the same package collide routinely.
        """
        location_type = cls.get_location_type()
        resolved: dict[str, Self] = {}
        remaining = dict(to_create)

        for _attempt in range(cls._BULK_CREATE_MAX_ATTEMPTS):
            batch = list(remaining.values())
            try:
                with transaction.atomic():
                    # Bulk create parent Locations
                    parents = [
                        Location(
                            location_type=location_type,
                            location_value=loc.get_location_value(),
                        )
                        for loc in batch
                    ]
                    Location.objects.bulk_create(parents, batch_size=1000)
                    # Assign Location FKs to the subtypes, then bulk create them.
                    for loc, parent in zip(batch, parents, strict=True):
                        loc.location_id = parent.id
                        loc.location = parent
                    cls.objects.bulk_create(batch, batch_size=1000)
            except IntegrityError:
                # A concurrent writer committed one or more of these between our
                # existence check and this INSERT. Re-resolve those, carry over
                # their association data, and retry the rest. The savepoint
                # rollback already discarded this batch's parents, so nothing is
                # orphaned.
                remaining = cls._absorb_raced_rows(remaining, resolved)
                if not remaining:
                    return resolved
                continue
            # No collision: every remaining row was created in this batch.
            resolved.update(remaining)
            return resolved

        # Retries exhausted (persistent contention). Resolve whatever now exists
        # so callers still get saved instances; only a hash that is genuinely
        # still absent is a real failure.
        remaining = cls._absorb_raced_rows(remaining, resolved)
        if remaining:
            error_message = (
                f"Could not persist {cls.__name__} rows for identity_hashes: {sorted(remaining)}"
            )
            raise IntegrityError(error_message)
        return resolved

    @classmethod
    def _absorb_raced_rows(cls, remaining: dict[str, Self], resolved: dict[str, Self]) -> dict[str, Self]:
        """
        Move rows a concurrent writer already committed out of ``remaining`` and
        into ``resolved`` (carrying the input's association data onto the fetched
        instance), and return the hashes still needing creation.
        """
        now_existing = cls._existing_by_identity_hash(list(remaining))
        for identity_hash, saved in now_existing.items():
            source = remaining[identity_hash]
            if hasattr(source, "_association_data") and not hasattr(saved, "_association_data"):
                saved._association_data = source._association_data
        resolved.update(now_existing)
        return {h: loc for h, loc in remaining.items() if h not in now_existing}


class ReferenceDataMixin(Model):

    """Provides fields for relationship data relevant to a Location and Finding/Product reference."""

    class RelationshipType(TextChoices):
        OWNED_BY = "owned_by", _("is owned by")
        USED_BY = "used_by", _("is used by")

    relationship = CharField(
        max_length=16,
        null=False,
        blank=True,
        choices=RelationshipType.choices,
        default="",
        help_text=_("The relationship between two locations"),
    )
    relationship_data = JSONField(
        null=False,
        blank=True,
        default=dict,
        help_text=_("Any extra data about this relationship"),
    )

    class Meta:
        abstract = True


class LocationFindingReference(BaseModel, ReferenceDataMixin):

    """Manually managed One-2-Many field to represent the relationship of a finding and a location."""

    location = ForeignKey(Location, on_delete=CASCADE, related_name="findings")
    finding = ForeignKey(Finding, on_delete=CASCADE, related_name="locations")
    # The test that reported this location for the finding. A finding normally holds rows from its
    # own test only, but a row per (location, finding, test) lets several tests report the same
    # location on one finding, and a reimport of one test then changes only that test's rows.
    test = ForeignKey(
        "dojo.Test",
        on_delete=CASCADE,
        related_name="location_finding_references",
        help_text=_("The test that reported this location for the finding"),
    )
    auditor = ForeignKey(Dojo_User, editable=True, null=True, blank=True, on_delete=RESTRICT, help_text=_("The user who audited the location"))
    audit_time = DateTimeField(editable=False, null=True, blank=True, help_text=_("The time when the audit was performed"))
    status = CharField(
        verbose_name=_("Status"),
        choices=FindingLocationStatus.choices,
        max_length=16,
        null=False,
        blank=False,
        default=FindingLocationStatus.Active,
        editable=True,
        validators=[validate_not_empty],
        help_text=_("The status of the the given Location"),
    )

    # Read and written only by plugins; open source never sets them.
    archived_at = DateTimeField(null=True, blank=True, editable=False)
    archive_batch = UUIDField(null=True, blank=True, editable=False)

    # objects is declared first, so it is the default manager; see dojo.query_hooks.
    objects = HookedLocationFindingReferenceManager().from_queryset(LocationFindingReferenceQueryset)()
    unfiltered = LocationFindingReferenceManager().from_queryset(LocationFindingReferenceQueryset)()

    class Meta:
        verbose_name = "Locations - FindingReference"
        verbose_name_plural = "Locations - FindingReferences"
        constraints = [
            UniqueConstraint(
                fields=["location", "finding", "test"],
                name="unique_location_finding_and_test",
            ),
        ]
        indexes = [
            Index(fields=["archive_batch"], condition=Q(archive_batch__isnull=False), name="dojo_locfindref_archive_batch"),
            Index(fields=["location"]),
            Index(fields=["finding"]),
        ]

    def __str__(self) -> str:
        """Return the string representation of a LocationProductReference."""
        return f"{self.location} - Finding: {self.finding} ({self.status})"

    def save(self, *args, **kwargs) -> None:
        # A row created without an explicit test belongs to the finding's own test.
        if self.test_id is None and self.finding_id is not None:
            self.test_id = self.finding.test_id
        super().save(*args, **kwargs)

    def copy(self, finding) -> Self:
        copy = copy_model_util(self)
        copy.finding = finding
        copy.location = self.location
        copy.test_id = finding.test_id
        copy.save()
        # Re-home the shared location onto the copied finding's product. Without this a
        # finding copied/moved into a different product keeps a location that is only
        # associated with the source product. Mirrors associate_with_finding().
        copy.location.associate_with_product(finding.test.engagement.product)
        return copy

    def set_status(self, status: FindingLocationStatus, auditor: Dojo_User, audit_time: datetime) -> None:
        self.status = status
        self.auditor = auditor
        self.audit_time = audit_time
        self.save()


class LocationProductReference(BaseModel, ReferenceDataMixin):

    """Manually managed One-2-Many field to represent the relationship of a product and a location."""

    location = ForeignKey(Location, on_delete=CASCADE, related_name="products")
    product = ForeignKey(Product, on_delete=CASCADE, related_name="locations")
    status = CharField(
        verbose_name=_("Status"),
        choices=ProductLocationStatus.choices,
        max_length=16,
        null=False,
        blank=False,
        default=ProductLocationStatus.Mitigated,
        editable=True,
        validators=[validate_not_empty],
        help_text=_("The status of the the given Location"),
    )

    # Read and written only by plugins; open source never sets them.
    archived_at = DateTimeField(null=True, blank=True, editable=False)
    archive_batch = UUIDField(null=True, blank=True, editable=False)

    # objects is declared first, so it is the default manager; see dojo.query_hooks.
    objects = HookedLocationProductReferenceManager().from_queryset(LocationProductReferenceQueryset)()
    unfiltered = LocationProductReferenceManager().from_queryset(LocationProductReferenceQueryset)()

    class Meta:
        verbose_name = "Locations - ProductReference"
        verbose_name_plural = "Locations - ProductReferences"
        constraints = [
            UniqueConstraint(
                fields=["location", "product"],
                name="unique_location_and_product",
            ),
        ]
        indexes = [
            Index(fields=["location"]),
            Index(fields=["product"]),
        ]

    def __str__(self) -> str:
        """Return the string representation of a LocationProductReference."""
        return f"{self.location} - Product: {self.product} ({self.status})"


class EndpointMigrationState(Model):

    """
    Where the Endpoints to Locations migration (``manage.py migrate_endpoints_to_locations``) stands.

    A single row, written by that command when a pass starts, after every chunk it commits, and when the
    pass ends. The initializer reads it to skip an instance that is already migrated and to resume a pass
    that was interrupted (see ``dojo.location.endpoint_migration``). It goes with the Endpoint tables.
    """

    SINGLETON_ID = 1

    last_endpoint_id = BigIntegerField(
        null=True,
        blank=True,
        help_text=_("The last Endpoint id the latest pass migrated through. A resumed pass starts after it."),
    )
    started_at = DateTimeField(null=True, blank=True, help_text=_("When the latest pass started."))
    completed_at = DateTimeField(
        null=True,
        blank=True,
        help_text=_("When the latest pass reached the last Endpoint. Empty while a pass runs or after one stopped."),
    )
    failed_endpoints = PositiveIntegerField(
        default=0,
        help_text=_("Endpoints the passes since the last full pass could not migrate."),
    )

    class Meta:
        verbose_name = "Endpoint migration state"
        verbose_name_plural = "Endpoint migration state"

    def __str__(self) -> str:
        """Return the string representation of the migration state."""
        if self.completed_at is not None:
            return f"Completed through endpoint {self.last_endpoint_id} at {self.completed_at}"
        return f"In progress after endpoint {self.last_endpoint_id}"

    @classmethod
    def load(cls) -> EndpointMigrationState | None:
        """Return the state row, or None when no pass has ever started."""
        return cls.objects.filter(pk=cls.SINGLETON_ID).first()
