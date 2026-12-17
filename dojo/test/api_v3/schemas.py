"""
Test response + write schemas for API v3 (§4.5, §4.11, OS3b).

``TestSlim`` (plus ``TestTypeSlim`` / ``EnvironmentSlim``) is the canonical Test slim -- relocated
here from ``dojo/finding/api_v3`` (where OS1 first defined it for finding ``?expand=``); the finding
module now re-exports these copies so there is exactly one class per model (verified is-identity in
the tests -- see §12). ``TestDetail`` adds the documented heavier read fields (§4.5).
``test_type``/``engagement``/``asset``/``organization``/``environment``/``lead`` are expandable
relations (§4.6). Per D11 the Product/Product_Type models are exposed on the wire as
``asset``/``organization`` (ref keys + expand keys); the models/DB/module paths are not renamed (§12).

Write schemas mirror the v2 ``TestCreateSerializer`` (create) and ``TestSerializer`` (update): the
model requires ``engagement``, ``test_type``, ``target_start`` and ``target_end``. ``engagement`` is
``editable=False`` on the model, so it is writable **only on create** (mirrors v2 -- the update
serializer treats it as read-only). Relations are referenced by integer id (§4.11); server-managed /
``editable=False`` fields (``id``, ``created``, ``updated``, ``notes``, ``files``) are never
writable; unknown fields are rejected (``extra="forbid"``).
"""
from __future__ import annotations

from datetime import datetime  # noqa: TC003 -- runtime import: pydantic resolves the schema field types
from typing import ClassVar

from ninja import Schema

from dojo.api_v3.expand import ExpandRel
from dojo.api_v3.refs import Ref, to_ref
from dojo.engagement.api_v3.schemas import EngagementSlim
from dojo.models import Development_Environment, Test, Test_Type
from dojo.product.api_v3.schemas import AssetSlim
from dojo.product_type.api_v3.schemas import OrganizationSlim
from dojo.user.api_v3.schemas import UserRef, UserStub, to_user_ref


class TestTypeSlim(Schema):
    django_model: ClassVar = Test_Type
    SELECT_RELATED: ClassVar[tuple] = ()
    PREFETCH_RELATED: ClassVar[tuple] = ()
    EXPANDABLE: ClassVar[dict[str, ExpandRel]] = {}

    id: int
    name: str
    active: bool | None


class EnvironmentSlim(Schema):
    django_model: ClassVar = Development_Environment
    SELECT_RELATED: ClassVar[tuple] = ()
    PREFETCH_RELATED: ClassVar[tuple] = ()
    EXPANDABLE: ClassVar[dict[str, ExpandRel]] = {}

    id: int
    name: str


class TestSlim(Schema):
    django_model: ClassVar = Test
    SELECT_RELATED: ClassVar[tuple] = ("test_type", "engagement__product__prod_type", "environment", "lead")
    PREFETCH_RELATED: ClassVar[tuple] = ("tags",)
    EXPANDABLE: ClassVar[dict[str, ExpandRel]] = {}

    id: int
    name: str | None
    test_type: Ref
    engagement: Ref
    asset: Ref
    organization: Ref
    environment: Ref | None
    lead: UserRef | None
    target_start: datetime | None
    target_end: datetime | None
    percent_complete: int | None
    tags: list[str]
    created: datetime | None
    updated: datetime | None

    @staticmethod
    def resolve_name(obj) -> str | None:
        return obj.title

    @staticmethod
    def resolve_test_type(obj) -> dict | None:
        return to_ref(obj.test_type)

    @staticmethod
    def resolve_engagement(obj) -> dict | None:
        return to_ref(obj.engagement)

    @staticmethod
    def resolve_asset(obj) -> dict | None:
        return to_ref(obj.engagement.product)

    @staticmethod
    def resolve_organization(obj) -> dict | None:
        return to_ref(obj.engagement.product.prod_type)

    @staticmethod
    def resolve_environment(obj) -> dict | None:
        return to_ref(obj.environment)

    @staticmethod
    def resolve_lead(obj) -> dict | None:
        return to_user_ref(obj.lead)

    @staticmethod
    def resolve_tags(obj) -> list[str]:
        return [t.name for t in obj.tags.all()]


TestSlim.EXPANDABLE = {
    "test_type": ExpandRel(attr="test_type", path="test_type", schema=TestTypeSlim),
    "engagement": ExpandRel(attr="engagement", path="engagement", schema=EngagementSlim),
    "asset": ExpandRel(attr="engagement.product", path="engagement__product", schema=AssetSlim),
    "organization": ExpandRel(attr="engagement.product.prod_type", path="engagement__product__prod_type", schema=OrganizationSlim),
    "lead": ExpandRel(attr="lead", path="lead", schema=UserStub),
    "environment": ExpandRel(attr="environment", path="environment", schema=EnvironmentSlim),
}


class TestDetail(TestSlim):

    """
    Slim + the documented heavier read fields (§4.5). Retrieve returns detail; list returns slim.

    ``deduplication_algorithm`` / ``hash_code_fields`` expose the effective finding-matching policy
    for this test as **read-only, computed** fields (they surface which dedupe/reimport algorithm and
    hashcode fields matching uses, resolved from the per-scanner settings, without a user reading
    ``settings.dist.py``). They reuse the v2 helper verbatim -- the ``Test.deduplication_algorithm`` /
    ``Test.hash_code_fields`` model properties (``dojo/test/models.py``), the same lookup the v2
    ``TestSerializer`` reads -- so the lookup logic is never duplicated. They are computed from
    ``test_type`` (already ``select_related`` in ``TestSlim.SELECT_RELATED``) and ``scan_type`` (a
    concrete column), so no extra query is issued on a detail fetch. They are **not** on any write
    schema (``TestWrite``/``TestUpdate``/``TestReplace``, all ``extra="forbid"``), so any attempt to
    write them is rejected with a 400 -- a deliberate hardening over v2, which silently ignores writes
    to them (§12).

    ``DETAIL_FIELD_COLUMNS``: on a LIST, ``scan_type`` is deferred by default (Part B). When either
    computed field is requested via ``?fields=`` on a list, the kernel un-defers ``scan_type`` (the
    column the resolvers read) so the query count stays constant -- ``test_type`` is already joined by
    the slim base (§4.7 / §12 fields-opt-up).
    """

    DETAIL_FIELD_COLUMNS: ClassVar[dict[str, tuple[str, ...]]] = {
        "deduplication_algorithm": ("scan_type",),
        "hash_code_fields": ("scan_type",),
    }

    description: str | None
    scan_type: str | None
    version: str | None
    build_id: str | None
    commit_hash: str | None
    branch_tag: str | None
    deduplication_algorithm: str
    hash_code_fields: list[str] | None

    @staticmethod
    def resolve_deduplication_algorithm(obj) -> str:
        # Reuse the v2 model property (dojo/test/models.py) -- never duplicate the settings lookup.
        return obj.deduplication_algorithm

    @staticmethod
    def resolve_hash_code_fields(obj) -> list[str] | None:
        # Reuse the v2 model property (dojo/test/models.py) -- never duplicate the settings lookup.
        return obj.hash_code_fields


class TestWrite(Schema):

    """Create payload (POST). ``engagement``/``test_type``/``target_start``/``target_end`` required."""

    model_config = {"extra": "forbid"}

    engagement: int
    test_type: int
    target_start: datetime
    target_end: datetime
    title: str | None = None
    description: str | None = None
    scan_type: str | None = None
    lead: int | None = None
    percent_complete: int | None = None
    environment: int | None = None
    version: str | None = None
    build_id: str | None = None
    commit_hash: str | None = None
    branch_tag: str | None = None
    tags: list[str] | None = None


class TestUpdate(Schema):

    """
    Partial update payload (PATCH). ``engagement`` is not writable (editable=False, mirrors v2), and
    neither is ``scan_type``: reimport finds its target Test by an exact ``scan_type`` match, so it is
    set at create (``TestWrite``) and never changed after (mirrors v2's ``TestSerializer``).
    """

    model_config = {"extra": "forbid"}

    test_type: int | None = None
    target_start: datetime | None = None
    target_end: datetime | None = None
    title: str | None = None
    description: str | None = None
    lead: int | None = None
    percent_complete: int | None = None
    environment: int | None = None
    version: str | None = None
    build_id: str | None = None
    commit_hash: str | None = None
    branch_tag: str | None = None
    tags: list[str] | None = None


class TestReplace(Schema):

    """
    Full-replace payload (PUT). A dedicated Replace schema is required because ``TestWrite`` cannot
    serve full-replace semantics: ``engagement`` is ``editable=False`` on the model and therefore
    **not** writable on update (mirrors PATCH / v2's ``TestSerializer`` which treats it read-only),
    yet ``TestWrite`` requires it. So PUT, like PATCH, never reassigns the parent engagement (§12).
    ``scan_type`` is left out the same way (set at create only, see ``TestUpdate``), so a PUT that
    omits it keeps the stored value rather than clearing it.

    ``test_type``/``target_start``/``target_end`` stay required (create-shaped); the rest are
    optional and reset to ``None`` when omitted (all are nullable columns -- there is no non-null
    default field in the writable subset). Applied without ``exclude_unset`` by the route.
    """

    model_config = {"extra": "forbid"}

    test_type: int
    target_start: datetime
    target_end: datetime
    title: str | None = None
    description: str | None = None
    lead: int | None = None
    percent_complete: int | None = None
    environment: int | None = None
    version: str | None = None
    build_id: str | None = None
    commit_hash: str | None = None
    branch_tag: str | None = None
    tags: list[str] | None = None
