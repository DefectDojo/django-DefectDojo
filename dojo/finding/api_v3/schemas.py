"""
Finding response + write schemas for API v3 (§4.5, §4.11).

``FindingSlim`` (list) and ``FindingDetail`` (retrieve). Every schema is a named, importable,
subclassable ninja Schema (I4) and declares (as ``ClassVar`` so pydantic does not treat them as
fields):

- ``django_model``    -- the mapped model (used by the expand cycle guard),
- ``SELECT_RELATED`` / ``PREFETCH_RELATED`` -- the relation paths its resolvers read, so the
  expand planner can keep the query count constant,
- ``EXPANDABLE``      -- its expandable relations (§4.6).

The parent slims (``EngagementSlim``/``TestSlim``/``TestTypeSlim``/``EnvironmentSlim``/``AssetSlim``
/``OrganizationSlim``/``UserSlim``) live in their own resource modules; this module **re-exports**
them (OS3a relocated product/product_type/user; OS3b relocated engagement/test) so there is exactly
one canonical class per model shared by the resource endpoints and the finding ``?expand=`` targets
(I4). Per D11 the Product/Product_Type models are exposed on the wire as ``asset``/``organization``
(the ref keys ``finding.asset``/``finding.organization`` and expand keys below). See §12.

Write schemas (``FindingWrite`` create, ``FindingUpdate`` PATCH) are the editable subset of the
detail fields; required-vs-optional mirrors the v2 ``FindingCreateSerializer`` / ``FindingSerializer``.
Relations are referenced by integer id (§4.11); ``test`` is writable only on create
(``editable=False`` on the model, mirrors v2). Server-managed fields are never writable and unknown
fields are rejected (``extra="forbid"``). All side-effect / status-invariant validation lives in the
service (``dojo/finding/services.py``, D7); the schemas do field typing + strictness only.
"""
from __future__ import annotations

import datetime  # noqa: TC003 -- runtime import: pydantic resolves the schema field types
from typing import ClassVar

from ninja import Schema

from dojo.api_v3.expand import ExpandRel
from dojo.api_v3.refs import Ref, to_location_ref, to_ref

# Canonical parent slims live in their own resource modules; re-exported here so the finding
# expand targets (below) and the resource endpoints serialize through the same schema (I4, §12).
from dojo.engagement.api_v3.schemas import EngagementSlim
from dojo.finding.cwe import cwe_number
from dojo.models import Finding
from dojo.product.api_v3.schemas import AssetSlim
from dojo.product_type.api_v3.schemas import OrganizationSlim
from dojo.test.api_v3.schemas import EnvironmentSlim, TestSlim, TestTypeSlim
from dojo.user.api_v3.schemas import UserRef, UserSlim, UserStub, to_user_ref
from dojo.vulnerability.queries import finding_vulnerability_id_strings, vulnerability_id_prefetch

__all__ = [
    "AssetSlim",
    "EngagementSlim",
    "EnvironmentSlim",
    "FindingDetail",
    "FindingReplace",
    "FindingSlim",
    "FindingUpdate",
    "FindingWrite",
    "OrganizationSlim",
    "TestSlim",
    "TestTypeSlim",
    "UserSlim",
]


class FindingSlim(Schema):
    django_model: ClassVar = Finding
    # Base relation paths the finding resolvers read; applied by the route regardless of expand.
    SELECT_RELATED: ClassVar[tuple] = ("test__test_type", "test__engagement__product__prod_type", "reporter")
    # ``vulnerability_id_prefetch()`` is a ``Prefetch`` over the entity store (the reference rows
    # select_related their Vulnerability, keeping this one batched query). Safe here because
    # findings are never an expand *target* (expand.py composes PREFETCH_RELATED entries of the
    # target schema as strings); if that changes, the entry must become string-composable.
    PREFETCH_RELATED: ClassVar[tuple] = ("tags", vulnerability_id_prefetch(), "finding_cwe_set")
    EXPANDABLE: ClassVar[dict[str, ExpandRel]] = {}

    id: int
    title: str
    severity: str
    active: bool
    verified: bool
    false_p: bool
    duplicate: bool
    risk_accepted: bool
    out_of_scope: bool
    is_mitigated: bool
    date: datetime.date | None
    cwe: int | None
    cwes: list[int]
    vulnerability_ids: list[str]
    test: Ref
    engagement: Ref
    asset: Ref
    organization: Ref
    reporter: UserRef | None
    locations_count: int
    tags: list[str]
    created: datetime.datetime | None
    updated: datetime.datetime | None

    @staticmethod
    def resolve_test(obj) -> dict | None:
        return to_ref(obj.test)

    @staticmethod
    def resolve_engagement(obj) -> dict | None:
        return to_ref(obj.test.engagement)

    @staticmethod
    def resolve_asset(obj) -> dict | None:
        return to_ref(obj.test.engagement.product)

    @staticmethod
    def resolve_organization(obj) -> dict | None:
        return to_ref(obj.test.engagement.product.prod_type)

    @staticmethod
    def resolve_reporter(obj) -> dict | None:
        return to_user_ref(obj.reporter)

    @staticmethod
    def resolve_locations_count(obj) -> int:
        return getattr(obj, "locations_count", 0) or 0

    @staticmethod
    def resolve_tags(obj) -> list[str]:
        return [t.name for t in obj.tags.all()]

    @staticmethod
    def resolve_vulnerability_ids(obj) -> list[str]:
        # Flat strings in storage order (first = the id mirrored into ``cve``); symmetric with what
        # ``FindingWrite`` accepts, NOT v2's object list. Reads the entity/reference store through
        # the same seam as v2, honoring the prefetched ``vulnerability_references`` -- no per-row query.
        return finding_vulnerability_id_strings(obj)

    @staticmethod
    def resolve_cwes(obj) -> list[int]:
        # ``Finding_CWE`` rows store canonical ``CWE-<n>`` strings and ``save_cwes`` persists the
        # primary ``Finding.cwe`` as a row too, so the primary is already in the set. Expose the
        # numeric part (``cwe_number`` parses ``CWE-<n>`` -> n) for consistency with the scalar
        # ``cwe: int``. Reads the prefetched ``finding_cwe_set`` reverse relation -- no per-row query.
        return [n for n in (cwe_number(row.cwe) for row in obj.finding_cwe_set.all()) if n is not None]


def _finding_location_edges(finding) -> list[dict]:
    """
    ``expand=locations`` special renderer (§4.6): swap the cheap ``locations_count`` for the edge
    rows ``[{location: {id, name, type}, status, audit_time, auditor: {id, name}|null}]``.
    ``finding.locations`` is the ``LocationFindingReference`` reverse manager (edge carries
    ``status``/``audit_time``/``auditor``); the ``locations__location`` and ``locations__auditor``
    prefetches declared on the ExpandRel keep the query count constant. The ``auditor`` ref was
    deferred from OS2 and added in OS4 to match the ``/findings/{id}/locations`` sub-resource (§12).
    """
    return [
        {
            "location": to_location_ref(ref.location),
            "status": ref.status,
            "audit_time": ref.audit_time,
            "auditor": to_ref(ref.auditor),
        }
        for ref in finding.locations.all()
    ]


FindingSlim.EXPANDABLE = {
    "test": ExpandRel(attr="test", path="test", schema=TestSlim),
    "reporter": ExpandRel(attr="reporter", path="reporter", schema=UserStub),
    "engagement": ExpandRel(attr="test.engagement", path="test__engagement", schema=EngagementSlim),
    "asset": ExpandRel(attr="test.engagement.product", path="test__engagement__product", schema=AssetSlim),
    "organization": ExpandRel(
        attr="test.engagement.product.prod_type",
        path="test__engagement__product__prod_type",
        schema=OrganizationSlim,
    ),
    "locations": ExpandRel(
        attr="locations",
        path="locations",
        to_many=True,
        special=_finding_location_edges,
        prefetch_paths=("locations__location", "locations__auditor"),
        replaces="locations_count",
    ),
}


class FindingDetail(FindingSlim):

    """Slim + the documented heavier fields (§4.5). List returns slim; retrieve returns detail."""

    # Fixed join for the ``mitigated_by`` ref when a LIST ``?fields=`` opts up into it (§4.7 Part A):
    # the kernel adds this select_related only when ``mitigated_by`` is requested, so the ref renders
    # from the join with no per-row query. (GET /{id} loads it lazily; a single object query is fine.)
    DETAIL_SELECT_RELATED: ClassVar[dict[str, tuple[str, ...]]] = {"mitigated_by": ("mitigated_by",)}

    description: str | None
    mitigation: str | None
    impact: str | None
    steps_to_reproduce: str | None
    severity_justification: str | None
    references: str | None
    file_path: str | None
    line: int | None
    mitigated: datetime.datetime | None
    mitigated_by: UserRef | None

    @staticmethod
    def resolve_mitigated_by(obj) -> dict | None:
        return to_user_ref(obj.mitigated_by)


# --- Write schemas (§4.11, §6 OS3 write-schema rule) ------------------------------------------

class FindingWrite(Schema):

    """
    Create payload (POST /findings). ``test``/``title``/``severity``/``description``/``active``/
    ``verified`` required (mirrors ``FindingCreateSerializer``: ``active``/``verified`` carry
    ``extra_kwargs required=True``). ``vulnerability_ids`` is a flat ``list[str]`` (§4.11); the
    service persists them and mirrors the first into the ``cve`` field. ``cwes`` is a flat
    ``list[int]`` (plain CWE numbers, e.g. ``79``), symmetric with ``FindingSlim.cwes`` and parallel
    to ``vulnerability_ids``: an explicit scalar ``cwe`` wins as the primary when both are supplied;
    when only ``cwes`` is supplied its first entry is mirrored into ``cwe`` (§12). ``found_by``
    references ``Test_Type`` ids; ``reporter``/``mitigated_by`` reference user ids.
    """

    model_config = {"extra": "forbid"}

    test: int
    title: str
    severity: str
    description: str
    active: bool
    verified: bool
    date: datetime.date | None = None
    cwe: int | None = None
    false_p: bool | None = None
    duplicate: bool | None = None
    out_of_scope: bool | None = None
    risk_accepted: bool | None = None
    is_mitigated: bool | None = None
    mitigation: str | None = None
    impact: str | None = None
    steps_to_reproduce: str | None = None
    severity_justification: str | None = None
    references: str | None = None
    file_path: str | None = None
    line: int | None = None
    mitigated: datetime.datetime | None = None
    mitigated_by: int | None = None
    reporter: int | None = None
    found_by: list[int] | None = None
    vulnerability_ids: list[str] | None = None
    cwes: list[int] | None = None
    tags: list[str] | None = None
    push_to_jira: bool = False


class FindingUpdate(Schema):

    """Partial update payload (PATCH). ``test`` is not writable (editable=False, mirrors v2)."""

    model_config = {"extra": "forbid"}

    title: str | None = None
    severity: str | None = None
    description: str | None = None
    active: bool | None = None
    verified: bool | None = None
    date: datetime.date | None = None
    cwe: int | None = None
    false_p: bool | None = None
    duplicate: bool | None = None
    out_of_scope: bool | None = None
    risk_accepted: bool | None = None
    is_mitigated: bool | None = None
    mitigation: str | None = None
    impact: str | None = None
    steps_to_reproduce: str | None = None
    severity_justification: str | None = None
    references: str | None = None
    file_path: str | None = None
    line: int | None = None
    mitigated: datetime.datetime | None = None
    mitigated_by: int | None = None
    reporter: int | None = None
    found_by: list[int] | None = None
    vulnerability_ids: list[str] | None = None
    cwes: list[int] | None = None
    tags: list[str] | None = None
    push_to_jira: bool = False


class FindingReplace(Schema):

    """
    Full-replace payload (PUT). A dedicated Replace schema is required because ``FindingWrite``
    cannot serve full-replace semantics (§12):

    - ``test`` is dropped -- it is ``editable=False`` on the model and not writable on update
      (mirrors PATCH / v2's ``FindingSerializer`` which treats it read-only); so PUT, like PATCH,
      never reassigns the parent test.
    - the non-null status booleans default to their **model defaults** (not ``None``): a full
      replace applies ``payload.dict()`` without ``exclude_unset``, so an omitted optional is reset
      to the schema default -- and ``false_p``/``duplicate``/``out_of_scope``/``risk_accepted``/
      ``is_mitigated`` are ``NOT NULL`` columns, so resetting them to ``None`` (``FindingWrite``'s
      create-appropriate default, which the create path drops) would violate the constraint.
      ``active``/``verified`` stay required (create-shaped).

    Required, strict (``extra="forbid"``) and applied without ``exclude_unset`` by the route so
    omitted optionals reset to the defaults below. All side-effect/status-invariant validation still
    lives in the service (``dojo/finding/services.py`` ``update_finding``, D7/I6).

    ``vulnerability_ids``/``cwes`` default to ``None`` and the service treats ``None`` as "not
    supplied" (rows left untouched) -- so on a PUT that omits them the reset-to-``None`` is a no-op,
    NOT a reset to empty. This is the documented no-reset-on-omit deviation for the identity-row
    fields, symmetric with ``reporter`` (§12); an explicit ``cwes: []`` clears the extra rows.
    """

    model_config = {"extra": "forbid"}

    title: str
    severity: str
    description: str
    active: bool
    verified: bool
    date: datetime.date | None = None
    cwe: int | None = None
    false_p: bool = False
    duplicate: bool = False
    out_of_scope: bool = False
    risk_accepted: bool = False
    is_mitigated: bool = False
    mitigation: str | None = None
    impact: str | None = None
    steps_to_reproduce: str | None = None
    severity_justification: str | None = None
    references: str | None = None
    file_path: str | None = None
    line: int | None = None
    mitigated: datetime.datetime | None = None
    mitigated_by: int | None = None
    reporter: int | None = None
    found_by: list[int] | None = None
    vulnerability_ids: list[str] | None = None
    cwes: list[int] | None = None
    tags: list[str] | None = None
    push_to_jira: bool = False
