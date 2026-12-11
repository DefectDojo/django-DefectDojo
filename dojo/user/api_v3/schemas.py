"""
User (Dojo_User) response + write schemas for API v3 (§4.5, §4.11, OS3a).

``UserSlim`` is the canonical user slim (relocated here from ``dojo/finding/api_v3`` where OS1 first
defined it -- see §12; the finding module now re-exports this copy). Every field in §4.5's UserSlim
was verified against the model. ``UserDetail`` adds ``is_staff`` and ``date_joined`` so the
superuser/staff write rules operate over documented read fields.

Write schemas mirror the v2 ``UserSerializer``: ``username``/``email`` required on create,
``password`` write-only. The superuser/staff/self-delete/password-on-PATCH rules are enforced in
the route (ported from ``UserSerializer.validate()``). Server-managed fields (``id``,
``date_joined``, ``last_login``) are never writable; unknown fields are rejected (``extra="forbid"``).
``configuration_permissions`` is intentionally out of the alpha write surface (see §12).
"""
from __future__ import annotations

from datetime import datetime  # noqa: TC003 -- runtime import: pydantic resolves the schema field types
from typing import TYPE_CHECKING, ClassVar

from crum import get_current_user
from ninja import Schema
from pydantic import model_serializer

from dojo.api_v3.refs import Ref, to_ref
from dojo.models import Dojo_User
from dojo.request_cache import cache_for_request_or_task

if TYPE_CHECKING:
    from collections.abc import Callable, Container

    from dojo.api_v3.expand import ExpandRel


class _EveryId:

    """The visible-user set of a superuser: every id is in it, without reading them all."""

    def __contains__(self, _item: object) -> bool:
        return True


@cache_for_request_or_task
def visible_user_ids() -> Container[int]:
    """
    Ids of the users the caller may see, computed once per request.

    The same policy v2's ``?prefetch=`` applies to ``Dojo_User`` (``get_authorized_queryset``, deny by
    default), plus the caller. A row the caller can read does not make the users on it (its reporter,
    lead, mitigator) visible: a user outside this set is rendered by id only (``to_user_ref``,
    ``hidden_user_ref``).
    """
    from dojo.api_v2.prefetch import registrations  # noqa: F401, PLC0415 -- side-effect import: registers the v2 policies
    from dojo.api_v2.prefetch.authorized_querysets import get_authorized_queryset  # noqa: PLC0415

    user = get_current_user()
    if user is None or not user.is_authenticated:
        return frozenset()
    if user.is_superuser:
        return _EveryId()
    queryset = get_authorized_queryset(Dojo_User, user)
    ids = set() if queryset is None else set(queryset.values_list("id", flat=True))
    ids.add(user.pk)
    return frozenset(ids)


def hidden_user_ref(user: Dojo_User) -> dict:
    """A user the caller may not see: the id the row already carries, and nothing that names them."""
    return {"id": user.pk}


def to_user_ref(user: Dojo_User | None) -> dict | None:
    """The ref of a user relation: ``{id, name}`` (name is the username), or ``{id}`` for a user the caller may not see."""
    if user is None:
        return None
    if user.pk not in visible_user_ids():
        return hidden_user_ref(user)
    return to_ref(user)


class UserRef(Ref):

    """
    A user relation's ref: ``{id, name}``, where ``name`` is left out for a user the caller may not see.

    A ``Ref`` subclass, so the CSV export still splits it into ``<key>_id`` / ``<key>_name`` (an empty name
    for a withheld user).
    """

    name: str | None = None

    @model_serializer(mode="wrap")
    def _omit_withheld_name(self, handler):
        data = handler(self)
        if self.name is None:
            data.pop("name", None)
        return data


class UserStub(Schema):

    """
    ``?expand=`` target for a user relation (``reporter``, ``lead``). Same fields as v2's ``UserStubSerializer``.

    A user the caller may not see (``visible_user_ids``) expands to ``{id}`` only (``HIDDEN_REF``).
    """

    django_model: ClassVar = Dojo_User
    SELECT_RELATED: ClassVar[tuple] = ()
    PREFETCH_RELATED: ClassVar[tuple] = ()
    EXPANDABLE: ClassVar[dict[str, ExpandRel]] = {}
    AUTHORIZED_IDS: ClassVar[Callable[[], Container[int]]] = staticmethod(visible_user_ids)
    HIDDEN_REF: ClassVar[Callable[[Dojo_User], dict]] = staticmethod(hidden_user_ref)

    id: int
    username: str
    first_name: str
    last_name: str


class UserSlim(UserStub):
    email: str
    is_active: bool
    is_superuser: bool
    last_login: datetime | None


class UserDetail(UserSlim):

    """Slim + documented heavier read fields (§4.5)."""

    is_staff: bool
    date_joined: datetime | None


class UserWrite(Schema):

    """Create payload (POST). ``username``/``email`` required, mirroring the v2 serializer (§6 OS3)."""

    model_config = {"extra": "forbid"}

    username: str
    email: str
    first_name: str = ""
    last_name: str = ""
    is_active: bool = True
    is_staff: bool = False
    is_superuser: bool = False
    password: str | None = None


class UserUpdate(Schema):

    """Partial update payload (PATCH). Every field optional; ``password`` is rejected here (§12)."""

    model_config = {"extra": "forbid"}

    username: str | None = None
    email: str | None = None
    first_name: str | None = None
    last_name: str | None = None
    is_active: bool | None = None
    is_staff: bool | None = None
    is_superuser: bool | None = None
    password: str | None = None
