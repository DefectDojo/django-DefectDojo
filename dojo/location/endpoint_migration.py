"""
Moving an instance's Endpoints to Locations: the progress record, the upgrade step and the notice.

Locations is always on, so every instance has to carry its Endpoint history over to Locations.
``manage.py migrate_endpoints_to_locations`` does the work, from the command line, from the Migrate
Endpoints page, or from the initializer, and records how far it got in ``EndpointMigrationState``
through the ``record_*`` functions below.

The initializer (``complete_initialization``) calls :func:`migrate_endpoints_on_upgrade` after
``migrate``. It reads that record to decide what to do:

- no Endpoints, or a finished pass with no Endpoint created after it: nothing (two small queries);
- a pass that stopped part way (the process was killed, or it was cancelled): resume after its last
  committed chunk;
- a finished pass with Endpoints created after it (an old release still writing during the upgrade):
  migrate only those;
- no record yet: one full pass. The pass converges, so it is safe on an instance someone already
  migrated by hand.

It never stops DefectDojo from starting: a failure is logged and reported, and the next start
resumes. Superusers see a notice linking to the Migrate Endpoints page while Endpoints remain
unmigrated (:func:`endpoints_pending_migration`).
"""

import logging

from django.conf import settings
from django.core.management import call_command
from django.db.models import F
from django.utils import timezone

logger = logging.getLogger(__name__)

# What migrate_endpoints_on_upgrade reports.
NOTHING_TO_DO = "nothing_to_do"
COMPLETED = "completed"
STOPPED = "stopped"
FAILED = "failed"

# Single-slot registry, as in dojo.location.feature: a plugin that tracks the migration its own way
# replaces the check behind the notice with register_endpoint_migration_pending(..., override=True).
_PENDING_CHECK: dict[str, object] = {"fn": None}


def _state_model():
    # Imported late: this module is imported by the management command and the context processors,
    # and dojo.location.models pulls in the whole model layer.
    from dojo.location.models import EndpointMigrationState  # noqa: PLC0415

    return EndpointMigrationState


def _endpoint_model():
    from dojo.endpoint.models import Endpoint  # noqa: PLC0415

    return Endpoint


# -- The progress record, written by migrate_endpoints_to_locations -----------------------------


def record_pass_started(start_after_id: int | None) -> None:
    """A pass starts: after ``start_after_id``, or from the first Endpoint when it is None."""
    state = _state_model()
    fields = ["started_at", "completed_at", "last_endpoint_id"]
    if start_after_id is None:
        # A full pass revisits every Endpoint, the ones that failed before included.
        fields.append("failed_endpoints")
    # One upsert, so the pass costs the same queries whether or not the row exists yet.
    state.objects.bulk_create(
        [state(pk=state.SINGLETON_ID, started_at=timezone.now(), completed_at=None, last_endpoint_id=start_after_id)],
        update_conflicts=True,
        unique_fields=["id"],
        update_fields=fields,
    )


def record_checkpoint(last_endpoint_id: int) -> None:
    """Every Endpoint up to ``last_endpoint_id`` is committed, so a stopped pass resumes after it."""
    state = _state_model()
    state.objects.filter(pk=state.SINGLETON_ID).update(last_endpoint_id=last_endpoint_id)


def record_pass_finished(*, failed: int, stopped: bool) -> None:
    """A pass ended: at the last Endpoint, or early (``stopped``) when it was cancelled."""
    state = _state_model()
    updates = {"failed_endpoints": F("failed_endpoints") + failed}
    if not stopped:
        updates["completed_at"] = timezone.now()
    state.objects.filter(pk=state.SINGLETON_ID).update(**updates)


# -- What is left ----------------------------------------------------------------------------------


def _resume_point(state) -> tuple[bool, int | None]:
    """Whether a pass is needed, and the Endpoint id it starts after (None: from the first)."""
    endpoint = _endpoint_model()
    if state is None:
        return endpoint.objects.exists(), None
    if state.completed_at is None:
        return True, state.last_endpoint_id
    after = state.last_endpoint_id or 0
    return endpoint.objects.filter(id__gt=after).exists(), state.last_endpoint_id


def register_endpoint_migration_pending(func, *, override=False):
    """
    Register the callable that says whether Endpoints are left to migrate, for the notice.

    A default never replaces an entry that is already there; a plugin that tracks the migration
    itself passes ``override=True``.
    """
    if _PENDING_CHECK["fn"] is not None and not override:
        return
    _PENDING_CHECK["fn"] = func


def _default_pending() -> bool:
    state = _state_model().load()
    if state is not None and state.failed_endpoints:
        return True
    return _resume_point(state)[0]


def endpoints_pending_migration() -> bool:
    """Whether some Endpoints are not migrated to Locations yet. Never raises: False on an error."""
    check = _PENDING_CHECK["fn"] or _default_pending
    try:
        return bool(check())
    except Exception as exc:
        # Before migrate has created the table, for one. A notice is not worth failing a page for.
        logger.debug("endpoints_pending_migration: check failed (%s)", type(exc).__name__)
        return False


# -- The initializer's steps -----------------------------------------------------------------------


def warn_if_locations_setting_ignored(stderr) -> bool:
    """Write one warning when the deployment still sets ``DD_V3_FEATURE_LOCATIONS=False``."""
    if not getattr(settings, "V3_FEATURE_LOCATIONS_IGNORED_OFF", False):
        return False
    stderr.write(
        "WARNING: DD_V3_FEATURE_LOCATIONS=False is ignored. Locations is always on, because Endpoints are "
        "retired, and the Endpoints are migrated to Locations when DefectDojo initializes (manage.py "
        "migrate_endpoints_to_locations does the same by hand). Remove DD_V3_FEATURE_LOCATIONS from the "
        "deployment's settings.",
    )
    return True


def migrate_endpoints_on_upgrade(stdout) -> str:
    """
    Migrate the Endpoints this instance has not migrated yet. Never raises.

    ``stdout`` receives the command's progress and the outcome. Returns one of ``NOTHING_TO_DO``,
    ``COMPLETED``, ``STOPPED`` or ``FAILED``.
    """
    try:
        state = _state_model().load()
        needed, start_after = _resume_point(state)
        if not needed:
            stdout.write("Endpoints to Locations: every Endpoint is already migrated.")
            return NOTHING_TO_DO
        resume = "" if start_after is None else f", resuming after Endpoint id {start_after}"
        stdout.write(f"Migrating Endpoints to Locations{resume}")
        call_command("migrate_endpoints_to_locations", start_after_id=start_after, stdout=stdout)
        state = _state_model().load()
    except Exception as exc:
        logger.exception("The Endpoints to Locations migration failed")
        stdout.write(
            f"ERROR: the Endpoints to Locations migration failed: {exc}. DefectDojo starts anyway, and the next "
            "start resumes it. To run it now: manage.py migrate_endpoints_to_locations, or Endpoints > "
            "Migrate Endpoints as a superuser.",
        )
        return FAILED
    if state is None or state.completed_at is None:
        stdout.write(
            "ERROR: the Endpoints to Locations migration stopped before the last Endpoint. DefectDojo starts "
            "anyway, and the next start resumes it.",
        )
        return STOPPED
    if state.failed_endpoints:
        stdout.write(
            f"WARNING: {state.failed_endpoints} Endpoint(s) could not be migrated to Locations; the log above "
            "names them. Fix them, then run the migration again from Endpoints > Migrate Endpoints as a "
            "superuser (manage.py migrate_endpoints_to_locations).",
        )
    return COMPLETED
