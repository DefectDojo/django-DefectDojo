"""
Behaviour settings an instance keeps in its System Settings instead of the environment.

Each name in ``SETTING_FIELDS`` is a Django setting (filled from a ``DD_*`` environment
variable) with a nullable twin on ``System_Settings``. A field starts empty. The first read of an
empty field takes the deployment's value from the environment and writes it into the field (every
field still empty is written in the same statement); from then on only the stored value is read, and
the environment is not consulted again. Emptying a field (saving null) makes the next read take the
environment's value again.

Read these settings through :func:`get_setting` (or ``dojo.utils.get_setting``, which calls it),
never as ``settings.NAME``: the System Settings row is per database, so a deployment that serves
several databases gets each one's own value.
"""

from __future__ import annotations

import logging
import threading
from contextlib import contextmanager
from functools import wraps
from typing import TYPE_CHECKING

from django.conf import settings
from django.core.exceptions import ValidationError
from django.core.signals import setting_changed
from django.dispatch import receiver
from django.http import Http404
from django.utils.translation import gettext as translate

if TYPE_CHECKING:
    from collections.abc import Callable

logger = logging.getLogger(__name__)

# Django setting -> System_Settings field. None in the field means "not taken from the environment yet".
SETTING_FIELDS = {
    "EDITABLE_MITIGATED_DATA": "editable_mitigated_data",
    "DISABLE_FINDING_MERGE": "disable_finding_merge",
    "TRACK_IMPORT_HISTORY": "track_import_history",
    "DELETE_PREVIEW": "delete_preview",
    "DUPLICATE_CLUSTER_CASCADE_DELETE": "duplicate_cluster_cascade_delete",
    "USE_FIRST_SEEN": "use_first_seen",
    "USE_QUALYS_LEGACY_SEVERITY_PARSING": "qualys_legacy_severity_parsing",
    "QUALYS_WAS_UNIQUE_ID": "qualys_was_unique_id",
    "QUALYS_WAS_WEAKNESS_IS_VULN": "qualys_was_weakness_is_vuln",
    "JIRA_WEBHOOK_ALLOW_FINDING_GROUP_REOPEN": "jira_webhook_allow_finding_group_reopen",
    "ALERT_REFRESH": "alert_refresh",
    "DISABLE_ALERT_COUNTER": "disable_alert_counter",
    "MAX_ALERTS_PER_USER": "max_alerts_per_user",
    "NOTIFICATION_SCAN_ADDED_MAX_FINDINGS": "notification_scan_added_max_findings",
    "NOTIFICATIONS_SYSTEM_LEVEL_TRUMP": "notifications_system_level_trump",
    "SLA_NOTIFY_PRE_BREACH": "sla_notify_pre_breach",
    "SLA_NOTIFY_POST_BREACH": "sla_notify_post_breach",
    "API_TOKENS_ENABLED": "api_tokens_enabled",
    "API_TOKEN_AUTH_ENDPOINT_ENABLED": "api_token_auth_endpoint_enabled",
    "API_TOKEN_DEFAULT_EXPIRY_DAYS": "api_token_default_expiry_days",
    "AUDITLOG_FLUSH_RETENTION_PERIOD": "auditlog_flush_retention_period",
    "JIRA_SSL_VERIFY": "jira_ssl_verify",
    "JIRA_CONNECT_TIMEOUT": "jira_connect_timeout",
    "JIRA_READ_TIMEOUT": "jira_read_timeout",
    "JIRA_MAX_RETRIES": "jira_max_retries",
    "JIRA_DESCRIPTION_MAX_LENGTH": "jira_description_max_length",
}

# Settings kept only in a System_Settings field: the field is the only source, and no Django setting
# is read (FEATURE_FINDING_GROUPS seeded enable_finding_groups; TEAM_NAME is the default team_name
# shows when the field is blank). A parser option that never had an environment variable goes here too.
FIELD_ONLY = {
    "FEATURE_FINDING_GROUPS": "enable_finding_groups",
    "TRIVY_OPERATOR_STRIP_REPLICASET_HASH": "trivy_operator_strip_replicaset_hash",
}

#: What a resolver returns for a name it does not hold a value for.
NOT_RESOLVED = object()

# Resolvers an installed app registers (register_setting_resolver) for settings it keeps somewhere
# other than System Settings, for example a value an operator stores for each database. Consulted,
# in registration order, for every name outside SETTING_FIELDS and FIELD_ONLY.
_resolvers: list[Callable[[str], object]] = []


def _system_settings():
    from dojo.models import System_Settings  # noqa: PLC0415 circular import

    return System_Settings.objects.get()


def register_setting_resolver(resolver: Callable[[str], object]) -> None:
    """
    Let an installed app answer :func:`get_setting` for names it holds a value for.

    ``resolver(name)`` returns the value, or :data:`NOT_RESOLVED` to leave the name to the next
    resolver and finally to the Django setting. Registering the same resolver twice is a no-op.
    """
    if resolver not in _resolvers:
        _resolvers.append(resolver)


def unregister_setting_resolver(resolver: Callable[[str], object]) -> None:
    if resolver in _resolvers:
        _resolvers.remove(resolver)


# A batch that reads the same setting once per row (a bulk save firing each row's signals) pins them:
# inside pinned_settings() each name is resolved once, on first use, and reused until the block ends.
_pinned = threading.local()


@contextmanager
def pinned_settings():
    """
    Resolve each behaviour setting at most once for the enclosed batch.

    The per-request settings cache is reset at every task boundary, and a task run inline (an eager
    Celery task inside a bulk save) would otherwise make every row re-read System Settings. A batch runs
    for one instance (one tenant), so one value per name is right for all of its rows. Nested blocks share
    the outer block's values.
    """
    outer = getattr(_pinned, "values", None)
    _pinned.values = {} if outer is None else outer
    try:
        yield
    finally:
        _pinned.values = outer


def get_setting(name: str):
    """Return the instance's value for ``name``: its System Settings field, taken from the setting once."""
    values = getattr(_pinned, "values", None)
    if values is None:
        return _resolve(name)
    if name not in values:
        values[name] = _resolve(name)
    return values[name]


# The value a reader used when a deployment's settings module does not define the name at all, kept from
# the getattr(settings, NAME, default) each reader used before it read through get_setting.
SETTING_DEFAULTS = {
    "AUDITLOG_FLUSH_RETENTION_PERIOD": -1,
    "API_TOKEN_DEFAULT_EXPIRY_DAYS": 0,
    "JIRA_MAX_RETRIES": 3,
    "JIRA_DESCRIPTION_MAX_LENGTH": 32767,
    "QUALYS_WAS_UNIQUE_ID": False,
    "QUALYS_WAS_WEAKNESS_IS_VULN": False,
}


def _deployment_value(name: str):
    if name in SETTING_DEFAULTS:
        return getattr(settings, name, SETTING_DEFAULTS[name])
    return getattr(settings, name)


# Fields outside SETTING_FIELDS that are taken from the environment the same way, by the setting they
# start from (each one has its own reader).
SEEDED_FIELDS = {"jira_extra_issue_types": "JIRA_EXTRA_ISSUE_TYPES"}


def _environment_values(row) -> dict:
    """The deployment's value for every seeded field still empty on ``row``."""
    values = {field: _deployment_value(name) for name, field in SETTING_FIELDS.items() if getattr(row, field, None) is None}
    for field, name in SEEDED_FIELDS.items():
        if getattr(row, field, None) is None:
            values[field] = getattr(settings, name, "")
    return values


def seed_from_environment(row) -> dict:
    """
    Write the environment's value into every seeded field still empty on this instance, and return them.

    One UPDATE for all of them, and each column is written only while it is still empty (COALESCE), so a
    value saved meanwhile, or a concurrent first read, is never overwritten. ``row`` is updated in place.
    A database that refuses the write (read-only) still gets the environment's values for this read.
    """
    from django.db import DatabaseError, transaction  # noqa: PLC0415
    from django.db.models import F, Value  # noqa: PLC0415
    from django.db.models.functions import Coalesce  # noqa: PLC0415

    from dojo.caching import invalidate_dojo_settings_cache  # noqa: PLC0415 circular import
    from dojo.models import System_Settings  # noqa: PLC0415 circular import

    values = _environment_values(row)
    # An unsaved row, or a stand-in object with no row behind it, has nowhere to store them.
    if not values or getattr(row, "pk", None) is None:
        return values
    updates = {}
    for field, value in values.items():
        model_field = System_Settings._meta.get_field(field)
        updates[field] = Coalesce(F(field), Value(value, output_field=model_field), output_field=model_field)
    try:
        with transaction.atomic():
            System_Settings.objects.filter(pk=row.pk).update(**updates)
    except DatabaseError:
        logger.warning("System Settings: could not store the environment's values; using them unstored")
        return values
    from dojo.middleware import SYSTEM_SETTINGS_CACHE_KEY  # noqa: PLC0415 circular import

    invalidate_dojo_settings_cache(SYSTEM_SETTINGS_CACHE_KEY)
    for field, value in values.items():
        setattr(row, field, value)
    return values


def _resolve(name: str):
    field = FIELD_ONLY.get(name)
    if field is not None:
        return getattr(_system_settings(), field)
    field = SETTING_FIELDS.get(name)
    if field is None:
        for resolver in _resolvers:
            value = resolver(name)
            if value is not NOT_RESOLVED:
                return value
        return getattr(settings, name)
    row = _system_settings()
    value = getattr(row, field, None)
    if value is None:
        return seed_from_environment(row)[field]
    return value


def _field_for(setting: str) -> str | None:
    field = SETTING_FIELDS.get(setting)
    if field is not None:
        return field
    return next((field for field, name in SEEDED_FIELDS.items() if name == setting), None)


@receiver(setting_changed)
def _take_a_changed_setting_again(*, setting, **kwargs):
    """
    Store a deployment setting that changes in process (override_settings, so tests only) in its field.

    A deployment changes its environment by restarting, and a stored value outlives that on purpose. A test
    that overrides the setting stands for an instance whose value is the override, so the field holds it, and
    no read inside the test has to store it first.
    """
    field = _field_for(setting)
    if field is None:
        return
    from dojo.caching import invalidate_dojo_settings_cache  # noqa: PLC0415 circular import
    from dojo.middleware import SYSTEM_SETTINGS_CACHE_KEY  # noqa: PLC0415 circular import
    from dojo.models import System_Settings  # noqa: PLC0415 circular import

    value = _deployment_value(setting) if setting in SETTING_FIELDS else getattr(settings, setting, "")
    try:
        System_Settings.objects.update(**{field: value})
    except Exception:
        logger.debug("System Settings: could not store %s after its setting changed", field)
    invalidate_dojo_settings_cache(SYSTEM_SETTINGS_CACHE_KEY)


def require_settings(*names: str):
    """
    Answer 404 unless every named behaviour setting is on for this instance.

    For a route that used to be mounted only when a deployment setting was on: the route is now
    always mounted, and this asks the setting per request, so each database (each tenant) gets its own.
    """

    def decorator(view):
        @wraps(view)
        def wrapped(request, *args, **kwargs):
            if not all(get_setting(name) for name in names):
                raise Http404
            return view(request, *args, **kwargs)

        return wrapped

    return decorator


def jira_timeout() -> tuple:
    """The Jira client's (connect, read) timeout: this instance's (taken from DD_JIRA_CONNECT/READ_TIMEOUT once)."""
    return (get_setting("JIRA_CONNECT_TIMEOUT"), get_setting("JIRA_READ_TIMEOUT"))


DEFAULT_JIRA_ISSUE_TYPES = (
    ("Task", "Task"),
    ("Story", "Story"),
    ("Epic", "Epic"),
    ("Spike", "Spike"),
    ("Bug", "Bug"),
    ("Security", "Security"),
)


def jira_issue_type_choices() -> tuple:
    """
    The issue types a Jira configuration may default to: the built-in types, then this instance's extra
    types (taken from DD_JIRA_EXTRA_ISSUE_TYPES once), without repeats.
    """
    choices = DEFAULT_JIRA_ISSUE_TYPES
    known = {value for value, _label in choices}
    row = _system_settings()
    extra = row.jira_extra_issue_types
    if extra is None:
        extra = seed_from_environment(row)["jira_extra_issue_types"]
    for issue_type in (part.strip() for part in extra.split(",")):
        if issue_type and issue_type not in known:
            known.add(issue_type)
            choices += ((issue_type, issue_type),)
    return choices


def team_name() -> str:
    """The team name reports and the API show: the System Settings field, else ``DD_TEAM_NAME``."""
    return _system_settings().team_name or settings.TEAM_NAME


def validate_notifications_system_level_trump(value) -> None:
    if value is None:
        return
    if not isinstance(value, list) or not all(isinstance(event, str) for event in value):
        raise ValidationError(translate('Enter a list of notification event names, for example ["user_mentioned"].'))


def validate_retention_period(value) -> None:
    if value is None or value == -1 or (isinstance(value, int) and value >= 1):
        return
    raise ValidationError(translate("Enter -1 to keep everything, or at least 1."))
