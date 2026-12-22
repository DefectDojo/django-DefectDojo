import logging
from collections import defaultdict
from contextlib import suppress
from datetime import datetime
from functools import lru_cache
from itertools import batched
from time import sleep, strftime
from types import SimpleNamespace

from django.conf import settings
from django.db import OperationalError, connection, router, transaction
from django.db.models import BooleanField, Case, Count, Exists, F, OuterRef, Value, When
from django.db.models.query_utils import Q
from django.db.models.signals import post_delete, post_save, pre_delete
from django.db.utils import IntegrityError
from django.dispatch.dispatcher import receiver
from django.urls import reverse
from django.utils import timezone
from django.utils.timezone import is_naive, make_aware, now
from fieldsignals import pre_save_changed

import dojo.risk_acceptance.helper as ra_helper
from dojo.celery import app
from dojo.db_utils import is_foreign_key_conflict, is_transient_db_conflict
from dojo.endpoint.utils import endpoint_get_or_create, save_endpoints_to_add
from dojo.file_uploads.helper import delete_related_files
from dojo.finding.cwe import finding_cwe_labels
from dojo.finding.deduplication import (
    dedupe_batch_of_findings,
    do_dedupe_finding_task_internal,
    do_false_positive_history,
    do_false_positive_history_batch,
    get_finding_models_for_deduplication,
)
from dojo.importers.import_lock import lock_tests_of_findings_under_import, unlock_tests_under_import
from dojo.jira import services as jira_services
from dojo.location.feature import locations_enabled
from dojo.location.models import Location
from dojo.location.status import FindingLocationStatus
from dojo.location.utils import save_locations_to_add
from dojo.models import (
    Endpoint,
    Endpoint_Status,
    Engagement,
    FileUpload,
    Finding,
    Finding_CWE,
    Finding_Group,
    JIRA_Instance,
    Notes,
    System_Settings,
    Test,
)
from dojo.notes.helper import delete_related_notes
from dojo.notifications.helper import create_notification
from dojo.system_settings.behaviour import get_setting as get_behaviour_setting
from dojo.url.models import URL
from dojo.utils import (
    close_external_issue,
    get_current_user,
    get_object_or_none,
    schedule_product_grade,
    to_str_typed,
)
from dojo.vulnerability.manager import persist_for_finding

logger = logging.getLogger(__name__)
deduplicationLogger = logging.getLogger("dojo.specific-loggers.deduplication")

# The active flag of a duplicate promoted to an original because its original was deleted
# (reconfigure_duplicate_cluster, resolve_inbound_duplicate_references). The promoted finding
# keeps its own status, never the deleted original's: a duplicate is inactive because it is a
# duplicate, so it is active again unless it is closed for a reason of its own. is_mitigated and
# mitigated stay its own. verified is its own OR the deleted original's: a promoted finding stays
# as eligible for the verified-only workflows (Jira "Push All Issues") as the finding it
# replaces (#14911), and is never made unverified. A false positive never takes the deleted
# original's verified: a finding cannot be both (the API refuses every later edit of it).
PROMOTED_ORIGINAL_ACTIVE = Case(
    When(Q(is_mitigated=True) | Q(false_p=True) | Q(out_of_scope=True) | Q(risk_accepted=True), then=Value(False)),  # noqa: FBT003
    default=Value(True),  # noqa: FBT003
    output_field=BooleanField(),
)
# The verified of a promoted finding whose deleted original was verified: its own when it is a
# false positive, else True.
PROMOTED_ORIGINAL_INHERITED_VERIFIED = Case(
    When(false_p=True, then=F("verified")),
    default=Value(True),  # noqa: FBT003
    output_field=BooleanField(),
)

OPEN_FINDINGS_QUERY = Q(active=True)
VERIFIED_FINDINGS_QUERY = Q(active=True, verified=True)
OUT_OF_SCOPE_FINDINGS_QUERY = Q(active=False, out_of_scope=True)
FALSE_POSITIVE_FINDINGS_QUERY = Q(active=False, duplicate=False, false_p=True)
INACTIVE_FINDINGS_QUERY = Q(active=False, duplicate=False, is_mitigated=False, false_p=False, out_of_scope=False)
ACCEPTED_FINDINGS_QUERY = Q(risk_accepted=True)
NOT_ACCEPTED_FINDINGS_QUERY = Q(risk_accepted=False)
WAS_ACCEPTED_FINDINGS_QUERY = Q(risk_acceptance__isnull=False) & Q(risk_acceptance__expiration_date_handled__isnull=False)
CLOSED_FINDINGS_QUERY = Q(is_mitigated=True)
UNDER_REVIEW_QUERY = Q(under_review=True)
DELETE_JIRA_SYNC_UNSET = object()


# this signal is triggered just before a finding is getting saved
# and one of the status related fields has changed
# this allows us to:
# - set any depending fields such as mitigated_by, mitigated, etc.
# - update any audit log / status history
def pre_save_finding_status_change(sender, instance, changed_fields=None, **kwargs):
    # some code is cloning findings by setting id/pk to None, ignore those, will be handled on next save
    # if not instance.id:
    #     logger.debug('ignoring save of finding without id')
    #     return

    logger.debug("%i: changed status fields pre_save: %s", instance.id or 0, changed_fields)

    for field, (old, new) in changed_fields.items():
        logger.debug("%i: %s changed from %s to %s", instance.id or 0, field, old, new)
        user = None
        if get_current_user() and get_current_user().is_authenticated:
            user = get_current_user()
        update_finding_status(instance, user, changed_fields)


# also get signal when id is set/changed so we can process new findings
pre_save_changed.connect(
    pre_save_finding_status_change,
    sender=Finding,
    fields=[
        "id",
        "active",
        "verified",
        "false_p",
        "is_mitigated",
        "mitigated",
        "mitigated_by",
        "out_of_scope",
        "risk_accepted",
    ],
)


def update_finding_status(new_state_finding, user, changed_fields=None):
    now = timezone.now()

    logger.debug("changed fields: %s", changed_fields)

    is_new_finding = not changed_fields or (changed_fields and len(changed_fields) == 1 and "id" in changed_fields)

    # activated
    # reactivated
    # closed / mitigated
    # false positivized
    # out_of_scopified
    # marked as duplicate
    # marked as original

    if is_new_finding or "is_mitigated" in changed_fields:
        # finding is being mitigated
        if new_state_finding.is_mitigated:
            # when mitigating a finding, the meta fields can only be editted if allowed
            logger.debug("finding being mitigated, set mitigated and mitigated_by fields")

            if can_edit_mitigated_data(user):
                # only set if it was not already set by user
                # not sure if this check really covers all cases, but if we make it more strict
                # it will cause all kinds of issues I believe with new findings etc
                new_state_finding.mitigated = new_state_finding.mitigated or now
                new_state_finding.mitigated_by = new_state_finding.mitigated_by or user

        # finding is being "un"mitigated
        else:
            new_state_finding.mitigated = None
            new_state_finding.mitigated_by = None

    # Ensure mitigated metadata is present for mitigated findings
    # If values are provided (including custom ones), keep them; if missing, set defaults
    if new_state_finding.is_mitigated:
        if not new_state_finding.mitigated:
            new_state_finding.mitigated = now
        if not new_state_finding.mitigated_by:
            new_state_finding.mitigated_by = user

    if is_new_finding or "active" in changed_fields:
        # finding is being (re)activated
        if new_state_finding.active:
            new_state_finding.false_p = False
            new_state_finding.out_of_scope = False
            new_state_finding.is_mitigated = False
            new_state_finding.mitigated = None
            new_state_finding.mitigated_by = None
        else:
            # finding is being deactivated
            pass

    if is_new_finding or "false_p" in changed_fields or "out_of_scope" in changed_fields:
        # existing behaviour is that false_p or out_of_scope implies mitigated
        if new_state_finding.false_p or new_state_finding.out_of_scope:
            new_state_finding.mitigated = new_state_finding.mitigated or now
            new_state_finding.mitigated_by = new_state_finding.mitigated_by or user
            new_state_finding.is_mitigated = True
            new_state_finding.active = False
            new_state_finding.verified = False

    # always reset some fields if the finding is not a duplicate
    if not new_state_finding.duplicate:
        new_state_finding.duplicate = False
        new_state_finding.duplicate_finding = None

    new_state_finding.last_status_update = now


# Bounds the IN clause of the existence lookup below. An import's result set is not
# bounded by anything else, so without this a large scan asks the database about tens of
# thousands of ids in one statement.
FINDING_EXISTENCE_CHUNK = 1000


def deleted_finding_ids(finding_ids) -> set[int]:
    """
    Of the given finding ids, the ones whose row is no longer in the database.

    The single place that answers "which of these findings are gone", for every caller
    holding finding references across a window in which a finding can be deleted --
    import history records, the child-row buffers flushed at an import batch boundary,
    and anything else that would otherwise insert a dangling reference or re-save a
    deleted row. Those references are only rejected at COMMIT (Django declares its
    foreign keys DEFERRABLE INITIALLY DEFERRED), far from the code that wrote them, so
    the check has to happen before the write rather than around it.

    Returns the missing ids rather than the survivors: it is the smaller set, and every
    caller wants it to skip work rather than to drive it. Costs one indexed primary-key
    lookup per FINDING_EXISTENCE_CHUNK ids, and no query at all for an empty input.

    Note for callers that already read rows for these findings: existence falls out of
    any such read for free (see _sync_close_old_finding_status_fields, which learns it
    from the refresh it needs anyway). Do not route those through here -- it buys
    consistency with an extra round trip.
    """
    finding_ids = {finding_id for finding_id in finding_ids if finding_id is not None}
    if not finding_ids:
        return set()
    live_finding_ids: set[int] = set()
    for chunk in batched(finding_ids, FINDING_EXISTENCE_CHUNK, strict=False):
        live_finding_ids.update(
            Finding.objects.filter(pk__in=chunk).values_list("pk", flat=True),
        )
    return finding_ids - live_finding_ids


def can_edit_mitigated_data(user):
    return get_behaviour_setting("EDITABLE_MITIGATED_DATA") and user and getattr(user, "is_superuser", False)


def create_finding_group(finds, finding_group_name):
    logger.debug("creating finding_group_create")
    if not finds or len(finds) == 0:
        msg = "cannot create empty Finding Group"
        raise ValueError(msg)

    finding_group_name_dummy = "bulk group " + strftime("%a, %d %b  %Y %X", timezone.now().timetuple())

    finding_group = Finding_Group(test=finds[0].test)
    finding_group.creator = get_current_user()

    if finding_group_name:
        finding_group.name = finding_group_name[:255]
    elif finding_group.components:
        finding_group.name = finding_group.components[:255]
    try:
        finding_group.save()
    except IntegrityError as ie:
        if "already exists" in str(ie):
            finding_group.name = finding_group_name[:255 - len(finding_group_name_dummy)] + finding_group_name_dummy
            finding_group.save()
        else:
            raise

    available_findings = [
        find for find in finds
        if not find.finding_group_set.all() and find.test_id == finding_group.test_id
    ]
    finding_group.findings.set(available_findings)

    added = len(available_findings)
    skipped = len(finds) - added
    return finding_group, added, skipped


def add_to_finding_group(finding_group, finds):
    added = 0
    skipped = 0
    available_findings = [
        find for find in finds
        if not find.finding_group_set.all() and find.test_id == finding_group.test_id
    ]
    finding_group.findings.add(*available_findings)

    # Now update the JIRA to add the finding to the finding group
    jira_instance = jira_services.get_instance(finding_group)
    if finding_group.has_jira_issue and jira_instance and jira_instance.finding_jira_sync:
        logger.debug("pushing to jira from finding.finding_bulk_update_all()")
        jira_services.push(finding_group)

    added = len(available_findings)
    skipped = len(finds) - added
    return finding_group, added, skipped


def remove_from_finding_group(finds):
    removed = 0
    skipped = 0
    affected_groups = set()
    for find in finds:
        groups = find.finding_group_set.all()
        if not groups:
            skipped += 1
            continue

        for group in find.finding_group_set.all():
            group.findings.remove(find)
            affected_groups.add(group)

        removed += 1

    # Now update the JIRA to remove the finding from the finding group
    for group in affected_groups:
        jira_instance = jira_services.get_instance(group)
        if group.has_jira_issue and jira_instance and jira_instance.finding_jira_sync:
            logger.debug("pushing to jira from finding.finding_bulk_update_all()")
            jira_services.push(group)

    return affected_groups, removed, skipped


def update_finding_group(finding, finding_group):
    # finding_group = Finding_Group.objects.get(id=group)
    if finding_group is not None:
        if finding_group != finding.finding_group:
            if finding.finding_group:
                logger.debug("removing finding %d from finding_group %s", finding.id, finding.finding_group)
                finding.finding_group.findings.remove(finding)
            logger.debug("adding finding %d to finding_group %s", finding.id, finding_group)
            finding_group.findings.add(finding)
    elif finding.finding_group:
        logger.debug("removing finding %d from finding_group %s", finding.id, finding.finding_group)
        finding.finding_group.findings.remove(finding)


@lru_cache(maxsize=4096)
def _persisted_title(title):
    # titlecase() costs about a third of a millisecond, and a reimport grouped by title
    # names many new findings that share each title: transform each title once.
    return Finding.persisted_title(title)


def get_group_by_group_name(finding, finding_group_by_option, *, unsaved=False):
    """
    Return the name of the auto group a finding belongs to, or None.

    The import names a group from a saved finding, whose title save() has already
    title-cased and truncated. A reimport names a new finding's group before it is saved:
    unsaved=True gives the title the stored row will carry, so both name the group alike.
    """
    group_name = None

    if finding_group_by_option == "component_name":
        group_name = finding.component_name
    elif finding_group_by_option == "component_name+component_version":
        if finding.component_name or finding.component_version:
            group_name = "{}:{}".format(finding.component_name or "None", finding.component_version or "None")
    elif finding_group_by_option == "file_path":
        if finding.file_path:
            group_name = f"Filepath {finding.file_path}"
    elif finding_group_by_option == "finding_title":
        group_name = _persisted_title(finding.title) if unsaved and finding.title else finding.title
    elif finding_group_by_option == "vuln_id_from_tool":
        if finding.vuln_id_from_tool:
            group_name = f"Vulnerability ID {finding.vuln_id_from_tool}" if finding.vuln_id_from_tool else "None"
    else:
        msg = f"Invalid group_by option {finding_group_by_option}"
        raise ValueError(msg)
    if group_name:
        return f"Findings in: {group_name}"

    return group_name


def group_findings_by(finds, finding_group_by_option):
    grouped = 0
    groups_created = 0
    groups_existing = 0
    skipped = 0
    affected_groups = set()
    for find in finds:
        if find.finding_group is not None:
            skipped += 1
            continue

        group_name = get_group_by_group_name(find, finding_group_by_option)
        if group_name is None:
            skipped += 1
            continue

        finding_group = Finding_Group.objects.filter(test=find.test, name=group_name).first()
        if not finding_group:
            finding_group, added, skipped = create_finding_group([find], group_name)
            groups_created += 1
            grouped += added
            skipped += skipped
        else:
            add_to_finding_group(finding_group, [find])
            groups_existing += 1
            grouped += 1

        affected_groups.add(finding_group)

    # Now update the JIRA to add the finding to the finding group
    for group in affected_groups:
        jira_instance = jira_services.get_instance(group)
        if group.has_jira_issue and jira_instance and jira_instance.finding_jira_sync:
            logger.debug("pushing to jira from finding.finding_bulk_update_all()")
            jira_services.push(group)

    return affected_groups, grouped, skipped, groups_created


def _test_finding_ids_by_group_name(test_id, group_by, names):
    """
    Ids of the test's ungrouped findings per group name, for the given names only, read in one pass.

    A finding already in a group (the one finding.finding_group reads) is left out: a finding
    belongs to one group at most, so a new auto group cannot take it, and it does not count as a
    peer that makes a lone finding form a group.
    """
    fields = ("id", "title", "component_name", "component_version", "file_path", "vuln_id_from_tool")
    by_name = {}
    in_a_group = Exists(Finding_Group.objects.filter(findings=OuterRef("pk")))
    # Plain values, not Finding instances: get_group_by_group_name only reads these attributes, and
    # building a model instance per row is what made a large test expensive to scan.
    ungrouped = Finding.objects.filter(test_id=test_id).filter(~in_a_group)
    for row in ungrouped.order_by("id").values(*fields).iterator(chunk_size=2000):
        group_name = get_group_by_group_name(SimpleNamespace(**row), group_by)
        if group_name in names:
            by_name.setdefault(group_name, []).append(row["id"])
    return by_name


def add_findings_to_auto_groups(group_names_to_findings, group_by, *, create_finding_groups_for_all_findings=True, legacy_names=None, **kwargs):
    """
    Put the findings of one (re)import into their auto groups, all names at once.

    For each name: reuse the oldest group of that (test, name), else create one (unless
    create_finding_groups_for_all_findings is off and the name has a lone finding no other
    ungrouped finding of the test shares). A newly created group also takes the test's other
    findings with the same name that are not in a group yet. The cost does not grow with the
    number of groups: existing groups are read in one query, the test's findings once (and
    only when some name has no group yet), and new groups and memberships are written in bulk.

    legacy_names maps a name to other names the same group may carry: a reimport named a new
    finding's finding_title group from the report's raw title before it named it from the stored
    one. A name with no group of its own joins the oldest group under one of those names (the
    group its JIRA issue hangs off) instead of starting a second group beside it.

    bulk_create sends no post_save, so it is replayed once per new group with
    ``bulk_created_instances`` set to the whole batch: a receiver keeps working one group at
    a time, or can handle the batch in one go.
    """
    group_names_to_findings = {name: findings for name, findings in group_names_to_findings.items() if name is not None and findings}
    if not group_names_to_findings:
        return
    test_id = next(iter(group_names_to_findings.values()))[0].test_id

    # Groups are one per (test, name[:255]); the oldest wins where duplicates exist.
    legacy_names = legacy_names or {}
    lookup = {name[:255] for name in group_names_to_findings}
    lookup.update(legacy[:255] for name in group_names_to_findings for legacy in legacy_names.get(name, ()))
    groups = {}
    for finding_group in Finding_Group.objects.filter(test_id=test_id, name__in=lookup).order_by("id"):
        groups.setdefault(finding_group.name, finding_group)
    for name in group_names_to_findings:
        legacy_groups = [groups[legacy[:255]] for legacy in legacy_names.get(name, ()) if legacy[:255] in groups]
        if name[:255] not in groups and legacy_groups:
            groups[name[:255]] = min(legacy_groups, key=lambda finding_group: finding_group.id)
    # A name without a group needs the test's other findings of that name: they decide
    # whether a lone finding forms a group, and a new group takes them in.
    missing = {name for name in group_names_to_findings if name[:255] not in groups}
    others = _test_finding_ids_by_group_name(test_id, group_by, missing) if missing else {}

    creator = get_current_user()
    new_groups = []
    members = defaultdict(dict)  # stored name -> finding ids, dict for ordered de-duplication
    for name, findings in group_names_to_findings.items():
        key = name[:255]
        finding_ids = [finding.id for finding in findings]
        if key not in groups:
            imported = set(finding_ids)
            old_ids = [finding_id for finding_id in others.get(name, []) if finding_id not in imported]
            if not (create_finding_groups_for_all_findings or len(findings) > 1 or old_ids):
                # a lone finding nothing else in the test shares a name with stays ungrouped
                continue
            groups[key] = Finding_Group(test_id=test_id, creator=creator, name=key)
            new_groups.append(groups[key])
            members[key].update(dict.fromkeys(old_ids))
        members[key].update(dict.fromkeys(finding_ids))

    with transaction.atomic():
        if new_groups:
            Finding_Group.objects.bulk_create(new_groups)
            db = router.db_for_write(Finding_Group)
            for finding_group in new_groups:
                logger.debug("Created Finding Group %d:%s for test %d", finding_group.id, finding_group, test_id)
                post_save.send(
                    sender=Finding_Group, instance=finding_group, created=True, update_fields=None, raw=False, using=db,
                    bulk_created_instances=new_groups,
                )
        through = Finding_Group.findings.through
        # ignore_conflicts keeps findings.add()'s "already a member" no-op
        through.objects.bulk_create(
            [
                through(finding_group_id=groups[key].id, finding_id=finding_id)
                for key, finding_ids in members.items()
                for finding_id in finding_ids
            ],
            ignore_conflicts=True,
            batch_size=1000,
        )


@app.task
def post_process_finding_save(finding_id, dedupe_option=True, rules_option=True, product_grading_option=True,  # noqa: FBT002
             issue_updater_option=True, push_to_jira=False, user=None, *args, **kwargs):  # noqa: FBT002 - this is bit hard to fix nice have this universally fixed
    finding = get_object_or_none(Finding, id=finding_id)
    if not finding:
        logger.warning("Finding with id %s does not exist, skipping post_process_finding_save", finding_id)
        return None

    return post_process_finding_save_internal(finding, dedupe_option, rules_option, product_grading_option,
                                   issue_updater_option, push_to_jira, user, *args, **kwargs)


def post_process_finding_save_internal(finding, dedupe_option=True, rules_option=True, product_grading_option=True,  # noqa: FBT002
             issue_updater_option=True, push_to_jira=False, user=None, *args, **kwargs):  # noqa: FBT002 - this is bit hard to fix nice have this universally fixed

    if not finding:
        logger.warning("post_process_finding_save called with finding==None, skipping post processing")
        return

    system_settings = System_Settings.objects.get()

    # STEP 1 run all status changing tasks sequentially to avoid race conditions
    if dedupe_option:
        if finding.hash_code is not None:
            if system_settings.enable_deduplication:
                do_dedupe_finding_task_internal(finding, *args, **kwargs)
            else:
                deduplicationLogger.debug("skipping dedupe because it's disabled in system settings")
        else:
            deduplicationLogger.warning("skipping dedupe because hash_code is None")

    if system_settings.false_positive_history:
        # Only perform false positive history if deduplication is disabled
        if system_settings.enable_deduplication:
            deduplicationLogger.warning("skipping false positive history because deduplication is also enabled")
        else:
            do_false_positive_history(finding, *args, **kwargs)

    # STEP 2 run all non-status changing tasks as celery tasks in the background
    if product_grading_option:
        if system_settings.enable_product_grade:
            schedule_product_grade(finding.test.engagement.product.id)
        else:
            deduplicationLogger.debug("skipping product grading because it's disabled in system settings")

    # Adding a snippet here for push to JIRA so that it's in one place
    if push_to_jira:
        logger.debug("pushing finding %s to jira from finding.save()", finding.pk)

        # current approach is that whenever a finding is in a group, the group will be pushed to JIRA
        # based on feedback we could introduct another push_group_to_jira boolean everywhere
        # but what about the push_all boolean? Let's see how this works for now and get some feedback.
        if finding.has_jira_issue or not finding.finding_group:
            jira_services.push(finding)
        elif finding.finding_group:
            jira_services.push(finding.finding_group)


# post_process_findings_batch runs the status-changing dedup / false-positive-history
# writes for a batch of findings. Two of these tasks racing on overlapping dojo_finding
# rows -- concurrent imports or connector syncs into the same product -- can deadlock
# (Postgres SQLSTATE 40P01 deadlock_detected): each holds a row the other needs and
# Postgres aborts one participant. The aborted batch is not wrong, only rolled back, so
# re-running it is safe. This mirrors bulk_delete_findings' backstop for the same class
# of transient conflict on the same table.
POST_PROCESS_BATCH_RETRY_DELAY = 0.5  # seconds before the first retry; doubled each attempt
POST_PROCESS_BATCH_MAX_CONFLICT_RETRIES = 3


@app.task
def post_process_findings_batch(
    finding_ids,
    *args,
    dedupe_option=True,
    rules_option=True,
    product_grading_option=True,
    issue_updater_option=True,
    push_to_jira=False,
    jira_instance_id=None,
    user=None,
    force_sync=False,
    **kwargs,
):
    # Test-only hook: when DEDUPLICATION_BATCH_PROCESS_TEST_DELAY > 0 (set only in
    # the integration-test stack) block this batch so the async_wait integration
    # test can deterministically distinguish 'async_wait' (which joins on this
    # task) from 'async' (which does not). Default 0 -> no effect in production.
    # DEDUPLICATION_BATCH_PROCESS_TEST_DELAY_FILTER (a finding-title prefix) scopes
    # the delay to that one test's findings so unrelated dedupe tests are not slowed.
    if (test_delay := settings.DEDUPLICATION_BATCH_PROCESS_TEST_DELAY) > 0:
        delay_filter = settings.DEDUPLICATION_BATCH_PROCESS_TEST_DELAY_FILTER
        if not delay_filter or Finding.objects.filter(id__in=finding_ids, title__istartswith=delay_filter).exists():
            logger.warning(
                "post_process_findings_batch: TEST-ONLY delay of %ss for %d finding(s) (filter=%r)",
                test_delay, len(finding_ids) if finding_ids else 0, delay_filter,
            )
            sleep(test_delay)

    logger.debug(
        f"post_process_findings_batch called: finding_ids_count={len(finding_ids) if finding_ids else 0}, "
        f"args={args}, dedupe_option={dedupe_option}, rules_option={rules_option}, "
        f"product_grading_option={product_grading_option}, issue_updater_option={issue_updater_option}, "
        f"push_to_jira={push_to_jira}, jira_instance_id={jira_instance_id}, user={user.id if user else None}, kwargs={kwargs}",
    )
    if not finding_ids:
        return

    # Deduplication may mark these findings duplicate, and everything below goes on writing them,
    # so hold the import lock on their tests until it is done (see dojo.importers.import_lock).
    locked_tests = lock_tests_of_findings_under_import(finding_ids)
    try:
        _post_process_findings_batch(
            finding_ids,
            dedupe_option=dedupe_option,
            product_grading_option=product_grading_option,
            issue_updater_option=issue_updater_option,
            push_to_jira=push_to_jira,
            jira_instance_id=jira_instance_id,
            force_sync=force_sync,
        )
    finally:
        unlock_tests_under_import(locked_tests)


def _post_process_findings_batch(
    finding_ids,
    *,
    dedupe_option,
    product_grading_option,
    issue_updater_option,
    push_to_jira,
    jira_instance_id,
    force_sync,
):
    system_settings = System_Settings.objects.get()

    # The status-changing dedup / false-positive-history writes below update dojo_finding
    # rows and can deadlock against a concurrent batch touching the same rows (see the
    # POST_PROCESS_BATCH_* notes above). Retry the whole write unit on a transient DB
    # conflict; the findings are reloaded on each attempt so a retry acts on the state the
    # winning transaction just committed. Only transient conflicts (deadlock /
    # serialization failure) are retried -- anything else re-raises at once, as does a
    # conflict that survives every attempt. The non-status-changing follow-ups (issue
    # updater, product grading, JIRA push) run once, after this loop succeeds, so a retry
    # never re-fires them.
    findings = []
    for attempt in range(POST_PROCESS_BATCH_MAX_CONFLICT_RETRIES + 1):
        try:
            # use list() to force a complete query execution and related objects to be loaded once
            logger.debug(f"getting finding models for batch deduplication with: {len(finding_ids)} findings")
            findings = get_finding_models_for_deduplication(finding_ids)
            logger.debug(f"found {len(findings)} findings for batch deduplication")

            if not findings:
                logger.debug(f"no findings found for batch deduplication with IDs: {finding_ids}")
                return

            # Batch dedupe with single queries per algorithm; fallback to per-finding for anything else
            if dedupe_option and system_settings.enable_deduplication:
                dedupe_batch_of_findings(findings)

            if system_settings.false_positive_history:
                # Only perform false positive history if deduplication is disabled
                if system_settings.enable_deduplication:
                    deduplicationLogger.warning("skipping false positive history because deduplication is also enabled")
                else:
                    do_false_positive_history_batch(findings)
        except OperationalError as exc:
            if not is_transient_db_conflict(exc) or attempt == POST_PROCESS_BATCH_MAX_CONFLICT_RETRIES:
                raise
            backoff = POST_PROCESS_BATCH_RETRY_DELAY * (2 ** attempt)
            logger.warning(
                "post_process_findings_batch: transient DB conflict on %d finding(s), retry %d/%d in %.1fs: %s",
                len(finding_ids), attempt + 1, POST_PROCESS_BATCH_MAX_CONFLICT_RETRIES, backoff, exc,
            )
            sleep(backoff)
        else:
            break

    # Non-status changing tasks
    if product_grading_option and system_settings.enable_product_grade:
        schedule_product_grade(findings[0].test.engagement.product.id, force_sync=force_sync)

    # If we received the ID of a jira instance, then we need to determine the keep in sync behavior
    jira_instance = None
    if jira_instance_id is not None:
        with suppress(JIRA_Instance.DoesNotExist):
            jira_instance = JIRA_Instance.objects.get(id=jira_instance_id)
    # We dont check if the finding jira sync is applicable quite yet until we can get in the loop
        # but this is a way to at least make it that far
    if push_to_jira or getattr(jira_instance, "finding_jira_sync", False):
        for finding in findings:
            object_to_push = finding if finding.has_jira_issue or not finding.finding_group else finding.finding_group
            # Check the push_to_jira flag again to potentially shorty circuit without checking for existing findings
            if push_to_jira or jira_services.is_keep_in_sync(object_to_push, prefetched_jira_instance=jira_instance):
                jira_services.push(object_to_push)
    else:
        logger.debug("push_to_jira is False, not pushing to JIRA")


@receiver(pre_delete, sender=Finding)
def finding_pre_delete(sender, instance, **kwargs):
    logger.debug("finding pre_delete: %d", instance.id)
    # this shouldn't be necessary as Django should remove any Many-To-Many entries automatically, might be a bug in Django?
    # https://code.djangoproject.com/ticket/154
    instance.found_by.clear()
    delete_related_notes(instance)
    delete_related_files(instance)
    # Finding_Group.findings is a M2M, so deleting the last finding in a group only
    # removes the through row and leaves the group behind. Record the groups here,
    # while the membership is still readable, and drop the empty ones afterwards.
    instance._groups_pending_empty_check = list(
        instance.finding_group_set.values_list("id", flat=True),
    )


def finding_delete(instance, *, push_to_jira=DELETE_JIRA_SYNC_UNSET, **kwargs):
    logger.debug("finding delete, instance: %s", instance.id)

    # the idea is that the engagement/test pre delete already prepared all the duplicates inside
    # the test/engagement to no longer point to any original so they can be safely deleted.
    # so if we still find that the finding that is going to be delete is an original, it is either
    # a manual / single finding delete, or a bulke delete of findings
    # in which case we have to process all the duplicates
    # TODO: should we add the prepocessing also to the bulk edit form?
    logger.debug("finding_delete: refresh from db: pk: %d", instance.pk)

    try:
        instance.refresh_from_db()
    except Finding.DoesNotExist:
        # due to cascading deletes, the current finding could have been deleted already
        # but django still calls delete() in this case
        return

    jira_sync_requested = push_to_jira is None or isinstance(push_to_jira, bool)
    jira_issue_reassigned = False
    duplicate_cluster = instance.original_finding.all()
    if duplicate_cluster:
        if get_behaviour_setting("DUPLICATE_CLUSTER_CASCADE_DELETE"):
            # Lock the original and its cluster's finding rows, in id order, before the delete
            # touches any of their child rows: the order the excess-duplicate delete and
            # bulk_delete_findings take them in (lock_findings_for_delete). The queryset delete
            # otherwise deleted the child rows (Test_Import_Finding_Action, ...) first and
            # reached the finding rows last, so against a chunk holding a duplicate and waiting
            # on its children the two deadlocked (Postgres 40P01). The ids come from the cluster
            # just read above, so the lock is one primary-key lookup with no subquery to plan.
            # The original's lock holds back deduplication (which locks an original before it
            # links a duplicate to it) until this commits, and the delete reads the cluster
            # again, so a duplicate linked before the lock was granted goes with the rest and
            # one the cleanup removed in the meantime is simply no longer there.
            with transaction.atomic(savepoint=False):
                lock_findings_for_delete([instance.id, *(finding.id for finding in duplicate_cluster)])
                duplicate_cluster.order_by("-id").delete()
        else:
            new_original = reconfigure_duplicate_cluster(instance, duplicate_cluster)
            if jira_sync_requested:
                jira_issue_reassigned = _reassign_jira_issue_to_new_original(
                    instance,
                    new_original,
                    push_to_jira=push_to_jira,
                )
    else:
        logger.debug("no duplicate cluster found for finding: %d, so no need to reconfigure", instance.id)

    if (
        jira_sync_requested
        and not jira_issue_reassigned
        and instance.has_jira_issue
        and jira_services.is_delete_sync_allowed(instance, push_to_jira=push_to_jira)
    ):
        jira_services.close_issue_for_deleted_finding(instance, push_to_jira=push_to_jira)

    # this shouldn't be necessary as Django should remove any Many-To-Many entries automatically, might be a bug in Django?
    # https://code.djangoproject.com/ticket/154
    logger.debug("finding delete: clearing found by")
    instance.found_by.clear()


# Seconds before the first retry of a single-finding delete; doubled on each attempt.
SINGLE_DELETE_RETRY_DELAY = 0.5
SINGLE_DELETE_MAX_CONFLICT_RETRIES = 3


def delete_finding_with_conflict_retry(finding, **kwargs):
    """
    Delete one finding, retrying the delete-vs-import race that otherwise returns a 500.

    A single-finding delete runs Django's collector, which clears the finding's
    ``Test_Import_Finding_Action`` children before deleting the finding row. Those FK
    constraints are ``DEFERRABLE INITIALLY DEFERRED``, so a concurrent import that commits a
    new child row referencing this finding between the child clear and the transaction COMMIT
    trips a foreign-key violation at commit time (SQLSTATE 23503). The reference is real but
    transient: on a re-run the collector clears the newly-created child and the delete
    completes. Deadlocks and serialization failures (40P01/40001) against a concurrent import
    or the dedup job are retried the same way.

    This mirrors the async cascade delete's ``_is_retryable_delete_conflict`` handling (see
    ``dojo.utils.async_delete_task``) for the synchronous single-finding API/UI delete path,
    which previously had no such protection and surfaced the race as an Internal Server Error.
    Each attempt re-runs ``Finding.delete`` in a fresh transaction (there is no
    ``ATOMIC_REQUESTS``), and the failed attempt has already rolled back, so the finding still
    exists to be re-deleted. Any non-conflict error, and a conflict that survives every
    attempt, is re-raised. ``kwargs`` (e.g. ``push_to_jira``) are forwarded to
    ``Finding.delete``.
    """
    for attempt in range(SINGLE_DELETE_MAX_CONFLICT_RETRIES + 1):
        try:
            finding.delete(**kwargs)
        except (OperationalError, IntegrityError) as exc:
            retryable = is_transient_db_conflict(exc) or is_foreign_key_conflict(exc)
            if not retryable or attempt == SINGLE_DELETE_MAX_CONFLICT_RETRIES:
                raise
            backoff = SINGLE_DELETE_RETRY_DELAY * (2 ** attempt)
            logger.warning(
                "delete_finding_with_conflict_retry: transient DB conflict deleting finding %s, "
                "retry %d/%d in %.1fs: %s",
                getattr(finding, "pk", None), attempt + 1, SINGLE_DELETE_MAX_CONFLICT_RETRIES, backoff, exc,
            )
            sleep(backoff)
        else:
            return


@receiver(post_delete, sender=Finding)
def finding_post_delete(sender, instance, **kwargs):
    # Catch instances in async delete where a single object is deleted more than once
    with suppress(Finding.DoesNotExist):
        logger.debug("finding post_delete, sender: %s instance: %s", to_str_typed(sender), to_str_typed(instance))
    delete_emptied_finding_groups(instance)


def delete_emptied_finding_groups(finding):
    """
    Remove any Finding_Group the given finding was the last member of.

    A group with no findings has nothing left to represent, and leaving it behind
    kept it in the UI and in JIRA group pushes indefinitely.
    """
    group_ids = getattr(finding, "_groups_pending_empty_check", None)
    if not group_ids:
        return
    finding._groups_pending_empty_check = []
    # Deleting a Test cascades to its groups, so some of these may already be gone.
    for group in Finding_Group.objects.filter(id__in=group_ids).annotate(
        remaining=Count("findings"),
    ):
        if group.remaining == 0:
            logger.debug("deleting finding group %d, it has no findings left", group.id)
            group.delete()


def _reassign_jira_issue_to_new_original(deleted_finding, new_original, *, push_to_jira=None):
    if (
        not new_original
        or new_original.has_jira_issue
        or not jira_services.is_delete_sync_allowed(deleted_finding, push_to_jira=push_to_jira)
    ):
        return False

    jira_issue = jira_services.get_issue(deleted_finding)
    if not jira_issue:
        return False

    jira_instance = jira_services.get_instance(deleted_finding)
    if not jira_instance:
        return False

    jira_id = jira_issue.jira_id
    jira_instance_id = jira_instance.id
    comment = (
        f"DefectDojo finding {deleted_finding.id} was deleted. "
        f"This Jira issue was reassigned to finding {new_original.id}."
    )
    jira_services.reassign_issue_to_finding(jira_issue, new_original)
    jira_services.add_simple_comment_async(
        jira_id,
        jira_instance_id,
        comment,
    )
    push_reassigned_jira_status(deleted_finding, new_original.id)
    return True


def push_reassigned_jira_status(deleted_finding, new_original_id):
    """
    Push a reassigned Jira issue's new finding when its status differs from the deleted one's.

    The issue was kept in step with the deleted finding. The new original keeps its own status
    (reconfigure_duplicate_cluster), so an issue closed for a mitigated finding could otherwise
    sit on an active one, or an open issue on a mitigated one. Returns whether a push was queued.
    """
    new_original = Finding.objects.filter(id=new_original_id).first()
    if new_original is None:
        return False
    if (new_original.active, new_original.is_mitigated) == (deleted_finding.active, deleted_finding.is_mitigated):
        return False
    jira_services.push(new_original)
    return True


# can't use model to id here due to the queryset
# @dojo_async_task
# @app.task
def reconfigure_duplicate_cluster(original, cluster_outside):
    # when a finding is deleted, and is an original of a duplicate cluster, we have to chose a new original for the cluster
    # only look for a new original if there is one outside this test
    if original is None or cluster_outside is None or len(cluster_outside) == 0:
        return None

    if get_behaviour_setting("DUPLICATE_CLUSTER_CASCADE_DELETE"):
        # Don't delete here: the caller deletes the outside-scope duplicates itself
        # (prepare_duplicates_for_delete via bulk_delete_findings, finding_delete via a
        # locked queryset delete).
        return None
    logger.debug("reconfigure_duplicate_cluster: cluster_outside: %s", cluster_outside)
    # set new original to first finding in cluster (ordered by id)
    new_original = cluster_outside.order_by("id").first()
    if new_original:
        logger.debug("changing original of duplicate cluster %d to: %s:%s", original.id, new_original.id, new_original.title)

        # Use .update() to avoid triggering Finding.save() signals. The new original keeps its own
        # status: copying the deleted original's left it is_mitigated with no mitigation date.
        Finding.objects.filter(id=new_original.id).update(
            duplicate=False,
            duplicate_finding=None,
            active=PROMOTED_ORIGINAL_ACTIVE,
            **({"verified": PROMOTED_ORIGINAL_INHERITED_VERIFIED} if original.verified else {}),
        )
        new_original.found_by.set(original.found_by.all())

        # Re-point remaining duplicates to the new original in a single query
        cluster_outside.exclude(id=new_original.id).update(duplicate_finding=new_original)
        return new_original
    return None


def prepare_duplicates_for_delete(obj, *, preview_only=False):
    """
    Prepare duplicate clusters before deleting a Test, Engagement, Product, or Product_Type.

    Resets inside-scope duplicate FKs and reconfigures outside-scope clusters
    so that cascade_delete won't hit FK violations on the self-referential
    duplicate_finding field.

    When preview_only=True, no data is modified. Returns the count of outside-scope
    findings that would be deleted (non-zero only when DUPLICATE_CLUSTER_CASCADE_DELETE=True).
    """
    from dojo.utils import FINDING_SCOPE_FILTERS  # noqa: PLC0415 circular import

    scope_field = FINDING_SCOPE_FILTERS.get(type(obj))
    if scope_field is None:
        if not preview_only:
            logger.warning("prepare_duplicates_for_delete: unsupported object type %s", type(obj).__name__)
        return 0 if preview_only else None

    if preview_only:
        if not get_behaviour_setting("DUPLICATE_CLUSTER_CASCADE_DELETE"):
            return 0
        scope_ids_subquery = Finding.objects.filter(**{scope_field: obj}).values_list("id", flat=True)
        return Finding.objects.filter(
            duplicate_finding_id__in=scope_ids_subquery,
        ).exclude(id__in=scope_ids_subquery).count()

    logger.debug("prepare_duplicates_for_delete: %s %d", type(obj).__name__, obj.id)

    # Build scope as a subquery — never materialized into Python memory
    scope_ids_subquery = Finding.objects.filter(**{scope_field: obj}).values_list("id", flat=True)

    # Fix any transitive duplicate loops within scope before reconfiguring clusters.
    # Scoped to the deletion set to avoid a full-table self-join on large instances.
    fix_loop_duplicates(scope_qs=Finding.objects.filter(**{scope_field: obj}))

    if not scope_ids_subquery.exists():
        logger.debug("no findings in scope, nothing to prepare")
        return None

    # Bulk-reset inside-scope duplicates: single UPDATE instead of per-original mass_model_updater.
    # Clears the duplicate_finding FK so cascade_delete won't trip over dangling self-references.
    # Selected by the link alone, not by the duplicate flag: the chunked delete commits chunk by
    # chunk and leaves the rows of its own scope alone (resolve_inbound_duplicate_references),
    # so a link this pass skips, on a row whose flag is False, still points at its target when
    # the target's chunk commits, and that COMMIT fails the foreign key on every attempt.
    inside_reset_count = Finding.objects.filter(
        duplicate_finding_id__in=scope_ids_subquery,
        id__in=scope_ids_subquery,
    ).update(duplicate_finding=None, duplicate=False)
    logger.debug("bulk-reset %d inside-scope duplicates", inside_reset_count)

    # Reconfigure outside-scope duplicates: still per-original because each cluster
    # needs a new original chosen, status copied, and found_by updated.
    # Chunked with prefetch_related to bound memory while avoiding N+1 queries.
    originals_ids = (
        Finding.objects.filter(
            id__in=scope_ids_subquery,
            original_finding__in=Finding.objects.exclude(id__in=scope_ids_subquery),
        )
        .distinct()
        .values_list("id", flat=True)
        .iterator(chunk_size=500)
    )

    for chunk_ids in batched(originals_ids, 500, strict=False):
        for original in Finding.objects.filter(id__in=chunk_ids).prefetch_related("original_finding"):
            # Inside-scope duplicates were already unlinked by the bulk UPDATE above,
            # so original_finding.all() now only contains outside-scope duplicates.
            reconfigure_duplicate_cluster(original, original.original_finding.all())

    # When DUPLICATE_CLUSTER_CASCADE_DELETE=True, reconfigure_duplicate_cluster is a no-op.
    # Match legacy finding_delete(): delete outside-scope cluster members that point at
    # in-scope originals (duplicate_cluster.order_by("-id").delete()). Transitive duplicate
    # chains do not need a separate expansion pass — fix_loop_duplicates above normalizes them.
    if get_behaviour_setting("DUPLICATE_CLUSTER_CASCADE_DELETE"):
        outside_cascade_qs = Finding.objects.filter(
            duplicate_finding_id__in=scope_ids_subquery,
        ).exclude(id__in=scope_ids_subquery)
        outside_count = outside_cascade_qs.count()
        if outside_count:
            logger.debug(
                "cascade-delete %d outside-scope duplicate findings (DUPLICATE_CLUSTER_CASCADE_DELETE)",
                outside_count,
            )
            bulk_delete_findings(outside_cascade_qs, order_desc=True)
    else:
        outside_orphan_count = Finding.objects.filter(
            duplicate_finding_id__in=scope_ids_subquery,
        ).exclude(
            id__in=scope_ids_subquery,
        ).update(duplicate_finding=None, duplicate=False)
        if outside_orphan_count:
            logger.debug(
                "nulled %d outside-scope duplicate_finding references to prevent FK violation",
                outside_orphan_count,
            )

    return None


@receiver(pre_delete, sender=Test)
def test_pre_delete(sender, instance, **kwargs):
    logger.debug("test pre_delete, sender: %s instance: %s", to_str_typed(sender), to_str_typed(instance))
    prepare_duplicates_for_delete(instance)


@receiver(post_delete, sender=Test)
def test_post_delete(sender, instance, **kwargs):
    logger.debug("test post_delete, sender: %s instance: %s", to_str_typed(sender), to_str_typed(instance))


@receiver(pre_delete, sender=Engagement)
def engagement_pre_delete(sender, instance, **kwargs):
    logger.debug("engagement pre_delete, sender: %s instance: %s", to_str_typed(sender), to_str_typed(instance))
    prepare_duplicates_for_delete(instance)


@receiver(post_delete, sender=Engagement)
def engagement_post_delete(sender, instance, **kwargs):
    logger.debug("engagement post_delete, sender: %s instance: %s", to_str_typed(sender), to_str_typed(instance))


def bulk_clear_finding_m2m(finding_qs):
    """
    Bulk-clear M2M through tables for a queryset of findings.

    Must be called BEFORE cascade_delete since M2M through tables
    are not discovered by _meta.related_objects, and inside the same
    transaction as the delete it clears for -- see
    _bulk_delete_findings_internal for why the two cannot be separated.

    Special handling for FileUpload: deletes via ORM so the custom
    FileUpload.delete() fires and removes files from disk storage.
    Tags are handled via bulk_remove_all_tags to maintain tag counts.
    """
    from dojo.tags.utils import bulk_remove_all_tags  # noqa: PLC0415 circular import

    finding_ids = finding_qs.values_list("id", flat=True)

    # Collect FileUpload IDs before deleting through table entries
    file_ids = list(
        Finding.files.through.objects.filter(
            finding_id__in=finding_ids,
        ).values_list("fileupload_id", flat=True),
    )

    # Collect Note IDs before deleting through table entries
    note_ids = list(
        Finding.notes.through.objects.filter(
            finding_id__in=finding_ids,
        ).values_list("notes_id", flat=True),
    )

    # Remove tags with proper count maintenance
    bulk_remove_all_tags(Finding, finding_ids)

    # Auto-discover and delete M2M through tables — both forward (Finding._meta.many_to_many)
    # and reverse (other models with ManyToManyField pointing to Finding, e.g. Finding_Group.findings).
    # Forward M2M fields use field.remote_field.through, reverse use field.through.
    m2m_through_models = set()
    for field_info in Finding._meta.get_fields():
        if hasattr(field_info, "tag_options"):
            continue
        through = getattr(field_info, "through", None) or getattr(getattr(field_info, "remote_field", None), "through", None)
        if through is not None:
            m2m_through_models.add(through)

    for through_model in m2m_through_models:
        # Find the FK column that points to Finding
        fk_column = None
        for field in through_model._meta.get_fields():
            if hasattr(field, "related_model") and field.related_model is Finding:
                fk_column = field.column
                break
        if fk_column:
            count, _ = through_model.objects.filter(
                **{f"{fk_column}__in": finding_ids},
            ).delete()
            if count:
                logger.debug(
                    "bulk_clear_finding_m2m: deleted %d rows from %s",
                    count, through_model._meta.db_table,
                )

    # Delete FileUpload objects via ORM one-by-one so the custom
    # FileUpload.delete() method fires and removes files from disk storage.
    # Bulk deletion would orphan files on disk. File attachments are uncommon
    # so the per-object overhead is negligible in practice.
    if file_ids:
        for file_upload in FileUpload.objects.filter(id__in=file_ids).iterator():
            file_upload.delete()

    # Delete orphaned Notes
    if note_ids:
        Notes.objects.filter(id__in=note_ids).delete()


# A duplicate chain (A -> B -> C) is pathological; fix_loop_duplicates exists to repair
# them. The walk below therefore stops after a level or two in practice -- this bound only
# keeps a chain that loops entirely inside the delete set from looping here too.
MAX_DUPLICATE_CHAIN_DEPTH = 10


def _load_doomed_ancestors(chunk_ids, delete_scope_ids):
    """
    Map ``{doomed finding id: its duplicate_finding_id}`` for the chunk and its doomed ancestors.

    Only findings this run will delete are included, so ``id in`` the returned mapping is
    the test for "this ancestor is going away too" used by _resolve_surviving_root. The
    chunk itself is one query; each further level costs one more, and levels beyond the
    first only exist when a duplicate chain runs through the delete set.
    """
    parent_of_doomed = dict(
        Finding.objects.filter(id__in=chunk_ids).values_list("id", "duplicate_finding_id"),
    )
    frontier = {
        parent_id for parent_id in parent_of_doomed.values()
        if parent_id and parent_id not in parent_of_doomed
    }
    for _ in range(MAX_DUPLICATE_CHAIN_DEPTH):
        if not frontier:
            break
        next_level = dict(
            Finding.objects
            .filter(id__in=frontier)
            .filter(id__in=delete_scope_ids)
            .values_list("id", "duplicate_finding_id"),
        )
        if not next_level:
            break
        parent_of_doomed.update(next_level)
        frontier = {
            parent_id for parent_id in next_level.values()
            if parent_id and parent_id not in parent_of_doomed
        }
    return parent_of_doomed


def _resolve_surviving_root(start_id, parent_of_doomed):
    """Walk up through doomed ancestors; return the first id that outlives the delete, or None."""
    current = start_id
    seen = set()
    while current in parent_of_doomed:
        if current in seen:
            # Defensive: a reference loop entirely inside the delete set.
            return None
        seen.add(current)
        current = parent_of_doomed[current]
    return current  # A surviving finding id, or None when the chain dead-ends.


def lock_findings_for_delete(finding_ids):
    """
    Row-lock ``finding_ids`` FOR UPDATE, in id order, for the rest of the transaction.

    Deduplication locks each original FOR KEY SHARE before it writes a duplicate link to
    it (see dojo.finding.deduplication._drop_links_to_deleted_originals), and Postgres
    takes the same lock on the finding when it checks the deferred foreign key of any
    other row that references it; both conflict with FOR UPDATE. Taken as the chunk's
    first statement, before bulk_clear_finding_m2m, the cascade and
    resolve_inbound_duplicate_references read anything, this makes those reads final: a
    writer that already holds a lock on one of these findings commits first, and its rows
    are then visible to them; a writer that comes later waits for this delete to commit
    and then finds the finding gone.

    One statement ordered by id, like the dedup flush's lock, so the two cannot each hold
    a row the other is waiting for.
    """
    return list(
        Finding.objects
        .select_for_update()
        .filter(id__in=finding_ids)
        .order_by("id")
        .values_list("id", flat=True),
    )


def set_found_by_locking_finding_first(finding, found_by):
    """
    ``finding.found_by.set(found_by)``, in one transaction that locks the finding before any found_by row.

    The API writers that replace a finding's found_by go through here: the v2 and v3 create and the v2 and v3
    update. Other ``found_by.set()`` callers (copying a cluster's found_by to a new original, for one) do not.
    ``set()`` deletes the rows that were not requested (on a create, the one ``Finding.save()`` added for the test's
    type) and inserts the requested rows. Both stay locked until COMMIT, where Postgres checks the new rows'
    deferred foreign key with FOR KEY SHARE on the finding. The chunked bulk delete (the excess-duplicate delete,
    a test or engagement delete) takes the same two locks the other way round: the finding FOR UPDATE first
    (lock_findings_for_delete), then its found_by rows (bulk_clear_finding_m2m). Each then waited for the other
    and Postgres aborted one of them with "deadlock detected" (40P01), which failed the write.

    Taking FOR KEY SHARE on the finding first puts both in the same order. Whichever gets the finding first
    finishes, and the other waits for it rather than deadlocking: a delete that is first removes the finding,
    and the deferred foreign key then rejects this set() at COMMIT as for any other write to a deleted finding.
    FOR KEY SHARE is the lock the foreign-key check takes anyway, so it blocks nothing that check did not.

    ``clear()`` needs no lock: it only deletes rows, so its COMMIT checks no foreign key and never waits on the
    finding, and a delete waiting for its rows simply follows it.
    """
    with transaction.atomic():
        with connection.cursor() as cursor:
            cursor.execute(
                f"SELECT id FROM {connection.ops.quote_name(Finding._meta.db_table)} "
                "WHERE id = %s FOR KEY SHARE",
                [finding.id],
            )
        finding.found_by.set(found_by)


def resolve_inbound_duplicate_references(chunk_ids, delete_scope_ids):
    """
    Resolve ``duplicate_finding`` references into ``chunk_ids`` held by findings that survive.

    The duplicate_finding self-FK is ON DELETE DO_NOTHING and, like every Django FK on
    Postgres, DEFERRABLE INITIALLY DEFERRED. A surviving finding still pointing at a
    deleted one is therefore only rejected at COMMIT -- far from the code that wrote the
    reference, as an opaque constraint error that takes the whole chunk with it.

    Belongs inside the chunk's transaction for the same reason bulk_clear_finding_m2m
    does. Resolving once up front leaves every chunk after the first exposed: each chunk
    commits separately, so a reference written after that one pass -- deduplication of a
    concurrent import landing on an original this run has selected but not yet reached --
    survives into a later chunk's COMMIT. Running per chunk only narrows that window to
    this read and the chunk's COMMIT, so the chunk must be locked with
    lock_findings_for_delete first: deduplication locks an original before linking to it,
    so once the chunk is locked no new reference into it can be committed until the
    delete has.

    Only findings outside ``delete_scope_ids`` are touched: a reference from one doomed
    finding to another goes away with the row that holds it.

    Each survivor is re-pointed at its chain's first ancestor outside the delete set, and
    promoted to an original (``duplicate_finding = None, duplicate = False``, its own status:
    ``PROMOTED_ORIGINAL_ACTIVE``) when the
    chain dead-ends inside it or circles back to the survivor -- mirroring how
    fix_loop_duplicates treats parentless duplicates rather than fabricating a self-loop.

    Returns the number of survivors whose reference was resolved.
    """
    survivors = list(
        Finding.objects
        .filter(duplicate_finding_id__in=chunk_ids)
        .exclude(id__in=delete_scope_ids)
        .values_list("id", "duplicate_finding_id"),
    )
    if not survivors:
        return 0

    parent_of_doomed = _load_doomed_ancestors(chunk_ids, delete_scope_ids)

    repoint_groups = defaultdict(list)  # surviving root id -> [survivor ids]
    promote_ids = []
    for survivor_id, parent_id in survivors:
        root_id = _resolve_surviving_root(parent_id, parent_of_doomed)
        if root_id is None or root_id == survivor_id:
            promote_ids.append(survivor_id)
        else:
            repoint_groups[root_id].append(survivor_id)

    # The walk trusts the rows it read; confirm each root really is still there and out of
    # scope before pointing anything at it, so an already-inconsistent graph degrades to a
    # promote instead of a fresh dangling reference.
    if repoint_groups:
        live_root_ids = set(
            Finding.objects
            .filter(id__in=list(repoint_groups))
            .exclude(id__in=delete_scope_ids)
            .values_list("id", flat=True),
        )
        for root_id in list(repoint_groups):
            if root_id not in live_root_ids:
                promote_ids.extend(repoint_groups.pop(root_id))

    deduplicationLogger.warning(
        "bulk delete: resolving %d inbound duplicate reference(s) (%d re-pointed, %d promoted to original)",
        len(survivors), len(survivors) - len(promote_ids), len(promote_ids),
    )

    for root_id, survivor_ids in repoint_groups.items():
        Finding.objects.filter(id__in=survivor_ids).update(duplicate_finding_id=root_id)
    if promote_ids:
        # Like reconfigure_duplicate_cluster: a survivor whose deleted original was verified stays verified.
        parent_of = dict(survivors)
        verified_parents = set(
            Finding.objects
            .filter(id__in={parent_of[survivor_id] for survivor_id in promote_ids}, verified=True)
            .values_list("id", flat=True),
        )
        inherit_verified = [survivor_id for survivor_id in promote_ids if parent_of[survivor_id] in verified_parents]
        Finding.objects.filter(id__in=promote_ids).update(
            duplicate_finding=None,
            duplicate=False,
            active=PROMOTED_ORIGINAL_ACTIVE,
            **({"verified": Case(
                When(id__in=inherit_verified, false_p=False, then=Value(True)),  # noqa: FBT003
                default=F("verified"),
            )} if inherit_verified else {}),
        )

    return len(survivors)


def lock_inbound_duplicate_references_or_skip(doomed_ids):
    """
    Lock, without waiting, every finding resolve_inbound_duplicate_references will write for ``doomed_ids``.

    For a delete that may leave a finding for a later run (the excess-duplicate task), after it has
    locked ``doomed_ids`` themselves. Returns the doomed ids that can be deleted now, in id order:
    those whose surviving inbound duplicates are locked FOR NO KEY UPDATE (the lock their UPDATE
    takes) and whose new roots are locked FOR KEY SHARE (the lock the deferred foreign key check of
    that UPDATE takes at COMMIT). Both use SKIP LOCKED, so this never waits. A doomed finding with a
    survivor or root that another transaction holds is left out, and so is left for a later run, as
    the task already does for a doomed finding another transaction holds.

    Without it, the delete held the doomed finding FOR UPDATE and then waited on the survivor in
    resolve_inbound_duplicate_references. A writer that held the survivor and then needed the doomed
    finding (an UPDATE of both, or a child row pointing at it) waited on the delete, and Postgres
    aborted one of them with "deadlock detected ... while updating tuple ... in relation dojo_finding".
    No fixed lock order avoids that: taking the survivors and roots in one id-ordered statement still
    waits on the survivor while holding the doomed row, and then also deadlocks with a writer that
    updates the survivor and then its root. Only not waiting does.

    Leaving a doomed finding out turns it into a survivor of anything still doomed that it points at,
    so the survivors are worked out again until nothing more is left out. Each pass only shrinks the
    set; in the usual case (no finding points at an excess duplicate) the first query returns nothing.
    """
    scope = set(doomed_ids)
    # Two lock strengths, kept apart. A survivor is rewritten, so it counts only once it is held FOR NO KEY
    # UPDATE (or FOR UPDATE: the caller holds the doomed findings so). A root only needs FOR KEY SHARE, which a
    # writer's UPDATE does not conflict with, so a finding held as a root is not thereby held as a survivor:
    # one finding can be both (S -> D1 -> R -> D2 -> O, with D1 and D2 doomed), and counting its KEY SHARE for
    # its survivor role left the delete waiting on it in resolve_inbound_duplicate_references.
    held_for_update = set(scope)
    held_for_key_share = set()
    for _ in range(len(scope) + 1):
        survivors = list(
            Finding.objects
            .filter(duplicate_finding_id__in=scope)
            .exclude(id__in=scope)
            .values_list("id", "duplicate_finding_id"),
        )
        if not survivors:
            break
        parent_of_doomed = _load_doomed_ancestors(list(scope), list(scope))
        root_of = {survivor_id: _resolve_surviving_root(parent_id, parent_of_doomed) for survivor_id, parent_id in survivors}
        survivor_ids = {survivor_id for survivor_id, _ in survivors}
        root_ids = {root_id for survivor_id, root_id in root_of.items() if root_id is not None and root_id != survivor_id}
        held_for_update |= _lock_skip_locked(survivor_ids - held_for_update, "FOR NO KEY UPDATE")
        held_for_key_share |= _lock_skip_locked(root_ids - held_for_update - held_for_key_share, "FOR KEY SHARE")
        # A root that no longer exists is not busy: resolve_inbound_duplicate_references promotes its survivors instead.
        missing_roots = root_ids - held_for_update - held_for_key_share
        busy_roots = set(Finding.objects.filter(id__in=missing_roots).values_list("id", flat=True)) if missing_roots else set()
        blocked = {
            parent_id for survivor_id, parent_id in survivors
            if survivor_id not in held_for_update or root_of[survivor_id] in busy_roots
        }
        if not blocked:
            break
        deduplicationLogger.info(
            "bulk delete: leaving %d finding(s) for a later run: another transaction holds a finding pointing at them",
            len(blocked),
        )
        scope -= blocked
    return sorted(scope)


def _lock_skip_locked(finding_ids, lock_clause):
    """Lock what can be locked now of ``finding_ids`` (id order, SKIP LOCKED); return the ids locked."""
    if not finding_ids:
        return set()
    with connection.cursor() as cursor:
        cursor.execute(
            f"SELECT id FROM {connection.ops.quote_name(Finding._meta.db_table)} "
            f"WHERE id = ANY(%s) ORDER BY id {lock_clause} SKIP LOCKED",
            [sorted(finding_ids)],
        )
        return {row[0] for row in cursor.fetchall()}


# A synchronous bulk delete that loses a concurrency race (deadlock or serialization
# failure) rolls the offending chunk back and would otherwise surface as a 500 to the
# caller. Retry that chunk a few times, mirroring async_delete_task's backstop for the
# background cascade deletes that deterministic lock ordering cannot fully rule out.
BULK_DELETE_RETRY_DELAY = 0.5  # seconds before the first retry of a chunk; doubled each attempt
BULK_DELETE_MAX_CONFLICT_RETRIES = 3


def _bulk_delete_findings_internal(finding_qs, chunk_size=1000, *, order_desc=False):
    """
    Delete findings and all related objects efficiently. Including any related object in Dojo-Pro

    Sends the pre_bulk_delete signal, then per chunk clears the chunk's M2M through
    tables (not discovered by _meta.related_objects) and uses cascade_delete for all
    FK relations via raw SQL.
    Chunked with per-chunk transaction.atomic() for crash safety.

    The M2M clear belongs inside the chunk's transaction, next to the delete it
    protects. Clearing once up front for the whole queryset left every chunk after
    the first exposed: each chunk commits separately, so a through row written after
    that one pass -- a note added, a finding re-tagged by a concurrent import --
    survived into its chunk's COMMIT, where the through table's foreign key rejected
    it. Django declares those keys DEFERRABLE INITIALLY DEFERRED, so the failure
    landed at COMMIT rather than at the delete, and the caller saw an opaque
    constraint error naming an internal table. Per chunk, the through rows and the
    findings they point at go in one transaction and no such window exists.

    Inbound duplicate_finding references are resolved the same way and for the same
    reason -- see resolve_inbound_duplicate_references. Doing it here rather than in each
    caller covers every entry point to the chunked delete, not just the one that first
    hit the constraint.

    Clearing inside the chunk's transaction is not enough on its own: a concurrent
    writer that commits a child or through row (a found_by row from an import, a
    duplicate link from a dedup flush) after the clear and before the chunk's COMMIT
    still leaves a reference the COMMIT rejects. So the first statement of each chunk
    row-locks the chunk's findings FOR UPDATE (lock_findings_for_delete), before any
    child, through or tag row is touched. Every row referencing a finding is checked
    against it with FOR KEY SHARE on the dojo_finding row -- by Postgres when it checks
    the deferred foreign key at the writer's COMMIT, or explicitly by the dedup flush --
    and that conflicts with FOR UPDATE. A writer that committed before the lock is seen
    by the clear that follows it; one that has not yet committed queues behind the
    chunk and then finds the finding gone. Any writer of a row referencing a finding
    can therefore serialize against this delete by taking FOR KEY SHARE on the
    dojo_finding row in the same transaction as its insert; taking it before its other
    row locks also keeps it from ever holding a row the chunk still has to take.

    When order_desc is True, findings are processed highest id first (matches
    finding_delete: duplicate_cluster.order_by("-id").delete()) so self-FK
    duplicate chains delete children before parents.
    """
    from dojo.signals import pre_bulk_delete_findings  # noqa: PLC0415 circular import
    from dojo.utils_cascade_delete import (  # noqa: PLC0415 circular import
        cascade_delete_related_objects,
        execute_delete_sql,
    )

    pre_bulk_delete_findings.send(sender=Finding, finding_qs=finding_qs)
    ordered_qs = finding_qs.order_by("-id") if order_desc else finding_qs.order_by("id")
    # Kept as a subquery so the full delete scope never materializes in Python; it is only
    # needed to tell a surviving finding from one this run is about to remove.
    delete_scope_ids = finding_qs.order_by().values_list("id", flat=True)
    for chunk_num, chunk_ids in enumerate(
        batched(
            ordered_qs.values_list("id", flat=True).iterator(chunk_size=chunk_size),
            chunk_size,
            strict=False,
        ),
        start=1,
    ):
        chunk_qs = Finding.objects.filter(id__in=chunk_ids)
        for attempt in range(BULK_DELETE_MAX_CONFLICT_RETRIES + 1):
            try:
                with transaction.atomic():
                    # First statement of the chunk: see the docstring for why the lock has to
                    # come before any child or through row is cleared.
                    lock_findings_for_delete(chunk_ids)
                    bulk_clear_finding_m2m(chunk_qs)
                    cascade_delete_related_objects(Finding, chunk_qs, skip_relations={Finding}, skip_m2m_for={Finding})
                    resolve_inbound_duplicate_references(chunk_ids, delete_scope_ids)
                    execute_delete_sql(chunk_qs)
            except OperationalError as exc:
                # A deadlock or serialization failure aborts and rolls the whole chunk
                # transaction back, so the aborted work is not wrong -- only undone -- and
                # re-running the chunk is safe. Earlier chunks already committed and are
                # untouched. Only transient conflicts are retried; anything else (a
                # statement timeout, a dropped connection) re-raises at once, as does a
                # conflict that survives every attempt. Without this backstop a delete
                # overlapping a concurrent import or dedup returns a 500 to the caller.
                if not is_transient_db_conflict(exc) or attempt == BULK_DELETE_MAX_CONFLICT_RETRIES:
                    raise
                backoff = BULK_DELETE_RETRY_DELAY * (2 ** attempt)
                logger.warning(
                    "bulk_delete_findings: transient DB conflict on chunk %d, retry %d/%d in %.1fs: %s",
                    chunk_num, attempt + 1, BULK_DELETE_MAX_CONFLICT_RETRIES, backoff, exc,
                )
                sleep(backoff)
            else:
                break
        logger.info(
            "bulk_delete_findings: deleted chunk %d (%d findings)",
            chunk_num, len(chunk_ids),
        )


def bulk_delete_findings(finding_qs, chunk_size=1000, cascade_root=None, *, order_desc=False, preview_only=False):
    """
    Entry point; may delegate to Pro via settings.BULK_DELETE_FINDINGS_METHOD.

    cascade_root: optional dict describing the top-level object whose cascade triggered
    this bulk delete (e.g. {"model": "dojo.engagement", "pk": 9}). Ignored by OSS
    when no custom method is configured.

    preview_only: when True, return a ``{product_id: finding_count}`` dict without deleting anything.
    """
    from dojo.utils import get_custom_method  # noqa: PLC0415 circular import

    if fn := get_custom_method("BULK_DELETE_FINDINGS_METHOD"):
        return fn(
            finding_qs,
            chunk_size=chunk_size,
            cascade_root=cascade_root,
            order_desc=order_desc,
            preview_only=preview_only,
        )
    if preview_only:
        return None
    return _bulk_delete_findings_internal(finding_qs, chunk_size=chunk_size, order_desc=order_desc)


def fix_loop_duplicates(scope_qs=None):
    """Due to bugs in the past and even currently when under high parallel load, there can be transitive duplicates."""
    """ i.e. A -> B -> C. This can lead to problems when deleting findingns, performing deduplication, etc """
    # Build base queryset without selecting full rows to minimize memory
    base_qs = Finding.objects.filter(duplicate_finding__isnull=False, original_finding__isnull=False)
    if scope_qs is not None:
        base_qs = base_qs.filter(id__in=scope_qs.values_list("id", flat=True))

    # Use COUNT(*) at the DB instead of materializing the queryset
    loop_count = base_qs.count()

    if loop_count > 0:
        deduplicationLogger.warning("fix_loop_duplicates: found %d findings with duplicate loops", loop_count)
        # Stream IDs only in descending order to avoid loading full Finding rows
        for find_id in base_qs.order_by("-id").values_list("id", flat=True).iterator(chunk_size=1000):
            deduplicationLogger.warning("fix_loop_duplicates: fixing loop for finding %d", find_id)
            removeLoop(find_id, 50)

        new_originals_qs = Finding.objects.filter(duplicate_finding__isnull=True, duplicate=True)
        if scope_qs is not None:
            new_originals_qs = new_originals_qs.filter(id__in=scope_qs.values_list("id", flat=True))
        for f in new_originals_qs:
            deduplicationLogger.info(f"New Original: {f.id}")
            f.duplicate = False
            super(Finding, f).save(skip_validation=True)

        recheck_qs = Finding.objects.filter(duplicate_finding__isnull=False, original_finding__isnull=False)
        if scope_qs is not None:
            recheck_qs = recheck_qs.filter(id__in=scope_qs.values_list("id", flat=True))
        loop_count = recheck_qs.count()
        deduplicationLogger.info(f"{loop_count} Finding found which still has Loops, please run fix loop duplicates again")
    return loop_count


def removeLoop(finding_id, counter):
    # NOTE: This function is recursive and does per-finding DB queries without prefetching.
    # It could be optimized to load the duplicate graph as ID pairs in memory and process
    # in bulk, but loops are rare (only from past bugs or high parallel load) so the
    # current implementation is acceptable.
    # get latest status
    #
    # Every id reaching this function was read earlier -- fix_loop_duplicates streams candidate
    # ids through a cursor, and the recursion below walks ids off a queryset -- so the row can
    # already be deleted by the time it is fetched. Callers run alongside deletes (the delete
    # path itself calls in through prepare_duplicates_for_delete), so get() turned that ordinary
    # race into a Finding.DoesNotExist that aborted the caller. A row that is gone has no loop
    # left to repair, so skip it and let the run continue with the remaining candidates.
    finding = Finding.objects.filter(id=finding_id).first()
    if finding is None:
        deduplicationLogger.debug("removeLoop: finding %s no longer exists, skipping", finding_id)
        return
    real_original = finding.duplicate_finding

    if not real_original or real_original is None:
        # loop fully removed
        return

    # duplicate of itself -> clear duplicate status
    if finding_id == real_original.id:
        # loop fully removed
        finding.duplicate_finding = None
        # duplicate remains True, will be set to False in fix_loop_duplicates (and logged as New Original?).
        super(Finding, finding).save(skip_validation=True)
        return

    # Only modify the findings if the original ID is lower to get the oldest finding as original
    if (real_original.id > finding_id) and (real_original.duplicate_finding is not None):
        # If not, swap them around
        tmp = finding_id
        finding_id = real_original.id
        # Same race as the fetch above: both rows were read moments ago, but nothing holds
        # them, so re-read defensively rather than letting one vanish take out the caller.
        real_original = Finding.objects.filter(id=tmp).first()
        finding = Finding.objects.filter(id=finding_id).first()
        if real_original is None or finding is None:
            deduplicationLogger.debug(
                "removeLoop: finding %s or %s no longer exists, skipping", tmp, finding_id,
            )
            return

    if real_original in finding.original_finding.all():
        # remove the original from the duplicate list if it is there
        finding.original_finding.remove(real_original)
        super(Finding, finding).save(skip_validation=True)
    if counter <= 0:
        # Maximum recursion depth as safety method to circumvent recursion here
        return
    for f in finding.original_finding.all():
        # for all duplicates set the original as their original, get rid of self in between
        f.duplicate_finding = real_original
        super(Finding, f).save(skip_validation=True)
        super(Finding, real_original).save(skip_validation=True)
        removeLoop(f.id, counter - 1)


def add_locations(finding, form, *, replace=False):
    # TODO: Delete this after the move to Locations
    if not locations_enabled():
        added_endpoints = save_endpoints_to_add(form.endpoints_to_add_list, finding.test.engagement.product)
        endpoint_ids = [endpoint.id for endpoint in added_endpoints]

        form_endpoints = form.cleaned_data.get("endpoints", Endpoint.objects.none())
        new_endpoints = Endpoint.objects.filter(id__in=endpoint_ids)
        if replace:
            finding.endpoints.set(form_endpoints | new_endpoints)
        else:
            finding.endpoints.set(form_endpoints | new_endpoints | finding.endpoints.all())

        for endpoint in finding.endpoints.all():
            _eps, _created = Endpoint_Status.objects.get_or_create(
                finding=finding,
                endpoint=endpoint, defaults={"date": form.cleaned_data["date"] or timezone.now()})

        return set(finding.endpoints.all())

    added_locations = save_locations_to_add(form.endpoints_to_add_list)
    location_ids = [abstract_location.location.id for abstract_location in added_locations]

    new_locations = Location.objects.filter(id__in=location_ids)
    form_locations = form.cleaned_data.get("endpoints", Location.objects.none())

    if date := form.cleaned_data.get("date"):
        audit_time = timezone.make_aware(datetime(date.year, date.month, date.day))
    else:
        audit_time = timezone.now()

    locations_to_associate = (form_locations | new_locations).distinct()

    for location in locations_to_associate:
        location.associate_with_finding(finding, audit_time=audit_time)

    return set(locations_to_associate)


def sanitize_vulnerability_ids(vulnerability_ids):
    """Remove undisired vulnerability id values"""
    return [x for x in vulnerability_ids if x.strip()]


def save_vulnerability_ids(finding, vulnerability_ids, *, delete_existing: bool = True):
    # Remove duplicates and empty/whitespace IDs
    vulnerability_ids = list(dict.fromkeys(vulnerability_ids))
    vulnerability_ids = sanitize_vulnerability_ids(vulnerability_ids)

    # Persist the Vulnerability entity + FindingVulnerabilityReference rows.
    # Callers can set delete_existing=False when they know there are no existing IDs
    # to avoid an unnecessary delete query (e.g., for new findings).
    persist_for_finding(finding, vulnerability_ids, delete_existing=delete_existing)

    # Set CVE
    if vulnerability_ids:
        finding.cve = vulnerability_ids[0]
    else:
        finding.cve = None


def save_cwes(finding, *, delete_existing: bool = True):
    """
    Persist the finding's CWEs as Finding_CWE rows.

    The primary Finding.cwe plus any parser-supplied unsaved_cwes, stored as canonical CWE-<n>
    strings. CWE is a weakness class, kept separate from vulnerability ids.
    """
    cwe_values = finding_cwe_labels(finding.cwe, getattr(finding, "unsaved_cwes", None))

    if delete_existing:
        Finding_CWE.objects.filter(finding=finding).delete()

    Finding_CWE.objects.bulk_create(
        [Finding_CWE(finding=finding, cwe=cwe) for cwe in cwe_values],
        ignore_conflicts=True,
    )


def save_vulnerability_ids_template(finding_template, vulnerability_ids):
    """Save vulnerability IDs as newline-separated string in TextField."""
    # Remove duplicates and empty strings
    vulnerability_ids = list(dict.fromkeys([vid.strip() for vid in vulnerability_ids if vid.strip()]))

    # Save as newline-separated string
    finding_template.vulnerability_ids_text = "\n".join(vulnerability_ids) if vulnerability_ids else None

    # Set CVE for backward compatibility
    if vulnerability_ids:
        finding_template.cve = vulnerability_ids[0]
    else:
        finding_template.cve = None

    finding_template.save()


def save_endpoints_template(finding_template, endpoint_urls):
    """Save endpoint URLs as newline-separated string in TextField."""
    # Remove duplicates and empty strings
    endpoint_urls = list(dict.fromkeys([url.strip() for url in endpoint_urls if url.strip()]))
    # Save as newline-separated string
    finding_template.endpoints_text = "\n".join(endpoint_urls) if endpoint_urls else None
    finding_template.save()


def copy_template_fields_to_finding(
    finding,
    template,
    form_data=None,
    user=None,
    *,
    copy_vulnerability_ids=True,
    copy_endpoints=True,
    copy_notes=True,
):
    """
    Copy fields from Finding_Template to Finding.

    Args:
        finding: Finding instance to update
        template: Finding_Template instance (source)
        form_data: Optional dict of form cleaned_data (if provided, uses form values instead of template)
        user: User instance (required for notes)
        copy_vulnerability_ids: Whether to copy vulnerability IDs (default True)
        copy_endpoints: Whether to copy endpoints (default True)
        copy_notes: Whether to copy notes (default True)

    """
    # Helper to get value from form_data or template
    def get_value(field_name, default=None):
        if form_data and field_name in form_data:
            value = form_data.get(field_name)
            # Handle None checks for boolean/optional fields
            if value is not None or field_name not in form_data:
                return value
        return getattr(template, field_name, default)

    # Copy CVSS fields
    cvssv3 = get_value("cvssv3")
    if cvssv3:
        finding.cvssv3 = cvssv3
    cvssv3_score = get_value("cvssv3_score")
    if cvssv3_score is not None:
        finding.cvssv3_score = cvssv3_score
    cvssv4 = get_value("cvssv4")
    if cvssv4:
        finding.cvssv4 = cvssv4
    cvssv4_score = get_value("cvssv4_score")
    if cvssv4_score is not None:
        finding.cvssv4_score = cvssv4_score

    # Copy remediation planning fields
    fix_available = get_value("fix_available")
    if fix_available is not None:
        finding.fix_available = fix_available
    fix_version = get_value("fix_version")
    if fix_version:
        finding.fix_version = fix_version
    planned_remediation_version = get_value("planned_remediation_version")
    if planned_remediation_version:
        finding.planned_remediation_version = planned_remediation_version
    effort_for_fixing = get_value("effort_for_fixing")
    if effort_for_fixing:
        finding.effort_for_fixing = effort_for_fixing

    # Copy technical details fields
    steps_to_reproduce = get_value("steps_to_reproduce")
    if steps_to_reproduce:
        finding.steps_to_reproduce = steps_to_reproduce
    severity_justification = get_value("severity_justification")
    if severity_justification:
        finding.severity_justification = severity_justification
    component_name = get_value("component_name")
    if component_name:
        finding.component_name = component_name
    component_version = get_value("component_version")
    if component_version:
        finding.component_version = component_version

    # Copy vulnerability IDs
    if copy_vulnerability_ids:
        if form_data and "vulnerability_ids" in form_data:
            # Split form data (space or newline separated)
            vulnerability_ids = form_data["vulnerability_ids"]
            if isinstance(vulnerability_ids, str):
                vulnerability_ids = vulnerability_ids.split()
            save_vulnerability_ids(finding, vulnerability_ids, delete_existing=True)
        elif template.vulnerability_ids:
            save_vulnerability_ids(finding, template.vulnerability_ids, delete_existing=False)

    # Copy endpoints
    if copy_endpoints:
        endpoint_urls = None
        if form_data and form_data.get("endpoints"):
            # Parse from form data (newline-separated string)
            endpoint_urls = [url.strip() for url in form_data["endpoints"].split("\n") if url.strip()]
        elif template.endpoints:
            # Parse from template (list or newline-separated string)
            if isinstance(template.endpoints, list):
                endpoint_urls = template.endpoints
            else:
                endpoint_urls = [url.strip() for url in template.endpoints.split("\n") if url.strip()]

        if endpoint_urls:
            product = finding.test.engagement.product
            for endpoint_url in endpoint_urls:
                try:
                    if locations_enabled():
                        saved_url = URL.create_location_from_value(endpoint_url)
                        saved_url.location.associate_with_finding(finding)
                    else:
                        # TODO: Delete this after the move to Locations
                        endpoint = Endpoint.from_uri(endpoint_url)
                        ep, _ = endpoint_get_or_create(
                            protocol=endpoint.protocol,
                            host=endpoint.host,
                            port=endpoint.port,
                            path=endpoint.path,
                            query=endpoint.query,
                            fragment=endpoint.fragment,
                            product=product,
                        )
                        Endpoint_Status.objects.get_or_create(
                            finding=finding,
                            endpoint=ep,
                            defaults={"date": finding.date or timezone.now()},
                        )
                except Exception as e:
                    logger.warning(f"Failed to parse endpoint URL '{endpoint_url}': {e}")

    # Copy notes
    if copy_notes and user:
        notes_content = None
        if form_data and form_data.get("notes"):
            notes_content = form_data["notes"]
        elif template.notes:
            notes_content = template.notes

        if notes_content:
            note = Notes(
                entry=notes_content,
                author=user,
                date=timezone.now(),
                private=False,
            )
            note.save()
            finding.notes.add(note)


def normalize_datetime(value):
    """Ensure value is timezone-aware datetime."""
    if value:
        if not isinstance(value, datetime):
            value = datetime.combine(value, datetime.min.time())
        # Make timezone-aware if naive
        if is_naive(value):
            value = make_aware(value)
    return value


def _create_note_if_provided(
    finding,
    note_entry,
    *,
    user=None,
    note_type=None,
    note_date=None,
):
    """
    Create a note for the finding when content is provided. Returns the note or None.
    Note author defaults to finding.last_reviewed_by
    """
    if not note_entry:
        return None

    new_note = Notes.objects.create(
        entry=note_entry,
        author=user or finding.last_reviewed_by,
        note_type=note_type,
        date=note_date,
    )
    finding.notes.add(new_note)
    return new_note


def _save_finding_with_jira_sync(finding, *, new_note=None):
    """Persist finding and apply JIRA sync behavior used by finding status actions."""
    push_to_jira = False
    finding_in_group = finding.has_finding_group
    jira_issue_exists = finding.has_jira_issue or (
        finding.finding_group and finding.finding_group.has_jira_issue
    )
    jira_instance = jira_services.get_instance(finding)
    jira_project = jira_services.get_project(finding)

    if jira_issue_exists:
        push_to_jira = (
            jira_services.is_push_all_issues(finding)
            or (jira_instance and jira_instance.finding_jira_sync)
        )
        if new_note and (getattr(jira_project, "push_notes", False) or push_to_jira) and not finding_in_group:
            jira_services.add_comment(finding, new_note, force_push=True)

    finding.save(push_to_jira=(push_to_jira and not finding_in_group))
    if push_to_jira and finding_in_group:
        jira_services.push(finding.finding_group)


def close_finding(
    *,
    finding,
    user,
    is_mitigated,
    mitigated,
    mitigated_by,
    false_p,
    out_of_scope,
    duplicate,
    note_entry=None,
    note_type=None,
) -> None:
    """
    Shared close logic used by UI and API.

    Handles status updates, endpoint statuses, risk acceptance, external issues,
    JIRA sync, and notification.
    """
    # Core status updates
    finding.is_mitigated = is_mitigated
    current_time = now()
    mitigated_date = normalize_datetime(mitigated) or current_time
    finding.mitigated = mitigated_date
    finding.mitigated_by = mitigated_by or user
    finding.active = False
    finding.false_p = bool(false_p)
    finding.out_of_scope = bool(out_of_scope)
    finding.duplicate = bool(duplicate)
    finding.under_review = False
    # Closing ends any open peer review, so the requester/reviewer record has
    # to go with it. Leaving them set strands the review: the finding no
    # longer offers "Clear Review" (that action is gated on under_review), yet
    # it still reports reviewers, so queue views built on the reviewers M2M
    # keep surfacing work nobody can act on.
    finding.review_requested_by = None
    finding.last_reviewed = mitigated_date
    finding.last_reviewed_by = user

    # Create note if provided
    new_note = _create_note_if_provided(
        finding,
        note_entry,
        note_type=note_type,
        note_date=mitigated_date,
    )

    # Risk acceptance. Before the endpoint statuses: unaccepting reopens them, so it has to run
    # first for the close to leave them mitigated.
    ra_helper.risk_unaccept(user, finding, perform_save=False)

    if locations_enabled():
        # Related locations
        for ref in finding.locations.all():
            ref.set_status(FindingLocationStatus.Mitigated, finding.mitigated_by, mitigated_date)
    else:
        # TODO: Delete this after the move to Locations
        # Endpoint statuses
        for status in finding.status_finding.all():
            status.mitigated_by = finding.mitigated_by
            status.mitigated_time = mitigated_date
            status.mitigated = True
            status.last_modified = current_time
            status.save()

    # External issues (best effort)
    close_external_issue(finding.id, "Closed by defectdojo", "github")

    _save_finding_with_jira_sync(finding, new_note=new_note)

    # Cleared after the save: the M2M write hits the DB immediately, so doing
    # it earlier would drop the reviewers even if the save above raised.
    finding.reviewers.clear()

    # Notification
    create_notification(
        event="finding_closed",
        title=f"Closing of {finding.title}",
        finding=finding,
        description=f'The finding "{finding.title}" was closed by {user}',
        url=reverse("view_finding", args=(finding.id,)),
    )


def verify_finding(
    *,
    finding,
    user,
    note_entry=None,
    note_type=None,
) -> None:
    """Shared verify logic used by UI and API."""
    verification_time = now()

    finding.verified = True
    finding.last_reviewed = verification_time
    finding.last_reviewed_by = user
    finding.last_status_update = verification_time

    new_note = _create_note_if_provided(
        finding,
        note_entry,
        note_type=note_type,
        note_date=verification_time,
    )

    _save_finding_with_jira_sync(finding, new_note=new_note)
