import contextlib
import inspect
import ipaddress
import logging
from collections.abc import Iterator
from dataclasses import dataclass
from operator import attrgetter

import hyperlink
from django.conf import settings
from django.db import connection, transaction
from django.db.models import Prefetch, prefetch_related_objects
from django.db.models.query_utils import Q

from dojo.celery import app
from dojo.location.feature import locations_enabled
from dojo.location.queries import location_prefetch_lookups
from dojo.models import Endpoint_Status, Finding, System_Settings
from dojo.vulnerability.queries import vulnerability_id_prefetch

logger = logging.getLogger(__name__)
deduplicationLogger = logging.getLogger("dojo.specific-loggers.deduplication")

# Candidates are streamed in chunks of this many findings rather than materialised in one go.
# Each chunk is fetched through a server-side cursor and gets its own round of prefetch
# queries, so neither the raw result set nor a single prefetch has to span every candidate.
DEDUPE_CANDIDATE_CHUNK_SIZE = 1000


def get_finding_models_for_deduplication(finding_ids):
    """
    Load findings with optimal prefetching for deduplication operations.
    This avoids N+1 queries when accessing test, engagement, product, endpoints, and original_finding.

    Args:
        finding_ids: A list of Finding IDs

    Returns:
        A list of Finding models with related objects prefetched

    """
    if not finding_ids:
        logger.debug("get_finding_models_for_deduplication called with no finding_ids")
        return []

    # are_locations_duplicates reads the new finding's locations (V3) or endpoints (V2)
    # once per candidate pair, so the pair loop N+1s unless the right relation is
    # prefetched here. location_prefetch_lookups() is the single definition of that relation.
    return list(
        Finding.objects.filter(id__in=finding_ids)
        .only(*Finding.DEDUPLICATION_FIELDS)
        .select_related("test", "test__engagement", "test__engagement__product", "test__test_type")
        .prefetch_related(
            *location_prefetch_lookups(),
            # Prefetch duplicates of each finding to avoid N+1 when set_duplicate iterates
            Prefetch(
                "original_finding",
                queryset=Finding.objects.only("id", "duplicate_finding_id").order_by("-id"),
            ),
        ),
    )


@app.task
def do_dedupe_finding_task(new_finding_id, *args, **kwargs):
    # Same loader as the batch task: are_locations_duplicates walks locations (V3) /
    # endpoints (V2) per candidate pair, which N+1s on an unprefetched instance.
    findings = get_finding_models_for_deduplication([new_finding_id])
    if not findings:
        logger.debug(f"no finding found for deduplication with ID: {new_finding_id}")
        return None
    return do_dedupe_finding_task_internal(findings[0], *args, **kwargs)


@app.task
def do_dedupe_batch_task(finding_ids, *args, **kwargs):
    """
    Async task to deduplicate a batch of findings. The findings are assumed to be in the same test.
    Similar to post_process_findings_batch but focused only on deduplication.
    """
    # Load findings with proper prefetching
    findings = get_finding_models_for_deduplication(finding_ids)

    if not findings:
        logger.debug(f"no findings found for batch deduplication with IDs: {finding_ids}")
        return

    # Batch dedupe
    dedupe_batch_of_findings(findings)


def do_dedupe_finding_task_internal(new_finding, *args, **kwargs):
    from dojo.utils import get_custom_method  # noqa: PLC0415 -- circular import
    if dedupe_method := get_custom_method("FINDING_DEDUPE_METHOD"):
        return dedupe_method(new_finding, *args, **kwargs)

    try:
        enabled = System_Settings.objects.get(no_cache=True).enable_deduplication
    except System_Settings.DoesNotExist:
        logger.warning("system settings not found")
        enabled = False

    if enabled:
        deduplicationLogger.debug("dedupe for: " + str(new_finding.id)
                    + ":" + str(new_finding.title))
        deduplicationAlgorithm = new_finding.test.deduplication_algorithm
        deduplicationLogger.debug("deduplication algorithm: " + deduplicationAlgorithm)
        if deduplicationAlgorithm == settings.DEDUPE_ALGO_UNIQUE_ID_FROM_TOOL:
            deduplicate_unique_id_from_tool(new_finding)
        elif deduplicationAlgorithm == settings.DEDUPE_ALGO_HASH_CODE:
            deduplicate_hash_code(new_finding)
        elif deduplicationAlgorithm == settings.DEDUPE_ALGO_UNIQUE_ID_FROM_TOOL_OR_HASH_CODE:
            deduplicate_uid_or_hash_code(new_finding)
        else:
            deduplicationLogger.debug("no configuration per parser found; using legacy algorithm")
            deduplicate_legacy(new_finding)
    else:
        deduplicationLogger.debug("dedupe: skipping dedupe because it's disabled in system settings get()")
    return None


def deduplicate_legacy(new_finding):
    _dedupe_batch_legacy([new_finding])


def deduplicate_unique_id_from_tool(new_finding):
    _dedupe_batch_unique_id([new_finding])


def deduplicate_hash_code(new_finding):
    _dedupe_batch_hash_code([new_finding])


def deduplicate_uid_or_hash_code(new_finding):
    _dedupe_batch_uid_or_hash([new_finding])


def set_duplicate(new_finding, existing_finding, *, save=True):
    """
    Mark new_finding as a duplicate of existing_finding.

    Sets duplicate=True, active=False, verified=False, and duplicate_finding=existing_finding
    on new_finding, then flattens any transitive duplicates: if any findings already point to
    new_finding as their original, they are re-pointed directly to existing_finding (so the
    duplicate chain never has more than one level of indirection).

    The test_type of new_finding is added to existing_finding.found_by if not already present.

    Args:
        new_finding:      The finding to mark as a duplicate.
        existing_finding: The original finding that new_finding is a duplicate of.
                          Must not itself be a duplicate.
        save:             When True (default), each modified finding and existing_finding are
                          saved to the database immediately via super().save(skip_validation=True).
                          Pass save=False in batch contexts to defer persistence; the caller is
                          then responsible for bulk-saving the returned list and existing_finding.

    Returns:
        A list of all Finding instances whose fields were modified by this call, including
        new_finding itself and any transitively re-pointed findings.  The caller must persist
        these when save=False.

    Raises:
        Exception: if existing_finding is itself a duplicate, if new_finding == existing_finding,
                   if marking would reopen a mitigated finding via a duplicate chain, or if
                   new_finding is already a duplicate and existing_finding is mitigated.

    """
    deduplicationLogger.debug(f"new_finding.status(): {new_finding.id} {new_finding.status()}")
    deduplicationLogger.debug(f"existing_finding.status(): {existing_finding.id} {existing_finding.status()}")
    if existing_finding.duplicate:
        deduplicationLogger.debug("existing finding: %s:%s:duplicate=%s;duplicate_finding=%s", existing_finding.id, existing_finding.title, existing_finding.duplicate, existing_finding.duplicate_finding.id if existing_finding.duplicate_finding else "None")
        msg = "Existing finding is a duplicate"
        raise Exception(msg)
    if existing_finding.id == new_finding.id:
        msg = "Can not add duplicate to itself"
        raise Exception(msg)
    if is_duplicate_reopen(new_finding, existing_finding):
        msg = "Found a regression where a duplicate of a mitigated finding is found. We do not reopen this, but create a new duplicate chain as per @PR 9558: Deduplication: Do not reopen original finding"
        raise Exception(msg)
    if new_finding.duplicate and finding_mitigated(existing_finding):
        msg = "Skip this finding as we do not want to attach a new duplicate to a mitigated finding"
        raise Exception(msg)

    deduplicationLogger.debug("Setting new finding " + str(new_finding.id) + " as a duplicate of existing finding " + str(existing_finding.id))
    new_finding.duplicate = True
    new_finding.active = False
    new_finding.verified = False
    new_finding.duplicate_finding = existing_finding

    all_modified = [new_finding]

    # Make sure transitive duplication is flattened
    # if A -> B and B is made a duplicate of C here, afterwards:
    # A -> C and B -> C should be true
    # Ordering is ensured by the prefetch in post_process_findings_batch
    # (we prefetch "original_finding" ordered by -id), so avoid calling
    # order_by here to prevent bypassing the prefetch cache.
    for find in new_finding.original_finding.all():
        new_finding.original_finding.remove(find)
        all_modified.extend(set_duplicate(find, existing_finding, save=save))
    # Only add test type to found_by if it is not already present.
    # This is efficient because `found_by` is prefetched for candidates via `build_dedupe_scope_queryset()`.
    test_type = getattr(getattr(new_finding, "test", None), "test_type", None)
    if test_type is not None and test_type not in existing_finding.found_by.all():
        existing_finding.found_by.add(test_type)

    # existing_finding.found_by.add(new_finding.test.test_type)

    if save:
        for f in all_modified:
            logger.debug("saving new finding: %d", f.id)
            super(Finding, f).save(skip_validation=True)
        logger.debug("saving existing finding: %d", existing_finding.id)
        super(Finding, existing_finding).save(skip_validation=True)

    return all_modified


def is_duplicate_reopen(new_finding, existing_finding) -> bool:
    return finding_mitigated(existing_finding) and finding_not_human_set_status(existing_finding) and not finding_mitigated(new_finding)


def cluster_root(finding):
    """
    The original a manual duplicate mark from ``finding`` lands under.

    That is ``finding``'s own original when it is a duplicate that still has one, and ``finding`` itself otherwise.
    """
    return finding.duplicate_finding if finding.duplicate and finding.duplicate_finding else finding


def manual_duplicate_hides_open_finding(duplicate, original) -> bool:
    """
    Whether marking ``duplicate`` as a duplicate of ``original`` by hand would hide an open finding.

    A duplicate is inactive, and a mitigated original is not shown in any active view either, so a
    finding that is still open would disappear entirely. Automatic deduplication already refuses
    this case (``is_duplicate_reopen``, PR 9558); the manual paths (mark as duplicate, set as
    original) apply the same rule. ``original`` is resolved to the root of its cluster first,
    because that is the finding ``duplicate`` would end up pointing at.
    """
    return is_duplicate_reopen(duplicate, cluster_root(original))


def finding_mitigated(finding: Finding) -> bool:
    return finding.active is False and (finding.is_mitigated is True or finding.mitigated is not None)


def finding_not_human_set_status(finding: Finding) -> bool:
    return finding.out_of_scope is False and finding.false_p is False


def is_deduplication_on_engagement_mismatch(new_finding, to_duplicate_finding):
    if new_finding.test.engagement != to_duplicate_finding.test.engagement:
        deduplication_mismatch = new_finding.test.engagement.deduplication_on_engagement \
            or to_duplicate_finding.test.engagement.deduplication_on_engagement
        if deduplication_mismatch:
            deduplicationLogger.debug(f"deduplication_mismatch: {deduplication_mismatch} for new_finding {new_finding.id} and to_duplicate_finding {to_duplicate_finding.id} with test.engagement {new_finding.test.engagement.id} and {to_duplicate_finding.test.engagement.id}")
        return deduplication_mismatch
    return False


def get_endpoints_as_url(endpoints):
    """
    Convert a list of Endpoint objects to parsed hyperlink URLs.

    Fix for https://github.com/DefectDojo/django-DefectDojo/issues/10215
    When endpoints lack a protocol (scheme), str(e) returns a string like "10.20.197.218:6379"
    without the "//" prefix. hyperlink.parse() then misinterprets the hostname as the scheme.
    We prepend "//" if "://" is missing to ensure correct parsing.

    str(e) also leaves an IPv6 host without brackets, and hyperlink.parse() then reads part of the
    address as the port. We add the brackets, and leave out a zone ID ("%eth0"), which hyperlink rejects.
    """
    urls = []
    for e in endpoints:
        endpoint_str = str(e)
        if e.host and ":" in e.host:
            with contextlib.suppress(ValueError):
                ipaddress.IPv6Address(e.host)
                endpoint_str = endpoint_str.replace(e.host, f"[{e.host.partition('%')[0]}]", 1)
        if "://" not in endpoint_str:
            endpoint_str = "//" + endpoint_str
        urls.append(hyperlink.parse(endpoint_str))
    return urls


def are_urls_equal(url1, url2, fields):
    deduplicationLogger.debug("Check if url %s and url %s are equal in terms of %s.", url1, url2, fields)
    for field in fields:
        if (field == "scheme" and url1.scheme != url2.scheme) or (field == "host" and url1.host != url2.host):
            return False
        if (field == "port" and url1.port != url2.port) or (field == "path" and url1.path != url2.path) or (field == "query" and url1.query != url2.query) or (field == "fragment" and url1.fragment != url2.fragment) or (field == "userinfo" and url1.userinfo != url2.userinfo) or (field == "user" and url1.user != url2.user):
            return False
    return True


def finding_locations(location_refs):
    """
    Extract URL subtype rows from a list of LocationFindingReferences.

    Only URL locations participate in the endpoint-fields comparison. Non-URL
    locations (dependency, code) have no `url` reverse row at all, so touching
    `.url` on them unconditionally raises RelatedObjectDoesNotExist — a finding
    with a mixed location set would crash the dedupe task.
    """
    from dojo.url.models import URL  # noqa: PLC0415 -- lazy import, avoids circular dependency
    url_type = URL.get_location_type()
    return [ref.location.url for ref in location_refs if ref.location.location_type == url_type]


# The attribute each DEDUPE_ALGO_ENDPOINT_FIELDS entry compares, as are_urls_equal and
# are_location_urls_equal read it; a field neither knows is not compared.
_ENDPOINT_URL_ATTRIBUTES = {
    "scheme": "scheme", "host": "host", "port": "port", "path": "path", "query": "query",
    "fragment": "fragment", "userinfo": "userinfo", "user": "user",
}
_LOCATION_URL_ATTRIBUTES = {
    "scheme": "protocol", "host": "host", "port": "port", "path": "path", "query": "query",
    "fragment": "fragment", "userinfo": "user_info",
}


def url_match_key(url, equal, fields):
    """
    The value ``equal`` (are_urls_equal or are_location_urls_equal) compares for ``fields``.

    Both compare the attributes one by one, so two URLs are equal exactly when their keys are.
    """
    attributes = _LOCATION_URL_ATTRIBUTES if equal is are_location_urls_equal else _ENDPOINT_URL_ATTRIBUTES
    return tuple(getattr(url, attributes[field]) for field in fields if field in attributes)


def location_match_keys(finding) -> frozenset:
    """
    One key per URL location of ``finding``, for ``are_locations_duplicates``' rule and ``locations_covered``.

    Two findings share a location when neither has one or their keys intersect, and one covers
    another's locations when its keys are a superset. Built once per finding, so comparing it with
    many candidates costs a set test per pair, not a parse and a field walk per pair.
    """
    urls, equal = _comparable_locations(finding)
    return frozenset(url_match_key(url, equal, settings.DEDUPE_ALGO_ENDPOINT_FIELDS) for url in urls)


def are_location_urls_equal(url1, url2, fields):
    deduplicationLogger.debug("Check if url %s and url %s are equal in terms of %s.", url1, url2, fields)
    for field in fields:
        if (field == "scheme" and url1.protocol != url2.protocol) or (field == "host" and url1.host != url2.host):
            return False
        if (field == "port" and url1.port != url2.port) or (field == "path" and url1.path != url2.path) or (
                field == "query" and url1.query != url2.query) or (
                field == "fragment" and url1.fragment != url2.fragment) or (
                field == "userinfo" and url1.user_info != url2.user_info):
            return False
    return True


def unsaved_url_locations(finding):
    """
    URL AbstractLocation objects from finding.unsaved_locations (preview-mode path,
    where the finding has no PK and therefore no location references yet). The raw
    list mixes LocationData and AbstractLocation entries, neither of which can go
    through finding_locations() — clean them into model instances instead. The
    per-finding memo makes this free when the import pipeline already cleaned them.
    """
    from dojo.importers.location_manager import (  # noqa: PLC0415 -- lazy import, avoids circular dependency
        LocationManager,
    )
    from dojo.url.models import URL  # noqa: PLC0415 -- lazy import, avoids circular dependency

    if not getattr(finding, "unsaved_locations", None):
        return []
    url_type = URL.get_location_type()
    return [loc for loc in LocationManager.cleaned_unsaved_locations(finding) if loc.get_location_type() == url_type]


def are_locations_duplicates(new_finding, to_duplicate_finding):
    fields = settings.DEDUPE_ALGO_ENDPOINT_FIELDS
    if len(fields) == 0:
        deduplicationLogger.debug("deduplication by endpoint fields is disabled")
        return True

    if locations_enabled():
        # Use unsaved_locations for unsaved findings (preview mode), saved M2M otherwise
        list1 = finding_locations(new_finding.locations.all()) if new_finding.pk else unsaved_url_locations(new_finding)
        list2 = finding_locations(to_duplicate_finding.locations.all()) if to_duplicate_finding.pk else unsaved_url_locations(to_duplicate_finding)

        deduplicationLogger.debug(
            f"Starting deduplication by location fields for finding {new_finding.id} with locations {list1} and finding {to_duplicate_finding.id} with locations {list2}",
        )

        if list1 == [] and list2 == []:
            return True

        for l1 in list1:
            for l2 in list2:
                if are_location_urls_equal(l1, l2, fields):
                    return True

        deduplicationLogger.debug(f"locations are not duplicates: {new_finding.id} and {to_duplicate_finding.id}")
        return False
    # TODO: Delete this after the move to Locations
    # Use unsaved_endpoints for unsaved findings (preview mode), saved M2M otherwise
    eps1 = new_finding.endpoints.all() if new_finding.pk else getattr(new_finding, "unsaved_endpoints", [])
    eps2 = to_duplicate_finding.endpoints.all() if to_duplicate_finding.pk else getattr(to_duplicate_finding, "unsaved_endpoints", [])
    list1 = get_endpoints_as_url(eps1)
    list2 = get_endpoints_as_url(eps2)

    deduplicationLogger.debug(
        f"Starting deduplication by endpoint fields for finding {new_finding.id} with urls {list1} and finding {to_duplicate_finding.id} with urls {list2}",
    )
    if list1 == [] and list2 == []:
        return True

    for l1 in list1:
        for l2 in list2:
            if are_urls_equal(l1, l2, fields):
                return True

    deduplicationLogger.debug(f"endpoints are not duplicates: {new_finding.id} and {to_duplicate_finding.id}")
    return False


def _comparable_locations(finding):
    """A finding's URL locations (or legacy endpoints) and the equality check that compares them."""
    if locations_enabled():
        urls = finding_locations(finding.locations.all()) if finding.pk else unsaved_url_locations(finding)
        return urls, are_location_urls_equal
    endpoints = finding.endpoints.all() if finding.pk else getattr(finding, "unsaved_endpoints", [])
    return get_endpoints_as_url(endpoints), are_urls_equal


def locations_covered(new_finding, existing_finding, *, match_keys=location_match_keys) -> bool:
    """
    Whether every location ``new_finding`` reports is already on ``existing_finding``.

    Compared on ``DEDUPE_ALGO_ENDPOINT_FIELDS``, like ``are_locations_duplicates``. A finding that
    reports no location, or deduplication with endpoint comparison switched off, counts as covered.

    Two locations are equal exactly when their ``url_match_key`` values are, so the check is a
    subset test of the two findings' keys. ``match_keys`` reads a finding's keys: a caller that
    compares one finding with many candidates passes a memoized one (``order_reimport_candidates``).
    """
    if not settings.DEDUPE_ALGO_ENDPOINT_FIELDS:
        return True
    new_keys = match_keys(new_finding)
    if not new_keys:
        return True
    return new_keys <= match_keys(existing_finding)


def build_candidate_scope_queryset(test, mode="deduplication", service=None, *, candidate_qs=None):
    """
    Build a queryset for candidate finding.

    Args:
        test: The test to scope from
        mode: "deduplication" (can match across tests) or "reimport" (same test only)
        service: Optional service filter (for deduplication mode, not used for reimport since service is in hash)
        candidate_qs: Optional Finding queryset supplying the candidate scope. When given it
            replaces the scope derivation below.

    A supplied ``candidate_qs`` must already express scope and engagement isolation: this
    function adds neither to it. It does still apply the loading strategy (defer,
    select_related, prefetch_related), so a caller decides *which* findings are candidates
    while the engine keeps deciding how to load them. That split matters because the match
    step walks locations, vulnerability ids and CWEs per candidate, so a scope handed in
    without those prefetches would turn one query into thousands.

    The pairwise ``is_deduplication_on_engagement_mismatch`` guard still runs at match time
    and is not disabled by passing a scope. A supplied scope that leaves isolated
    engagements in it therefore gets those candidates rejected at match time instead.

    """
    if candidate_qs is not None:
        queryset = candidate_qs
    elif mode == "reimport":
        # For reimport, only filter by test. Service filtering is not needed because
        # service is included in hash_code calculation (HASH_CODE_FIELDS_ALWAYS = ["service"]),
        # so matching by hash_code automatically ensures correct service match.
        queryset = Finding.objects.filter(test=test)
    else:  # deduplication mode
        scope_on_engagement = test.engagement.deduplication_on_engagement
        if scope_on_engagement:
            scope_q = Q(test__engagement=test.engagement)
        else:
            # Product scope limited to current product, but exclude engagements that opted into engagement-scoped dedupe
            scope_q = Q(test__engagement__product=test.engagement.product) & (
                Q(test__engagement=test.engagement)
                | Q(test__engagement__deduplication_on_engagement=False)
            )
        queryset = Finding.objects.filter(scope_q)

    prefetch_list = [*location_prefetch_lookups(), vulnerability_id_prefetch(), "finding_cwe_set", "found_by"]

    if not locations_enabled():
        # TODO: Delete this after the move to Locations
        # Prefetch all endpoint statuses with their endpoint for reimport mode.
        # The non-special filtering (excluding false_positive, out_of_scope, risk_accepted)
        # is done in Python by EndpointManager.get_non_special_endpoint_statuses().
        # We avoid using to_attr here because findings created during the same reimport
        # batch (via add_new_finding_to_candidates) are never loaded through this queryset
        # and would lack the to_attr, causing an AttributeError.
        # See: https://github.com/DefectDojo/django-DefectDojo/pull/14569
        if mode == "reimport":
            prefetch_list.append(
                Prefetch(
                    "status_finding",
                    queryset=Endpoint_Status.objects.select_related("endpoint"),
                ),
            )

    return (
        queryset
        .defer(*Finding.DEDUPLICATION_DEFERRED_FIELDS)
        .select_related("test", "test__engagement", "test__test_type")
        .prefetch_related(*prefetch_list)
    )


def find_candidates_for_deduplication_hash(test, findings, mode="deduplication", service=None, *, candidate_qs=None):
    """
    Find candidates by hash_code. Works for both deduplication and reimport.

    Args:
        test: The test to scope from
        findings: List of findings to find candidates for
        mode: "deduplication" or "reimport"
        service: Optional service filter (for deduplication mode, not used for reimport since service is in hash)

    """
    base_queryset = build_candidate_scope_queryset(test, mode=mode, service=service, candidate_qs=candidate_qs)
    hash_codes = {f.hash_code for f in findings if getattr(f, "hash_code", None) is not None}
    if not hash_codes:
        return {}

    existing_qs = base_queryset.filter(hash_code__in=hash_codes).exclude(hash_code=None)
    if mode == "deduplication":
        existing_qs = existing_qs.exclude(duplicate=True)
    existing_qs = existing_qs.order_by("id")

    existing_by_hash = {}
    for ef in existing_qs:
        existing_by_hash.setdefault(ef.hash_code, []).append(ef)

    log_msg = "for reimport" if mode == "reimport" else ""
    deduplicationLogger.debug(f"Found {len(existing_by_hash)} existing findings by hash codes {log_msg}")
    return existing_by_hash


def find_candidates_for_deduplication_unique_id(test, findings, mode="deduplication", service=None, *, candidate_qs=None):
    """
    Find candidates by unique_id_from_tool. Works for both deduplication and reimport.

    Args:
        test: The test to scope from
        findings: List of findings to find candidates for
        mode: "deduplication" or "reimport"
        service: Optional service filter (for deduplication mode, not used for reimport since service is in hash)

    """
    base_queryset = build_candidate_scope_queryset(test, mode=mode, service=service, candidate_qs=candidate_qs)
    unique_ids = {f.unique_id_from_tool for f in findings if getattr(f, "unique_id_from_tool", None) is not None}
    if not unique_ids:
        return {}

    existing_qs = base_queryset.filter(unique_id_from_tool__in=unique_ids).exclude(unique_id_from_tool=None)
    if mode == "deduplication":
        existing_qs = existing_qs.exclude(duplicate=True)
    # unique_id_from_tool can only apply to the same test_type because it is parser dependent
    existing_qs = existing_qs.filter(test__test_type=test.test_type).order_by("id")

    existing_by_uid = {}
    for ef in existing_qs:
        existing_by_uid.setdefault(ef.unique_id_from_tool, []).append(ef)

    log_msg = "for reimport" if mode == "reimport" else ""
    deduplicationLogger.debug(f"Found {len(existing_by_uid)} existing findings by unique IDs {log_msg}")
    return existing_by_uid


def _share_select_related_test(finding, shared):
    """
    Point a candidate at one shared Test (and Engagement / Test_Type) instance per id.

    ``select_related("test", "test__engagement", "test__test_type")`` builds a fresh copy of
    those rows for every candidate, so thousands of candidates from a handful of tests carry
    thousands of identical Test and Engagement objects. ``prefetch_related`` already shares one
    instance per id; this gives the joined relations the same treatment. Every value is
    unchanged -- only duplicate copies of the same rows are dropped.
    """
    test = finding.test
    canonical = shared.get(("test", test.pk))
    if canonical is None:
        engagement = shared.setdefault(("engagement", test.engagement_id), test.engagement)
        test_type = shared.setdefault(("test_type", test.test_type_id), test.test_type)
        test.engagement = engagement
        test.test_type = test_type
        canonical = shared.setdefault(("test", test.pk), test)
    finding.test = canonical


def find_candidates_for_deduplication_uid_or_hash(test, findings, mode="deduplication", service=None, *, candidate_qs=None):
    """
    Find candidates by unique_id_from_tool or hash_code. Works for both deduplication and reimport.

    Args:
        test: The test to scope from
        findings: List of findings to find candidates for
        mode: "deduplication" or "reimport"
        service: Optional service filter (for deduplication mode, not used for reimport since service is in hash)

    """
    base_queryset = build_candidate_scope_queryset(test, mode=mode, service=service, candidate_qs=candidate_qs)
    hash_codes = {f.hash_code for f in findings if getattr(f, "hash_code", None) is not None}
    unique_ids = {f.unique_id_from_tool for f in findings if getattr(f, "unique_id_from_tool", None) is not None}
    if not hash_codes and not unique_ids:
        return {}, {}

    cond = Q()
    if hash_codes:
        cond |= Q(hash_code__isnull=False, hash_code__in=hash_codes)
    if unique_ids:
        # unique_id_from_tool can only apply to the same test_type because it is parser dependent
        uid_q = Q(unique_id_from_tool__isnull=False, unique_id_from_tool__in=unique_ids) & Q(test__test_type=test.test_type)
        cond |= uid_q

    existing_qs = base_queryset.filter(cond)
    if mode == "deduplication":
        # reimport matching will match against duplicates, import/deduplication doesn't.
        existing_qs = existing_qs.exclude(duplicate=True)
    existing_qs = existing_qs.order_by("id")

    existing_by_hash = {}
    existing_by_uid = {}
    shared_related = {}
    # iterator() streams the candidates instead of caching the whole result set on the
    # queryset; the maps below are the only place the candidates are kept.
    for ef in existing_qs.iterator(chunk_size=DEDUPE_CANDIDATE_CHUNK_SIZE):
        _share_select_related_test(ef, shared_related)
        if ef.hash_code is not None:
            existing_by_hash.setdefault(ef.hash_code, []).append(ef)
        if ef.unique_id_from_tool is not None:
            existing_by_uid.setdefault(ef.unique_id_from_tool, []).append(ef)

    log_msg = "for reimport" if mode == "reimport" else ""
    deduplicationLogger.debug(f"Found {len(existing_by_uid)} existing findings by unique IDs {log_msg}")
    deduplicationLogger.debug(f"Found {len(existing_by_hash)} existing findings by hash codes {log_msg}")
    return existing_by_uid, existing_by_hash


def find_candidates_for_deduplication_legacy(test, findings, *, candidate_qs=None):
    base_queryset = build_candidate_scope_queryset(test, mode="deduplication", candidate_qs=candidate_qs)
    titles = {f.title for f in findings if getattr(f, "title", None)}
    cwes = {f.cwe for f in findings if getattr(f, "cwe", 0)}
    cwes.discard(0)
    if not titles and not cwes:
        return {}, {}

    existing_qs = base_queryset.filter(Q(title__in=titles) | Q(cwe__in=cwes)).exclude(duplicate=True).order_by("id")

    by_title = {}
    by_cwe = {}
    for ef in existing_qs:
        if ef.title:
            by_title.setdefault(ef.title, []).append(ef)
        if getattr(ef, "cwe", 0):
            by_cwe.setdefault(ef.cwe, []).append(ef)
    deduplicationLogger.debug(f"Found {len(by_title)} existing findings by title")
    deduplicationLogger.debug(f"Found {len(by_cwe)} existing findings by CWE")
    deduplicationLogger.debug(f"Found {len(existing_qs)} existing findings by title or CWE")
    return by_title, by_cwe


# TODO: should we align this with deduplication?
def find_candidates_for_reimport_legacy(test, findings, service=None, *, candidate_qs=None):
    """
    Find all existing findings in the test that match any of the given findings by title and severity.
    Used for batch reimport to avoid 1+N query problem.
    Legacy reimport matches by title (case-insensitive), severity, and numerical_severity.
    Note: This function is kept separate because legacy reimport has fundamentally different matching logic
    than legacy deduplication (title+severity vs title+CWE).
    Note: service parameter is kept for backward compatibility but not used since service is in hash_code.
    """
    base_queryset = build_candidate_scope_queryset(test, mode="reimport", service=None, candidate_qs=candidate_qs)

    # Collect all unique title/severity combinations
    title_severity_pairs = set()
    for finding in findings:
        if finding.title:
            title_severity_pairs.add((
                finding.title.lower(),  # Case-insensitive matching
                finding.severity,
                Finding.get_numerical_severity(finding.severity),
            ))

    if not title_severity_pairs:
        return {}

    # Build query to find all matching findings
    conditions = Q()
    for title_lower, severity, numerical_severity in title_severity_pairs:
        conditions |= (
            Q(title__iexact=title_lower) &
            Q(severity=severity) &
            Q(numerical_severity=numerical_severity)
        )

    existing_qs = base_queryset.filter(conditions).order_by("id")

    # Build dictionary keyed by (title_lower, severity) for quick lookup
    existing_by_key = {}
    for ef in existing_qs:
        key = (ef.title.lower(), ef.severity)
        existing_by_key.setdefault(key, []).append(ef)

    deduplicationLogger.debug(f"Found {sum(len(v) for v in existing_by_key.values())} existing findings by legacy matching for reimport")
    return existing_by_key


def deduplication_ordering_key(finding):
    """
    Stable, content-derived sort key used by the reimporter to decide the order
    findings from one report are created (and therefore get their ids) in.

    Deduplication itself always picks the lowest-id finding as the canonical
    "original". Because the reimporter sorts a report's findings by this key
    BEFORE saving them, "lowest id" among findings created by one reimport
    equals "canonical by content", so the winner among findings that collide
    on the deduplication key is reproducible across re-scans regardless of the
    order the scanner exports its findings in. Findings from earlier imports
    always have smaller ids, so an already-established original never flips.

    id is the final tiebreak and is only reached when two findings are
    identical across every content field in the key (in which case the choice
    is immaterial because the findings are interchangeable).

    All fields referenced here are part of ``Finding.DEDUPLICATION_FIELDS``, so
    building this key never triggers extra database queries during dedupe.
    """
    return (
        finding.hash_code or "",
        finding.unique_id_from_tool or "",
        finding.file_path or "",
        finding.line if finding.line is not None else -1,
        finding.title or "",
        finding.id or 0,
    )


def _is_candidate_older(new_finding, candidate):
    # Unsaved findings (e.g. preview mode) have no PK — all DB candidates are older by definition
    if new_finding.pk is None:
        return True
    # Ensure the newer finding is marked as duplicate of the older finding.
    # This comparison must stay a pure id comparison: it is evaluated
    # independently from concurrent dedupe batches (and from the `dedupe`
    # management command over pre-existing findings), so it has to be globally
    # antisymmetric — for any pair, exactly one side may see the other as
    # "older". Content-stable winner selection is achieved by the reimporter
    # creating a report's findings in deduplication_ordering_key order instead.
    is_older = candidate.id < new_finding.id
    if not is_older:
        deduplicationLogger.debug(f"candidate is newer than or equal to new finding: {new_finding.id} and candidate {candidate.id}")
    return is_older


def _preferred_candidate_order(candidates, ordering_key):
    """
    Order the candidates a finding could deduplicate against, best first.

    Default (``ordering_key`` is None) keeps the order the caller built: every candidate
    query is ``order_by("id")``, so the oldest finding wins, which is what deduplication has
    always done. A supplied ``ordering_key`` is a plain sort key over candidates and only
    changes which of several valid candidates is preferred.

    It cannot make a newer finding win: ``_is_candidate_older`` is still evaluated per
    candidate afterwards, so the ordering chooses among candidates that are already legal
    originals. Keeping those two separate is what stops a placement preference from breaking
    the global antisymmetry that concurrent dedupe batches depend on.
    """
    if ordering_key is None:
        return candidates
    return sorted(candidates, key=ordering_key)


def get_matches_from_hash_candidates(new_finding, candidates_by_hash, *, ordering_key=None) -> Iterator[Finding]:
    if new_finding.hash_code is None:
        return
    possible_matches = _preferred_candidate_order(candidates_by_hash.get(new_finding.hash_code, []), ordering_key)
    deduplicationLogger.debug(f"Finding {new_finding.id}: Found {len(possible_matches)} findings with same hash_code, ids={[(c.id, c.hash_code) for c in possible_matches]}")

    for candidate in possible_matches:
        if not _is_candidate_older(new_finding, candidate):
            continue
        if is_deduplication_on_engagement_mismatch(new_finding, candidate):
            deduplicationLogger.debug("deduplication_on_engagement_mismatch, skipping dedupe.")
            continue
        if are_locations_duplicates(new_finding, candidate):
            yield candidate


def get_matches_from_unique_id_candidates(new_finding, candidates_by_uid, *, ordering_key=None) -> Iterator[Finding]:
    if new_finding.unique_id_from_tool is None:
        return

    possible_matches = _preferred_candidate_order(candidates_by_uid.get(new_finding.unique_id_from_tool, []), ordering_key)
    deduplicationLogger.debug(f"Finding {new_finding.id}: Found {len(possible_matches)} findings with same unique_id_from_tool, ids={[(c.id, c.unique_id_from_tool) for c in possible_matches]}")
    for candidate in possible_matches:
        if not _is_candidate_older(new_finding, candidate):
            deduplicationLogger.debug("UID: newer candidate, skipping dedupe.")
            continue
        if is_deduplication_on_engagement_mismatch(new_finding, candidate):
            deduplicationLogger.debug("deduplication_on_engagement_mismatch, skipping dedupe.")
            continue
        yield candidate


def get_matches_from_uid_or_hash_candidates(new_finding, candidates_by_uid, candidates_by_hash, *, ordering_key=None) -> Iterator[Finding]:
    # Combine UID and hash candidates and walk oldest-first
    uid_list = candidates_by_uid.get(new_finding.unique_id_from_tool, []) if new_finding.unique_id_from_tool is not None else []
    hash_list = candidates_by_hash.get(new_finding.hash_code, []) if new_finding.hash_code is not None else []
    deduplicationLogger.debug("Finding %s: UID_OR_HASH: uid_list ids=%s hash_list ids=%s", new_finding.id, [c.id for c in uid_list], [c.id for c in hash_list])
    combined_by_id = {c.id: c for c in uid_list}
    for c in hash_list:
        combined_by_id.setdefault(c.id, c)
    deduplicationLogger.debug("Finding %s: UID_OR_HASH: combined candidate ids (sorted)=%s", new_finding.id, sorted(combined_by_id.keys()))
    # Merging two buckets loses their query order, so this walk re-establishes it by id --
    # the same oldest-first rule the other algorithms get from order_by("id").
    combined = [combined_by_id[candidate_id] for candidate_id in sorted(combined_by_id.keys())]
    for candidate in _preferred_candidate_order(combined, ordering_key):
        if not _is_candidate_older(new_finding, candidate):
            continue
        if is_deduplication_on_engagement_mismatch(new_finding, candidate):
            deduplicationLogger.debug("deduplication_on_engagement_mismatch, skipping dedupe.")
            continue
        if are_locations_duplicates(new_finding, candidate):
            deduplicationLogger.debug("UID_OR_HASH: locations match, returning candidate %s with test_type %s unique_id_from_tool %s hash_code %s", candidate.id, candidate.test.test_type, candidate.unique_id_from_tool, candidate.hash_code)
            yield candidate
        else:
            deduplicationLogger.debug("UID_OR_HASH: locations mismatch, skipping candidate %s", candidate.id)


def get_matches_from_legacy_candidates(new_finding, candidates_by_title, candidates_by_cwe, *, ordering_key=None) -> Iterator[Finding]:
    # ---------------------------------------------------------
    # 1) Collects all the findings that have the same:
    #      (title  and static_finding and dynamic_finding)
    #      or (CWE and static_finding and dynamic_finding)
    #    as the new one
    #    (this is "cond1")
    # ---------------------------------------------------------
    candidates = []
    if getattr(new_finding, "title", None):
        candidates.extend(candidates_by_title.get(new_finding.title, []))
    if getattr(new_finding, "cwe", 0):
        candidates.extend(candidates_by_cwe.get(new_finding.cwe, []))

    for candidate in _preferred_candidate_order(candidates, ordering_key):
        if not _is_candidate_older(new_finding, candidate):
            continue
        if is_deduplication_on_engagement_mismatch(new_finding, candidate):
            deduplicationLogger.debug("deduplication_on_engagement_mismatch, skipping dedupe.")
            continue

        if locations_enabled():
            flag_locations = False
            flag_line_path = False

            # ---------------------------------------------------------
            # 2) If existing and new findings have locations: compare them all
            #    Else look at line+file_path
            #    (if new finding is not static, do not deduplicate)
            # ---------------------------------------------------------

            if candidate.locations.count() != 0 and new_finding.locations.count() != 0:
                list1 = [ref.location.location_value for ref in new_finding.locations.all()]
                list2 = [ref.location.location_value for ref in candidate.locations.all()]
                if all(x in list1 for x in list2):
                    deduplicationLogger.debug("%s: existing locations are present in new finding", candidate.id)
                    flag_locations = True
            elif new_finding.static_finding and new_finding.file_path and len(new_finding.file_path) > 0:
                if str(candidate.line) == str(new_finding.line) and candidate.file_path == new_finding.file_path:
                    deduplicationLogger.debug("%s: file_path and line match", candidate.id)
                    flag_line_path = True
                else:
                    deduplicationLogger.debug(
                        "no locations on one of the findings and file_path doesn't match; Deduplication will not occur")
            else:
                deduplicationLogger.debug("find.static/dynamic: %s/%s", candidate.static_finding, candidate.dynamic_finding)
                deduplicationLogger.debug("new_finding.static/dynamic: %s/%s", new_finding.static_finding, new_finding.dynamic_finding)
                deduplicationLogger.debug("find.file_path: %s", candidate.file_path)
                deduplicationLogger.debug("new_finding.file_path: %s", new_finding.file_path)
                deduplicationLogger.debug(
                    "no locations on one of the findings and the new finding is either dynamic or doesn't have a file_path; Deduplication will not occur")

            flag_hash = candidate.hash_code == new_finding.hash_code

            deduplicationLogger.debug(
                "deduplication flags for new finding (" + ("dynamic" if new_finding.dynamic_finding else "static") + ") " + str(new_finding.id) + " and existing finding " + str(candidate.id)
                + " flag_locations: " + str(flag_locations) + " flag_line_path:" + str(flag_line_path) + " flag_hash:" + str(flag_hash))

            if (flag_locations or flag_line_path) and flag_hash:
                yield candidate
        else:
            # TODO: Delete this after the move to Locations
            flag_endpoints = False
            flag_line_path = False

            # ---------------------------------------------------------
            # 2) If existing and new findings have endpoints: compare them all
            #    Else look at line+file_path
            #    (if new finding is not static, do not deduplicate)
            # ---------------------------------------------------------

            if candidate.endpoints.count() != 0 and new_finding.endpoints.count() != 0:
                list1 = [str(e) for e in new_finding.endpoints.all()]
                list2 = [str(e) for e in candidate.endpoints.all()]
                if all(x in list1 for x in list2):
                    deduplicationLogger.debug("%s: existing endpoints are present in new finding", candidate.id)
                    flag_endpoints = True
            elif new_finding.static_finding and new_finding.file_path and len(new_finding.file_path) > 0:
                if str(candidate.line) == str(new_finding.line) and candidate.file_path == new_finding.file_path:
                    deduplicationLogger.debug("%s: file_path and line match", candidate.id)
                    flag_line_path = True
                else:
                    deduplicationLogger.debug("no endpoints on one of the findings and file_path doesn't match; Deduplication will not occur")
            else:
                deduplicationLogger.debug("find.static/dynamic: %s/%s", candidate.static_finding, candidate.dynamic_finding)
                deduplicationLogger.debug("new_finding.static/dynamic: %s/%s", new_finding.static_finding, new_finding.dynamic_finding)
                deduplicationLogger.debug("find.file_path: %s", candidate.file_path)
                deduplicationLogger.debug("new_finding.file_path: %s", new_finding.file_path)
                deduplicationLogger.debug("no endpoints on one of the findings and the new finding is either dynamic or doesn't have a file_path; Deduplication will not occur")

            flag_hash = candidate.hash_code == new_finding.hash_code

            deduplicationLogger.debug(
                "deduplication flags for new finding (" + ("dynamic" if new_finding.dynamic_finding else "static") + ") " + str(new_finding.id) + " and existing finding " + str(candidate.id)
                + " flag_endpoints: " + str(flag_endpoints) + " flag_line_path:" + str(flag_line_path) + " flag_hash:" + str(flag_hash))

            if (flag_endpoints or flag_line_path) and flag_hash:
                yield candidate


def _flush_duplicate_changes(modified_new_findings):
    """
    Persist duplicate field changes collected during a batch deduplication run.

    Bulk-updates all modified new findings in one round-trip instead of one
    save() call per finding.  Uses bulk_update to bypass Django signals.

    Originals are matched near the start of a batch and written at the end of it, so
    one can be deleted in between -- the excess-duplicate delete task runs on its own
    schedule. The duplicate_finding FK is DEFERRABLE INITIALLY DEFERRED, so such a link
    is only rejected at COMMIT, which rolls back the whole batch: every other finding
    in it loses its deduplication too, and the post-processing task fails. Links whose
    original no longer exists are therefore dropped here, immediately before the write
    and in the same transaction, leaving those findings exactly as they were for the
    next import to match again. The originals that do exist are row-locked until COMMIT
    so a concurrent delete cannot remove one after the check (see
    _drop_links_to_deleted_originals).

    Returns the list of findings actually written so callers perform follow-up
    processing (e.g. triggering prioritization) only on findings that were persisted.
    """
    if not modified_new_findings:
        return modified_new_findings

    with transaction.atomic():
        findings_to_write = _drop_links_to_deleted_originals(modified_new_findings)
        if findings_to_write:
            Finding.objects.bulk_update(
                findings_to_write,
                ["duplicate", "active", "verified", "duplicate_finding"],
            )
    return findings_to_write


def _drop_links_to_deleted_originals(modified_new_findings):
    """
    Return the subset of ``modified_new_findings`` whose duplicate_finding still exists.

    Must run inside the flush's transaction: the existence check also locks the rows it
    finds, and that lock is what keeps the answer true until COMMIT. A plain read would
    leave a window between this check and COMMIT in which a concurrent delete (the
    excess-duplicate task, a cascade, a user) removes an original and the deferred FK
    then rejects the whole batch.

    The lock is FOR KEY SHARE, the same lock Postgres itself takes on the referenced row
    when it checks a foreign key. It conflicts only with DELETE (and key updates), so
    concurrent imports that update these originals, or link other findings to them, are
    not blocked. A row a concurrent transaction is deleting makes this read wait for that
    transaction; once it commits, the row is not returned and its links are dropped.

    The findings about to be written are locked in the same statement. The chunked bulk
    delete locks its chunk with FOR UPDATE, also in id order, before resolving inbound
    references (see resolve_inbound_duplicate_references). Taking every row this flush
    touches in one ordered statement means the flush never holds one row the delete
    wants while waiting for another the delete holds, which would be a deadlock.
    """
    referenced_original_ids = {
        finding.duplicate_finding_id
        for finding in modified_new_findings
        if finding.duplicate_finding_id
    }
    if not referenced_original_ids:
        return modified_new_findings

    ids_to_lock = sorted(referenced_original_ids | {finding.id for finding in modified_new_findings})
    with connection.cursor() as cursor:
        cursor.execute(
            f"SELECT id FROM {connection.ops.quote_name(Finding._meta.db_table)} "
            "WHERE id = ANY(%s) ORDER BY id FOR KEY SHARE",
            [ids_to_lock],
        )
        locked_ids = {row[0] for row in cursor.fetchall()}
    live_original_ids = referenced_original_ids & locked_ids
    deleted_original_ids = referenced_original_ids - live_original_ids
    if not deleted_original_ids:
        return modified_new_findings

    findings_to_write = [
        finding
        for finding in modified_new_findings
        if finding.duplicate_finding_id not in deleted_original_ids
    ]
    deduplicationLogger.warning(
        "dedupe: dropping %d duplicate link(s) to %d original(s) deleted while the batch "
        "was being processed; %d finding(s) still written",
        len(modified_new_findings) - len(findings_to_write),
        len(deleted_original_ids),
        len(findings_to_write),
    )
    return findings_to_write


# ---------------------------------------------------------------------------
# Match-only functions (read-only, no DB writes)
# These return [(new_finding, matched_candidate), ...] without persisting.
# Used by both the regular dedup pipeline and the Pro import/reimport preview engine.
# ---------------------------------------------------------------------------


def match_batch_hash_code(findings, *, candidate_qs=None, ordering_key=None):
    """Find dedup matches by hash_code without persisting. Returns [(finding, candidate), ...]."""
    if not findings:
        return []
    test = findings[0].test
    candidates_by_hash = find_candidates_for_deduplication_hash(test, findings, candidate_qs=candidate_qs)
    if not candidates_by_hash:
        return []
    matches = []
    for new_finding in findings:
        for match in get_matches_from_hash_candidates(new_finding, candidates_by_hash, ordering_key=ordering_key):
            matches.append((new_finding, match))
            break
    return matches


def match_batch_unique_id(findings, *, candidate_qs=None, ordering_key=None):
    """Find dedup matches by unique_id_from_tool without persisting. Returns [(finding, candidate), ...]."""
    if not findings:
        return []
    test = findings[0].test
    candidates_by_uid = find_candidates_for_deduplication_unique_id(test, findings, candidate_qs=candidate_qs)
    if not candidates_by_uid:
        return []
    matches = []
    for new_finding in findings:
        for match in get_matches_from_unique_id_candidates(new_finding, candidates_by_uid, ordering_key=ordering_key):
            matches.append((new_finding, match))
            break
    return matches


def match_batch_uid_or_hash(findings, *, candidate_qs=None, ordering_key=None):
    """Find dedup matches by uid or hash_code without persisting. Returns [(finding, candidate), ...]."""
    if not findings:
        return []
    test = findings[0].test
    candidates_by_uid, existing_by_hash = find_candidates_for_deduplication_uid_or_hash(test, findings, candidate_qs=candidate_qs)
    if not (candidates_by_uid or existing_by_hash):
        return []
    matches = []
    for new_finding in findings:
        if new_finding.duplicate:
            continue
        for match in get_matches_from_uid_or_hash_candidates(new_finding, candidates_by_uid, existing_by_hash, ordering_key=ordering_key):
            matches.append((new_finding, match))
            break
    return matches


def match_batch_legacy(findings, *, candidate_qs=None, ordering_key=None):
    """Find dedup matches by legacy algorithm without persisting. Returns [(finding, candidate), ...]."""
    if not findings:
        return []
    test = findings[0].test
    candidates_by_title, candidates_by_cwe = find_candidates_for_deduplication_legacy(test, findings, candidate_qs=candidate_qs)
    if not (candidates_by_title or candidates_by_cwe):
        return []
    matches = []
    for new_finding in findings:
        for match in get_matches_from_legacy_candidates(new_finding, candidates_by_title, candidates_by_cwe, ordering_key=ordering_key):
            matches.append((new_finding, match))
            break
    return matches


def match_batch_of_findings(findings, *, candidate_qs=None, ordering_key=None):
    """
    Batch match findings against existing candidates without persisting.

    Returns list of (new_finding, matched_candidate) tuples.
    Works with both saved and unsaved findings.
    """
    if not findings:
        return []
    enabled = System_Settings.objects.get().enable_deduplication
    if not enabled:
        return []
    # Only sort by id for saved findings; unsaved findings have no id
    if findings[0].pk is not None:
        findings = sorted(findings, key=attrgetter("id"))
    test = findings[0].test
    dedup_alg = test.deduplication_algorithm
    if dedup_alg == settings.DEDUPE_ALGO_HASH_CODE:
        return match_batch_hash_code(findings, candidate_qs=candidate_qs, ordering_key=ordering_key)
    if dedup_alg == settings.DEDUPE_ALGO_UNIQUE_ID_FROM_TOOL:
        return match_batch_unique_id(findings, candidate_qs=candidate_qs, ordering_key=ordering_key)
    if dedup_alg == settings.DEDUPE_ALGO_UNIQUE_ID_FROM_TOOL_OR_HASH_CODE:
        return match_batch_uid_or_hash(findings, candidate_qs=candidate_qs, ordering_key=ordering_key)
    return match_batch_legacy(findings, candidate_qs=candidate_qs, ordering_key=ordering_key)


# ---------------------------------------------------------------------------
# Batch dedup functions (match + persist)
# These call the match-only functions above and then persist the results.
#
# ``mark_duplicate`` is what each loop calls once it has decided on a match. It defaults to
# set_duplicate and takes the same arguments. A caller may pass its own to handle some matches
# differently (for example, to keep both findings active): return the list of findings it modified
# (an empty list when it modified none) and the loop stops looking for a match for that finding, or
# raise and the loop tries the next candidate, exactly as with set_duplicate.
# ---------------------------------------------------------------------------


def _dedupe_batch_hash_code(findings, *, candidate_qs=None, ordering_key=None, mark_duplicate=None):
    # NOTE: These functions intentionally interleave matching and set_duplicate()
    # rather than calling the match_batch_*() functions above. This is because
    # set_duplicate() modifies finding.duplicate in-memory, which affects the
    # duplicate check in subsequent loop iterations (especially for uid_or_hash).
    if not findings:
        return []
    mark_duplicate = mark_duplicate or set_duplicate
    test = findings[0].test
    candidates_by_hash = find_candidates_for_deduplication_hash(test, findings, candidate_qs=candidate_qs)
    if not candidates_by_hash:
        return []
    modified_new_findings = []
    for new_finding in findings:
        deduplicationLogger.debug(f"deduplication start for finding {new_finding.id} with DEDUPE_ALGO_HASH_CODE")
        for match in get_matches_from_hash_candidates(new_finding, candidates_by_hash, ordering_key=ordering_key):
            try:
                modified_new_findings.extend(mark_duplicate(new_finding, match, save=False))
                break
            except Exception as e:
                deduplicationLogger.debug(str(e))
    return _flush_duplicate_changes(modified_new_findings)


def _dedupe_batch_unique_id(findings, *, candidate_qs=None, ordering_key=None, mark_duplicate=None):
    if not findings:
        return []
    mark_duplicate = mark_duplicate or set_duplicate
    test = findings[0].test
    candidates_by_uid = find_candidates_for_deduplication_unique_id(test, findings, candidate_qs=candidate_qs)
    if not candidates_by_uid:
        return []
    modified_new_findings = []
    for new_finding in findings:
        deduplicationLogger.debug(f"deduplication start for finding {new_finding.id} with DEDUPE_ALGO_UNIQUE_ID_FROM_TOOL")
        for match in get_matches_from_unique_id_candidates(new_finding, candidates_by_uid, ordering_key=ordering_key):
            deduplicationLogger.debug(f"Trying to deduplicate finding {new_finding.id} against candidate {match.id}")
            try:
                modified_new_findings.extend(mark_duplicate(new_finding, match, save=False))
                deduplicationLogger.debug(f"Successfully deduplicated finding {new_finding.id} against candidate {match.id}")
                break
            except Exception as e:
                deduplicationLogger.debug(f"Exception when deduplicating finding {new_finding.id} against candidate {match.id}: {e!s}")
    return _flush_duplicate_changes(modified_new_findings)


def _dedupe_batch_uid_or_hash(findings, *, candidate_qs=None, ordering_key=None, mark_duplicate=None):
    if not findings:
        return []
    mark_duplicate = mark_duplicate or set_duplicate

    test = findings[0].test
    candidates_by_uid, existing_by_hash = find_candidates_for_deduplication_uid_or_hash(test, findings, candidate_qs=candidate_qs)
    if not (candidates_by_uid or existing_by_hash):
        return []
    modified_new_findings = []
    for new_finding in findings:
        deduplicationLogger.debug(f"deduplication start for finding {new_finding.id} with DEDUPE_ALGO_UNIQUE_ID_FROM_TOOL_OR_HASH_CODE")
        if new_finding.duplicate:
            continue

        for match in get_matches_from_uid_or_hash_candidates(new_finding, candidates_by_uid, existing_by_hash, ordering_key=ordering_key):
            try:
                modified_new_findings.extend(mark_duplicate(new_finding, match, save=False))
                break
            except Exception as e:
                deduplicationLogger.debug(str(e))
    return _flush_duplicate_changes(modified_new_findings)


def _dedupe_batch_legacy(findings, *, candidate_qs=None, ordering_key=None, mark_duplicate=None):
    if not findings:
        return []
    mark_duplicate = mark_duplicate or set_duplicate
    test = findings[0].test
    candidates_by_title, candidates_by_cwe = find_candidates_for_deduplication_legacy(test, findings, candidate_qs=candidate_qs)
    if not (candidates_by_title or candidates_by_cwe):
        return []
    modified_new_findings = []
    for new_finding in findings:
        deduplicationLogger.debug(f"deduplication start for finding {new_finding.id} with DEDUPE_ALGO_LEGACY")
        for match in get_matches_from_legacy_candidates(new_finding, candidates_by_title, candidates_by_cwe, ordering_key=ordering_key):
            try:
                modified_new_findings.extend(mark_duplicate(new_finding, match, save=False))
                break
            except Exception as e:
                deduplicationLogger.debug(str(e))
    return _flush_duplicate_changes(modified_new_findings)


def dedupe_batch_of_findings(findings, *args, candidate_qs=None, ordering_key=None, **kwargs):
    """
    Batch deduplicate a list of findings. The findings are assumed to be in the same test.

    ``candidate_qs`` and ``ordering_key`` are forwarded only when set, so a custom
    deduplication method that predates them keeps seeing exactly the arguments it saw before.
    """
    # Pro has customer implementation which will call the Pro dedupe methods, but also the normal OS dedupe methods.
    from dojo.utils import get_custom_method  # noqa: PLC0415 -- circular import
    scope_kwargs = {}
    if candidate_qs is not None:
        scope_kwargs["candidate_qs"] = candidate_qs
    if ordering_key is not None:
        scope_kwargs["ordering_key"] = ordering_key
    if batch_dedupe_method := get_custom_method("FINDING_DEDUPE_BATCH_METHOD"):
        deduplicationLogger.debug(f"Using custom deduplication method: {batch_dedupe_method.__name__}")
        return batch_dedupe_method(findings, *args, **scope_kwargs, **kwargs)

    if not findings:
        logger.debug("dedupe_batch_of_findings called with no findings")
        return []

    enabled = System_Settings.objects.get().enable_deduplication

    if enabled:
        # sort findings by id to ensure deduplication is deterministic/reproducible
        findings = sorted(findings, key=attrgetter("id"))

        test = findings[0].test
        dedup_alg = test.deduplication_algorithm

        if dedup_alg == settings.DEDUPE_ALGO_HASH_CODE:
            logger.debug(f"deduplicating finding batch with DEDUPE_ALGO_HASH_CODE - {len(findings)} findings")
            return _dedupe_batch_hash_code(findings, candidate_qs=candidate_qs, ordering_key=ordering_key)
        if dedup_alg == settings.DEDUPE_ALGO_UNIQUE_ID_FROM_TOOL:
            logger.debug(f"deduplicating finding batch with DEDUPE_ALGO_UNIQUE_ID_FROM_TOOL - {len(findings)} findings")
            return _dedupe_batch_unique_id(findings, candidate_qs=candidate_qs, ordering_key=ordering_key)
        if dedup_alg == settings.DEDUPE_ALGO_UNIQUE_ID_FROM_TOOL_OR_HASH_CODE:
            logger.debug(f"deduplicating finding batch with DEDUPE_ALGO_UNIQUE_ID_FROM_TOOL_OR_HASH_CODE - {len(findings)} findings")
            return _dedupe_batch_uid_or_hash(findings, candidate_qs=candidate_qs, ordering_key=ordering_key)
        logger.debug(f"deduplicating finding batch with LEGACY - {len(findings)} findings")
        return _dedupe_batch_legacy(findings, candidate_qs=candidate_qs, ordering_key=ordering_key)
    deduplicationLogger.debug("dedupe: skipping dedupe because it's disabled in system settings get()")
    return []


# ---------------------------------------------------------------------------
# False-positive history helpers
# ---------------------------------------------------------------------------


def _fp_candidates_qs(scope_filter, dedup_alg, findings, exclude_ids=None):
    """
    Build and return a lazy QuerySet of existing findings that could be FP matches
    for the given list of findings under the specified algorithm and scope.

    Single source of truth for the algorithm dispatch, shared between
    match_finding_to_existing_findings (returns the QS directly for chaining) and
    _fetch_fp_candidates_for_batch (evaluates it into a keyed dict).

    For the legacy algorithm, exclude_ids is intentionally ignored — this matches
    the original match_finding_to_existing_findings behaviour.
    """
    if dedup_alg == "hash_code":
        hash_codes = {f.hash_code for f in findings if getattr(f, "hash_code", None)}
        if not hash_codes:
            return Finding.objects.none()
        qs = Finding.objects.filter(**scope_filter, hash_code__in=hash_codes).exclude(hash_code=None)
        if exclude_ids:
            qs = qs.exclude(id__in=exclude_ids)
        return qs.order_by("id")

    if dedup_alg == "unique_id_from_tool":
        uids = {f.unique_id_from_tool for f in findings if getattr(f, "unique_id_from_tool", None)}
        if not uids:
            return Finding.objects.none()
        qs = Finding.objects.filter(**scope_filter, unique_id_from_tool__in=uids).exclude(unique_id_from_tool=None)
        if exclude_ids:
            qs = qs.exclude(id__in=exclude_ids)
        return qs.order_by("id")

    if dedup_alg == "unique_id_from_tool_or_hash_code":
        hash_codes = {f.hash_code for f in findings if getattr(f, "hash_code", None)}
        uids = {f.unique_id_from_tool for f in findings if getattr(f, "unique_id_from_tool", None)}
        if not hash_codes and not uids:
            return Finding.objects.none()
        cond = Q()
        if hash_codes:
            cond |= Q(hash_code__isnull=False, hash_code__in=hash_codes)
        if uids:
            cond |= Q(unique_id_from_tool__isnull=False, unique_id_from_tool__in=uids)
        qs = Finding.objects.filter(Q(**scope_filter)).filter(cond)
        if exclude_ids:
            qs = qs.exclude(id__in=exclude_ids)
        return qs.order_by("id")

    if dedup_alg == "legacy":
        pairs = {
            (f.title, f.severity, Finding.get_numerical_severity(f.severity))
            for f in findings
            if getattr(f, "title", None)
        }
        if not pairs:
            return Finding.objects.none()
        cond = Q()
        for title, severity, num_sev in pairs:
            cond |= Q(title__iexact=title, severity=severity, numerical_severity=num_sev)
        # Legacy does not exclude by id — matches the original match_finding_to_existing_findings behaviour.
        return Finding.objects.filter(**scope_filter).filter(cond).order_by("id")

    logger.error(
        "FALSE_POSITIVE_HISTORY: unexpected deduplication_algorithm '%s', returning empty candidates",
        dedup_alg,
    )
    return Finding.objects.none()


@dataclass(frozen=True)
class FalsePositiveCandidateContext:

    """
    Scope a false-positive-history candidate hook must respect if it adds candidates.

    Passed to hooks that accept a ``context`` argument so they can honor the product scope and
    the batch exclusion without re-deriving either. See the hook comment in
    ``do_false_positive_history_batch``.
    """

    product: object
    algorithm: str
    excluded_finding_ids: frozenset


def _accepts_candidate_context(hook) -> bool:
    """
    Whether ``hook`` takes a ``context`` argument.

    Lets the contract grow without breaking a plugin written against the two-argument form. A
    hook whose signature cannot be read (a builtin, or an object with a ``__call__`` that hides
    it) is treated as not accepting it, which is the behavior that existed before.
    """
    try:
        parameters = inspect.signature(hook).parameters
    except (TypeError, ValueError):
        return False
    if "context" in parameters:
        return True
    return any(p.kind is inspect.Parameter.VAR_KEYWORD for p in parameters.values())


def _fetch_fp_candidates_for_batch(findings, product, dedup_alg, *, scope_filter=None):
    """
    Fetch all existing findings in the product that could be FP matches for a batch,
    returning a dict keyed by match identifier for in-memory lookup.

    For unique_id_from_tool_or_hash_code the return value is a tuple (by_uid, by_hash).
    For all other algorithms it is a plain dict.

    ``scope_filter`` overrides which findings are searched, as a dict of filter keyword
    arguments. Defaults to the finding's own product, which is what false-positive history
    has always searched. A caller supplying one owns the scope entirely, including any
    engagement isolation it needs to express.
    """
    if scope_filter is None:
        scope_filter = {"test__engagement__product": product}
    exclude_ids = {f.id for f in findings if f.id}
    qs = _fp_candidates_qs(scope_filter, dedup_alg, findings, exclude_ids).only(
        # Keep this list in sync with every field read from candidate objects in this function.
        # Accessing a field not listed here causes Django to issue an extra SELECT per object,
        # silently negating the .only() optimisation.
        "id", "false_p", "active", "hash_code", "unique_id_from_tool", "title", "severity",
    )

    if dedup_alg == "unique_id_from_tool_or_hash_code":
        by_hash: dict = {}
        by_uid: dict = {}
        for ef in qs:
            if ef.hash_code:
                by_hash.setdefault(ef.hash_code, []).append(ef)
            if ef.unique_id_from_tool:
                by_uid.setdefault(ef.unique_id_from_tool, []).append(ef)
        return by_uid, by_hash

    if dedup_alg == "hash_code":
        result: dict = {}
        for ef in qs:
            result.setdefault(ef.hash_code, []).append(ef)
        return result

    if dedup_alg == "unique_id_from_tool":
        result = {}
        for ef in qs:
            result.setdefault(ef.unique_id_from_tool, []).append(ef)
        return result

    if dedup_alg == "legacy":
        result = {}
        for ef in qs:
            result.setdefault((ef.title.lower(), ef.severity), []).append(ef)
        return result

    return {}


def _fp_history_compares_locations(dedup_alg) -> bool:
    """
    Whether false-positive history also requires a shared location for this algorithm.

    It follows deduplication, which compares locations on ``DEDUPE_ALGO_ENDPOINT_FIELDS`` for
    hash_code and unique_id_from_tool_or_hash_code matches (``get_matches_from_hash_candidates``
    and ``get_matches_from_uid_or_hash_candidates``): many hash configurations leave the host out,
    so a hash match alone would carry a decision about one host to every other host that reports
    the same issue. unique_id_from_tool trusts the vendor's id, and legacy deduplication has its
    own location rule, so neither compares here.
    """
    return dedup_alg in {"hash_code", "unique_id_from_tool_or_hash_code"} and bool(settings.DEDUPE_ALGO_ENDPOINT_FIELDS)


def do_false_positive_history_batch(findings, *, scope_filter=None):
    """
    Batch version of do_false_positive_history.

    Processes a list of findings from the same product in a single DB round-trip
    rather than one query per finding.  All findings are expected to share the
    same test (i.e. same deduplication_algorithm and same product), which is
    guaranteed by both callers (post_process_findings_batch and bulk-edit).

    Args:
        findings: list of :model:`dojo.Finding` instances
        scope_filter: which findings the history is searched over, as filter keyword
            arguments for ``Finding.objects.filter``. ``None`` asks the
            ``FINDING_FALSE_POSITIVE_HISTORY_SCOPE_METHOD`` plugin hook, and falls back to
            the findings' own product when no hook is configured or it returns ``None``.

    """
    if not findings:
        return

    from dojo.utils import get_custom_method  # noqa: PLC0415 -- circular import

    # Optional plugin hook: the scope the history is searched over, when the caller did not say.
    # The engine's own scope is the product; a plugin (e.g. Pro) can widen it to a group of
    # products or narrow it to one engagement by returning filter keyword arguments, and keeps
    # the default by returning None. Every caller that passes no scope (the post-import task
    # included) gets the same answer, so a plugin's scope cannot depend on which door was used.
    if scope_filter is None and (scope_provider := get_custom_method("FINDING_FALSE_POSITIVE_HISTORY_SCOPE_METHOD")):
        # The provider answers for one engagement: a plugin may isolate an engagement from the
        # rest of its product, and a batch that mixes an isolated engagement with a normal one
        # (the classic bulk edit groups by product and algorithm only) has no single right scope.
        # Ask once per engagement and process each group with its own answer; a None answer
        # keeps the default for that group and is not asked again.
        by_engagement: dict = {}
        for finding in findings:
            by_engagement.setdefault(finding.test.engagement_id, []).append(finding)
        for group in by_engagement.values():
            _do_false_positive_history_batch_in_scope(group, scope_provider(group))
        return

    _do_false_positive_history_batch_in_scope(findings, scope_filter)


def _do_false_positive_history_batch_in_scope(findings, scope_filter):
    """The batch itself, once the scope is settled: ``None`` searches the findings' own product."""
    system_settings = System_Settings.objects.get()

    product = findings[0].test.engagement.product
    dedup_alg = findings[0].test.deduplication_algorithm

    from dojo.utils import get_custom_method  # noqa: PLC0415 -- circular import

    # Fetch all candidate existing findings with one DB query
    candidates = _fetch_fp_candidates_for_batch(findings, product, dedup_alg, scope_filter=scope_filter)

    # Optional plugin hook: resolve the per-finding candidate list after deduplication_algorithm
    # has produced it. A plugin may narrow the list -- e.g. by fields excluded from the hash
    # string but compared per pair, such as set-match tokens on vulnerability_ids / CWEs -- and
    # it may also return candidates that were not in the list, which is how a plugin can match on
    # an identity this function's algorithm does not know about. The return value replaces the
    # list; it is not intersected with it. Resolved once; a no-op when unset.
    #
    # A plugin that adds candidates owns three obligations, because this function cannot check
    # them without undoing the single-query fetch above:
    #   * Stay inside the scope this batch was searched over: the product, or the wider scope
    #     a FINDING_FALSE_POSITIVE_HISTORY_SCOPE_METHOD provider supplied (a dedupe pool).
    #     A candidate from outside it would replicate a false-positive verdict across a
    #     boundary the user never crossed.
    #   * Exclude the findings being processed. They are already excluded from the fetch, and a
    #     finding that reaches its own candidate list can mark itself false-positive.
    #   * Have `id`, `false_p` and `active` loaded. Candidates are fetched with `.only(...)`, so
    #     a deferred field read here costs a query per candidate.
    # `context` carries what a plugin needs to satisfy the first two without re-querying. It is
    # passed only to hooks that accept it, so existing two-argument hooks keep working.
    fp_candidate_filter = get_custom_method("FINDING_FALSE_POSITIVE_HISTORY_CANDIDATE_FILTER_METHOD")
    fp_candidate_context = None
    if fp_candidate_filter and _accepts_candidate_context(fp_candidate_filter):
        fp_candidate_context = FalsePositiveCandidateContext(
            product=product,
            algorithm=dedup_alg,
            excluded_finding_ids=frozenset(f.id for f in findings if f.id),
        )

    existing_by_finding = []
    for finding in findings:
        # Resolve candidate list(s) for this finding
        if dedup_alg == "unique_id_from_tool_or_hash_code":
            by_uid, by_hash = candidates  # type: ignore[misc]
            uid_matches = by_uid.get(finding.unique_id_from_tool, []) if finding.unique_id_from_tool else []
            hash_matches = by_hash.get(finding.hash_code, []) if finding.hash_code else []
            # Deduplicate by id while preserving both uid and hash matches
            seen: dict = {}
            for ef in uid_matches + hash_matches:
                seen.setdefault(ef.id, ef)
            existing = list(seen.values())
        elif dedup_alg == "hash_code":
            existing = candidates.get(finding.hash_code, []) if finding.hash_code else []
        elif dedup_alg == "unique_id_from_tool":
            existing = candidates.get(finding.unique_id_from_tool, []) if finding.unique_id_from_tool else []
        elif dedup_alg == "legacy":
            key = (finding.title.lower(), finding.severity) if finding.title else None
            existing = candidates.get(key, []) if key else []
        else:
            existing = []

        if fp_candidate_filter:
            if fp_candidate_context is not None:
                existing = fp_candidate_filter(finding, existing, context=fp_candidate_context)
            else:
                existing = fp_candidate_filter(finding, existing)
        existing_by_finding.append((finding, existing))

    if _fp_history_compares_locations(dedup_alg):
        # Only a pair that can change the outcome is compared: a false-positive candidate marks the
        # finding, and with retroactive history a finding that is or becomes a false positive marks
        # its active candidates. The loop below reads no other candidate, so a batch where nothing
        # is a false positive loads no locations.
        retroactive = system_settings.retroactive_false_positive_history

        def _deciding(finding, existing):
            may_be_false_p = finding.false_p or any(ef.false_p for ef in existing)
            return [ef for ef in existing if ef.false_p or (retroactive and may_be_false_p and ef.active)]

        existing_by_finding = [(finding, _deciding(finding, existing)) for finding, existing in existing_by_finding]
        # After the hook, so a candidate it added is held to the same rule. One prefetch for the
        # whole batch, findings with candidates and those candidates together; instances already
        # prefetched are skipped, and a batch with no candidates loads nothing.
        to_load = {}
        for finding, existing in existing_by_finding:
            if existing:
                if finding.pk:
                    to_load[id(finding)] = finding
                to_load.update((id(ef), ef) for ef in existing)
        if to_load:
            prefetch_related_objects(list(to_load.values()), *location_prefetch_lookups())
        # are_locations_duplicates' rule, with each finding's locations read once: a finding is
        # compared with every candidate that shares its hash, which can be one per host.
        keys: dict = {}

        def _keys(finding):
            if id(finding) not in keys:
                keys[id(finding)] = location_match_keys(finding)
            return keys[id(finding)]

        def _same_location(finding, candidate):
            finding_keys, candidate_keys = _keys(finding), _keys(candidate)
            if not finding_keys and not candidate_keys:
                return True
            return not finding_keys.isdisjoint(candidate_keys)

        existing_by_finding = [
            (finding, [ef for ef in existing if _same_location(finding, ef)])
            for finding, existing in existing_by_finding
        ]

    to_mark_as_fp_ids: set = set()

    for finding, existing in existing_by_finding:
        existing_fps = [ef for ef in existing if ef.false_p]

        if existing_fps:
            finding.false_p = True
            if finding.id:
                to_mark_as_fp_ids.add(finding.id)

        if system_settings.retroactive_false_positive_history and finding.false_p:
            for ef in existing:
                if ef.active and not ef.false_p:
                    to_mark_as_fp_ids.add(ef.id)

    if to_mark_as_fp_ids:
        deduplicationLogger.debug(
            "FALSE_POSITIVE_HISTORY (batch): marking %i finding(s) as false positive: %s",
            len(to_mark_as_fp_ids),
            sorted(to_mark_as_fp_ids),
        )
        # QuerySet.update() bypasses Django signals — intentional as this code is called during (post) save processing.
        # Note: .only() does not constrain update() — Django generates the UPDATE SQL independently.
        Finding.objects.filter(id__in=to_mark_as_fp_ids).update(false_p=True, active=False, verified=False)


def do_false_positive_history(finding, *args, **kwargs):
    """
    Replicate false positives across product.

    Mark finding as false positive if the same finding was previously marked
    as false positive in the same product, beyond that, retroactively mark
    all equal findings in the product as false positive (if they weren't already).
    The retroactively replication will be also trigerred if the finding passed as
    an argument already is a false positive. With this feature we can assure that
    on each call of this method all findings in the product complies to the rule
    (if one finding is a false positive, all equal findings in the same product also are).

    Args:
        finding (:model:`dojo.Finding`): Finding to be replicated

    """
    do_false_positive_history_batch([finding])


def match_finding_to_existing_findings(finding, product=None, engagement=None, test=None):
    """
    Customizable lookup that returns all existing findings for a given finding.

    Takes one finding as an argument and returns all findings that are equal to it
    on the same product, engagement or test. For now, only one custom filter can
    be used, so you should choose between product, engagement or test.
    The lookup is done based on the deduplication_algorithm of the given finding test.

    Args:
        finding (:model:`dojo.Finding`): Finding to be matched
        product (:model:`dojo.Product`, optional): Product to filter findings by
        engagement (:model:`dojo.Engagement`, optional): Engagement to filter findings by
        test (:model:`dojo.Test`, optional): Test to filter findings by

    """
    if product:
        custom_filter_type = "product"
        custom_filter = {"test__engagement__product": product}

    elif engagement:
        custom_filter_type = "engagement"
        custom_filter = {"test__engagement": engagement}

    elif test:
        custom_filter_type = "test"
        custom_filter = {"test": test}

    else:
        msg = "No product, engagement or test provided as argument."
        raise ValueError(msg)

    deduplication_algorithm = finding.test.deduplication_algorithm

    deduplicationLogger.debug(
        "Matching finding %i:%s to existing findings in %s %s using %s as deduplication algorithm.",
        finding.id, finding.title, custom_filter_type, list(custom_filter.values())[0], deduplication_algorithm,
    )

    if deduplication_algorithm == "legacy":
        # This is the legacy reimport behavior. Although it's pretty flawed and
        # doesn't match the legacy algorithm for deduplication, this is left as is for simplicity.
        # Re-writing the legacy deduplication here would be complicated and counter-productive.
        # If you have use cases going through this section, you're advised to create a deduplication configuration for your parser
        logger.debug("Legacy dedupe. In case of issue, you're advised to create a deduplication configuration in order not to go through this section")

    exclude_ids = {finding.id} if finding.id else set()
    qs = _fp_candidates_qs(custom_filter, deduplication_algorithm, [finding], exclude_ids=exclude_ids)

    if deduplication_algorithm == "unique_id_from_tool_or_hash_code":
        deduplicationLogger.debug(qs.query)

    return qs


def hashcode_values_writer(model_type, batch, fields):
    """
    mass_model_updater ``writer`` for the hash-recompute paths (dedupe command + tuner
    async tasks). The hash fields are text columns, so write the whole batch with one
    ``UPDATE t SET f = v.f FROM (VALUES (pk, f...), ...) WHERE t.pk = v.pk`` instead of
    bulk_update's per-row CASE/WHEN. Values are bound as parameters and cast to text
    (which also resolves the type of an all-NULL column). PostgreSQL only; falls back
    to bulk_update on other backends.
    """
    from django.db import connection  # noqa: PLC0415

    if not batch:
        return
    if connection.vendor != "postgresql":
        model_type.objects.bulk_update(batch, fields)
        return

    meta = model_type._meta
    columns = [meta.get_field(name).column for name in fields]
    row_placeholder = "(" + ",".join(["%s"] * (1 + len(fields))) + ")"
    placeholders = ",".join([row_placeholder] * len(batch))
    params = []
    for obj in batch:
        params.append(obj.pk)
        params.extend(getattr(obj, name) for name in fields)
    value_cols = ", ".join(f"c{idx}" for idx in range(1 + len(fields)))
    set_clause = ", ".join(f'"{col}" = v.c{idx + 1}::text' for idx, col in enumerate(columns))
    sql = (
        f'UPDATE "{meta.db_table}" AS t '
        f"SET {set_clause} "
        f"FROM (VALUES {placeholders}) AS v({value_cols}) "
        f'WHERE t."{meta.pk.column}" = v.c0'
    )
    with connection.cursor() as cursor:
        cursor.execute(sql, params)
