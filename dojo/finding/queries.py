import logging

from django.db.models import Count, Exists, F, Q
from django.db.models.query import Prefetch, QuerySet

try:
    from dojo.authorization.query_filters import get_auth_filter
except ImportError:
    def get_auth_filter(key): return None

from dojo.location.models import LocationFindingReference
from dojo.location.status import FindingLocationStatus
from dojo.models import (
    IMPORT_UNTOUCHED_FINDING,
    Finding,
    Test_Import_Finding_Action,
)
from dojo.request_cache import cache_for_request_or_task
from dojo.vulnerability.queries import vulnerability_id_prefetch

logger = logging.getLogger(__name__)


# Cached: all parameters are hashable, no dynamic queryset filtering
@cache_for_request_or_task
def get_authorized_findings(permission, user=None):
    impl = get_auth_filter("finding.get_authorized_findings")
    if impl:
        return impl(permission, user=user)
    return Finding.objects.all().order_by("id")


def get_authorized_findings_for_queryset(permission, queryset, user=None):
    impl = get_auth_filter("finding.get_authorized_findings_for_queryset")
    if impl:
        return impl(permission, queryset, user=user)
    return Finding.objects.all().order_by("id") if queryset is None else queryset


def prefetch_for_findings(findings, prefetch_type="all", *, exclude_untouched=True):
    """
    Unified prefetch function for findings across the application.

    Args:
        findings: QuerySet of findings to prefetch
        prefetch_type: "all" or "open" - controls risk acceptance prefetching
        exclude_untouched: Whether to exclude untouched import actions

    """
    if not isinstance(findings, QuerySet):
        logger.debug("unable to prefetch because query was already executed")
        return findings

    # Base prefetches - always needed
    prefetched_findings = findings.prefetch_related(
        "reviewers",
        "jira_issue__jira_project__jira_instance",
        "test__test_type",
        "test__engagement__jira_project__jira_instance",
        "test__engagement__product__jira_project_set__jira_instance",
        "found_by",
        "reporter",
    )

    # Conditional prefetches for non-open findings
    if prefetch_type != "open":
        prefetched_findings = prefetched_findings.prefetch_related(
            "risk_acceptance_set",
            "risk_acceptance_set__accepted_findings",
            "original_finding",
            "duplicate_finding__test__engagement",
        )

    # Import actions - configurable filtering
    if exclude_untouched:
        prefetched_findings = prefetched_findings.prefetch_related(
            Prefetch(
                "test_import_finding_action_set",
                queryset=Test_Import_Finding_Action.objects.exclude(action=IMPORT_UNTOUCHED_FINDING),
            ),
        )
    else:
        prefetched_findings = prefetched_findings.prefetch_related("test_import_finding_action_set")

    # Endpoint counts using optimized subqueries
    # Standard prefetches
    prefetched_findings = prefetched_findings.prefetch_related(
        "notes",
        "tags",
        "locations__location__url",
        "status_finding",
        "finding_group_set",
        "finding_group_set__jira_issue",  # Include both variants
        vulnerability_id_prefetch(),
    )
    base_status = LocationFindingReference.objects.prefetch_related("location__url").all()
    return prefetched_findings.annotate(
        has_endpoints=Exists(base_status),
        active_endpoint_count=Count(
            "locations",
            filter=Q(locations__status=FindingLocationStatus.Active),
            distinct=True,
        ),
        mitigated_endpoint_count=Count(
            "locations",
            filter=(~Q(locations__status=FindingLocationStatus.Active)),
            distinct=True,
        ),
    ).prefetch_related(
        Prefetch(
            "locations",
            queryset=base_status.filter(status=FindingLocationStatus.Active).annotate(is_broken=F("location__url__host_validation_failure"), object_id=F("location__id")).order_by("audit_time"),
            to_attr="active_endpoints",
        ),
        Prefetch(
            "locations",
            queryset=base_status.filter(~Q(status=FindingLocationStatus.Active)).annotate(is_broken=F("location__url__host_validation_failure"), object_id=F("location__id")).order_by("audit_time"),
            to_attr="mitigated_endpoints",
        ),
    )
