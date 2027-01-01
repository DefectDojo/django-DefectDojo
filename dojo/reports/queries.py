
from django.db.models import Exists, OuterRef, Prefetch, QuerySet

from dojo.authorization.roles_permissions import Permissions
from dojo.finding.queries import get_authorized_findings, prefetch_for_findings
from dojo.location.models import LocationFindingReference
from dojo.location.queries import annotate_location_counts_and_status, authorized_finding_references
from dojo.location.status import FindingLocationStatus


def active_location_reference(user, product=None):
    """
    Condition for a Location with an active finding the user may see.

    A Location is shared by every product that recorded it, so the status of findings
    in other products must not make it show up as vulnerable here.
    """
    references = authorized_finding_references(user).filter(location=OuterRef("pk"), status=FindingLocationStatus.Active)
    if product is not None:
        references = references.filter(finding__test__engagement__product=product)
    return Exists(references)


def prefetch_related_findings_for_report(findings: QuerySet) -> QuerySet:
    # This function is the single authority for the report's finding prefetch set. The caller may
    # hand us a queryset that already carries its own prefetch_related lookups (the finding viewset's
    # get_queryset prefetches vulnerability_references for the finding serializer, for example).
    # Layering the report's own vulnerability_id_prefetch() on top of that would register the same
    # relation twice with two different Prefetch querysets, which makes Django raise
    # "'vulnerability_references' lookup was already seen with a different queryset" while the report
    # serializer iterates the queryset -- surfacing as a 500 on report generation. Reset any inherited
    # prefetches first so this function owns the complete, conflict-free set.
    findings = findings.prefetch_related(None)
    return prefetch_for_findings(
        findings.prefetch_related(
            # Some of the fields are removed here because they are being
            # prefetched in the prefetch_for_findings function
            "test__engagement__product__prod_type",
            "risk_acceptance_set__accepted_findings",
            "burprawrequestresponse_set",
            "files",
            "reporter",
            "mitigated_by",
        ),
    )


def prefetch_related_endpoints_for_report(endpoints: QuerySet, user=None) -> QuerySet:
    # Locations are shared across products, so an authorized Location says
    # nothing about who may see the findings hanging off it.
    return annotate_location_counts_and_status(
        endpoints.prefetch_related(
            "tags",
            Prefetch(
                "findings",
                queryset=LocationFindingReference.objects.filter(
                    status=FindingLocationStatus.Active,
                    finding__in=get_authorized_findings(Permissions.Finding_View, user=user),
                )
                .prefetch_related("finding")
                .order_by("finding__numerical_severity"),
                to_attr="_active_annotated_findings",
            ),
        ),
        user=user,
    )
