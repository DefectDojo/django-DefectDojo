from abc import ABC, abstractmethod
from typing import NamedTuple

from django.core.exceptions import PermissionDenied
from django.db.models import QuerySet
from django.utils import timezone
from drf_spectacular.utils import extend_schema
from rest_framework import serializers, status
from rest_framework.decorators import action
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

import dojo.risk_acceptance.helper as ra_helper
from dojo.authorization.api_permissions import UserHasRiskAcceptanceRelatedObjectPermission
from dojo.engagement.queries import get_authorized_engagements
from dojo.models import Engagement, Risk_Acceptance, User
from dojo.risk_acceptance.api.serializer import RiskAcceptanceSerializer
from dojo.vulnerability.queries import finding_ids_with_vulnerability_ids

# Stands for "the request did not name a date", which gets the default window, as distinct from an
# explicit null, which asks for an acceptance that never expires.
DEFAULT_EXPIRATION = object()


class AcceptedRisk(NamedTuple):
    vulnerability_id: str
    justification: str
    accepted_by: str
    expiration_date: object = DEFAULT_EXPIRATION


class AcceptedRiskSerializer(serializers.Serializer):
    vulnerability_id = serializers.CharField(
        max_length=50,
        label="Vulnerability Id",
        help_text="An id of a vulnerability in a security advisory associated with this finding. Can be a Common Vulnerabilities and Exposure (CVE) or from other sources.")
    justification = serializers.CharField(help_text="Justification for accepting findings with this vulnerability id")
    accepted_by = serializers.CharField(max_length=200, help_text="Name or email of person who accepts the risk")
    expiration_date = serializers.DateTimeField(
        required=False,
        allow_null=True,
        help_text=(
            "When the risk acceptance expires. Omit it to use the number of days in the Default Risk "
            "Acceptance Days system setting (none when that is 0); send null for one that never expires."
        ),
    )

    def create(self, validated_data):
        return AcceptedRisk(**validated_data)


class AcceptedRisksMixin(ABC):

    @property
    @abstractmethod
    def risk_application_model_class(self):
        pass

    @extend_schema(
        request=AcceptedRiskSerializer(many=True),
        responses={status.HTTP_201_CREATED: RiskAcceptanceSerializer(many=True)},
    )
    @action(methods=["post"], detail=True, permission_classes=[IsAuthenticated, UserHasRiskAcceptanceRelatedObjectPermission],
            serializer_class=AcceptedRiskSerializer, filter_backends=[], pagination_class=None)
    def accept_risks(self, request, pk=None):
        model = self.get_object()
        product = model.product if isinstance(model, Engagement) else model.engagement.product
        if not product.enable_full_risk_acceptance:
            raise PermissionDenied
        serializer = AcceptedRiskSerializer(data=request.data, many=True)
        if serializer.is_valid():
            accepted_risks = serializer.save()
        else:
            return Response(data=serializer.errors, status=status.HTTP_400_BAD_REQUEST)
        base_findings = model.unaccepted_open_findings
        owner = request.user
        engagement = model if isinstance(model, Engagement) else model.engagement
        accepted = _accept_risks(accepted_risks, base_findings, owner, engagement=engagement)
        result = RiskAcceptanceSerializer(instance=accepted, many=True)
        return Response(status=status.HTTP_201_CREATED, data=result.data)


class AcceptedFindingsMixin(ABC):

    @extend_schema(
        request=AcceptedRiskSerializer(many=True),
        responses={status.HTTP_201_CREATED: RiskAcceptanceSerializer(many=True)},
    )
    @action(methods=["post"], detail=False, permission_classes=[IsAuthenticated], serializer_class=AcceptedRiskSerializer)
    def accept_risks(self, request):
        serializer = AcceptedRiskSerializer(data=request.data, many=True)
        if serializer.is_valid():
            accepted_risks = serializer.save()
        else:
            return Response(data=serializer.errors, status=status.HTTP_400_BAD_REQUEST)
        owner = request.user
        accepted_result = []
        for engagement in get_authorized_engagements("edit"):
            if not engagement.product.enable_full_risk_acceptance:
                continue
            base_findings = engagement.unaccepted_open_findings
            accepted = _accept_risks(accepted_risks, base_findings, owner, engagement=engagement)
            accepted_result.extend(accepted)
        result = RiskAcceptanceSerializer(instance=accepted_result, many=True)
        return Response(status=201, data=result.data)


def _expiration_date(risk: AcceptedRisk):
    """The date the caller asked for, or the default window when they named none (as the classic form does)."""
    if risk.expiration_date is not DEFAULT_EXPIRATION:
        return risk.expiration_date
    if ra_helper.expiration_days() > 0:
        return ra_helper.default_expiration_date()
    return None


def _accept_risks(accepted_risks: list[AcceptedRisk], base_findings: QuerySet, owner: User, engagement: Engagement | None = None):
    """
    Create one risk acceptance per vulnerability id that matches any of base_findings, and accept those findings.

    The findings get what every other way of accepting risk gives them (the note, the endpoint
    statuses, the save signals and the JIRA push and comment), through the batched
    ra_helper.accept_findings_in_bulk(). Each risk acceptance is linked to `engagement` first,
    so the note and the JIRA comment can link to its page.
    """
    accepted = []
    for risk in accepted_risks:
        # Resolve to concrete ids in two flat steps and update by primary key. Composing the
        # vulnerability subquery into base_findings and calling update() on that makes Django
        # emit "id IN (SELECT ... FROM dojo_finding ...)", a self-join four tables deep; when
        # the planner underestimates these tables (e.g. vacuumed but never analyzed) it runs
        # as nested sequential scans and a single UPDATE can take minutes.
        vulnerability_finding_ids = list(finding_ids_with_vulnerability_ids(risk.vulnerability_id, lookup="exact"))
        if not vulnerability_finding_ids:
            continue
        finding_ids = list(base_findings.filter(id__in=vulnerability_finding_ids).values_list("id", flat=True))
        if finding_ids:
            # TODO: we could use risk.vulnerability_id to name the risk_acceptance, but would need to check for existing risk_acceptances in that case
            # so for now we add some timestamp based suffix
            name = risk.vulnerability_id + " via api at " + timezone.now().strftime("%b %d, %Y, %H:%M:%S")
            acceptance = Risk_Acceptance.objects.create(owner=owner, name=name[:100],
                                                        decision=Risk_Acceptance.TREATMENT_ACCEPT,
                                                        decision_details=risk.justification,
                                                        accepted_by=risk.accepted_by[:200],
                                                        expiration_date=_expiration_date(risk))
            if engagement is not None:
                engagement.risk_acceptance.add(acceptance)
            acceptance.accepted_findings.set(finding_ids)
            ra_helper.accept_findings_in_bulk(owner, acceptance, finding_ids)
            acceptance.save()
            accepted.append(acceptance)

    return accepted
