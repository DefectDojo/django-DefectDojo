from django.core.exceptions import PermissionDenied, ValidationError
from django.urls import reverse
from django.utils.translation import gettext as _
from drf_spectacular.utils import extend_schema_field
from rest_framework import serializers

import dojo.risk_acceptance.helper as ra_helper
from dojo.finding.queries import get_authorized_findings
from dojo.models import Engagement, Finding
from dojo.notes.api.serializer import NoteSerializer
from dojo.risk_acceptance.models import Risk_Acceptance


class RiskAcceptanceProofSerializer(serializers.ModelSerializer):
    path = serializers.FileField(required=True)

    class Meta:
        model = Risk_Acceptance
        fields = ["path"]


class RiskAcceptanceExpireSerializer(serializers.Serializer):
    reason = serializers.CharField(required=False, allow_blank=True, max_length=2000)


class RiskAcceptanceReinstateSerializer(serializers.Serializer):
    expiration_date = serializers.DateTimeField(
        required=False,
        allow_null=True,
        help_text=(
            "New expiration date. Omit it to reinstate for the number of days configured in "
            "the Risk Acceptance Form Default Days system setting."
        ),
    )
    reason = serializers.CharField(required=False, allow_blank=True, max_length=2000)


class RiskAcceptanceToNotesSerializer(serializers.Serializer):
    risk_acceptance_id = serializers.PrimaryKeyRelatedField(
        queryset=Risk_Acceptance.objects.all(), many=False, allow_null=True,
    )
    notes = NoteSerializer(many=True)


class RiskAcceptanceSerializer(serializers.ModelSerializer):
    path = serializers.SerializerMethodField()

    def to_internal_value(self, data):
        # A new acceptance with no expiration_date in the request gets the configured window
        # (risk_acceptance_form_default_days, the same default the classic form and reinstate use),
        # so one created over the API does not silently live forever. Only an omitted key is
        # defaulted: an explicit null is how a caller asks for an acceptance that never expires.
        validated = super().to_internal_value(data)
        if self.instance is None and "expiration_date" not in validated and ra_helper.expiration_days() > 0:
            validated["expiration_date"] = ra_helper.default_expiration_date()
        return validated

    def create(self, validated_data):
        instance = super().create(validated_data)
        user = getattr(self.context.get("request", None), "user", None)
        ra_helper.add_findings_to_risk_acceptance(user, instance, instance.accepted_findings.all())

        # Add risk acceptance to engagement
        # This is fine as Pro has its own model + relationshop to track links with engagements.
        if instance.accepted_findings.exists():
            engagement = instance.accepted_findings.first().test.engagement
            engagement.risk_acceptance.add(instance)

        return instance

    def update(self, instance, validated_data):
        # Determine findings to risk accept, and findings to unaccept risk. A partial update
        # that does not send accepted_findings leaves the accepted findings as they are.
        findings_to_add = findings_to_remove = Finding.objects.none()
        if "accepted_findings" in validated_data:
            existing_findings = Finding.objects.filter(risk_acceptance=self.instance.id)
            new_findings_ids = [x.id for x in validated_data["accepted_findings"]]
            new_findings = Finding.objects.filter(id__in=new_findings_ids)
            findings_to_add = set(new_findings) - set(existing_findings)
            findings_to_remove = set(existing_findings) - set(new_findings)
            findings_to_add = Finding.objects.filter(id__in=[x.id for x in findings_to_add])
            findings_to_remove = Finding.objects.filter(id__in=[x.id for x in findings_to_remove])
        old_expiration_date = self.instance.expiration_date
        # Make the update in the database
        instance = super().update(instance, validated_data)
        user = getattr(self.context.get("request", None), "user", None)
        # Add the new findings
        ra_helper.add_findings_to_risk_acceptance(user, instance, findings_to_add)
        # Remove the ones that were not present in the payload
        for finding in findings_to_remove:
            ra_helper.remove_finding_from_risk_acceptance(user, instance, finding)

        if instance.expiration_date != old_expiration_date:
            ra_helper.reinstate(instance, old_expiration_date)

        # Handle orphaned risk acceptances: link to engagement if it now has findings
        # This is fine as Pro has its own model + relationshop to track links with engagements.
        if instance.accepted_findings.exists() and not instance.engagement:
            engagement = instance.accepted_findings.first().test.engagement
            engagement.risk_acceptance.add(instance)

        return instance

    def validate_findings_not_accepted_elsewhere(self, findings_ids):
        """
        Refuse a finding that is already risk accepted, through another acceptance or a simple risk acceptance.

        A finding belongs to one acceptance: removing it from one, or expiring one, clears the finding's
        single risk_accepted flag, so a second acceptance would be left holding an active finding. Keyed on
        the flag rather than on membership, so a finding an expired acceptance kept may be accepted again.
        Findings this acceptance already holds are not checked.
        """
        added_ids = set(findings_ids)
        if self.instance is not None:
            added_ids -= set(self.instance.accepted_findings.values_list("id", flat=True))
        held = Finding.objects.filter(id__in=added_ids, risk_accepted=True).order_by("id").values_list("id", "title")
        if messages := [
            _('Finding "%(title)s" (%(id)s) is already risk accepted. A finding can be in only one risk acceptance.')
            % {"title": title, "id": finding_id}
            for finding_id, title in held
        ]:
            raise serializers.ValidationError({"accepted_findings": messages})

    @extend_schema_field(serializers.CharField())
    def get_path(self, obj):
        path = "No proof has been supplied"
        if obj.filename() is None:
            return path
        # Read through the relation, so a prefetched engagement_set serves it with no query. Same row as
        # Engagement.objects.filter(risk_acceptance=obj).first(): Engagement's manager orders by id, prefetched or not.
        engagement = next(iter(obj.engagement_set.all()), None)
        if engagement:
            path = reverse(
                "download_risk_acceptance", args=(engagement.id, obj.id),
            )
            request = self.context.get("request")
            if request:
                path = request.build_absolute_uri(path)
        return path

    @extend_schema_field(serializers.IntegerField())
    def get_engagement(self, obj):
        from dojo.engagement.api.serializer import (  # noqa: PLC0415 -- lazy import, avoids circular dependency
            EngagementSerializer,
        )
        engagement = Engagement.objects.filter(
            risk_acceptance__id__in=[obj.id],
        ).first()
        return EngagementSerializer(read_only=True).to_representation(
            engagement,
        )

    def validate(self, data):
        def validate_findings_have_same_engagement(finding_objects: list[Finding]):
            engagements = finding_objects.values_list("test__engagement__id", flat=True).distinct().count()
            if engagements > 1:
                msg = "You are not permitted to add findings from multiple engagements"
                raise PermissionDenied(msg)

        # Each finding once, in the order first named: a repeated id is the same finding, and left
        # in it makes the list longer than the authorized rows counted below, which read as a
        # finding the caller may not see.
        findings = list(dict.fromkeys(data.get("accepted_findings", [])))
        if "accepted_findings" in data:
            data["accepted_findings"] = findings
        findings_ids = [x.id for x in findings]
        finding_objects = Finding.objects.filter(id__in=findings_ids)
        authed_findings = get_authorized_findings("edit").filter(id__in=findings_ids)
        if len(findings) != len(authed_findings):
            msg = "You are not permitted to add one or more selected findings to this risk acceptance"
            raise PermissionDenied(msg)
        self.validate_findings_not_accepted_elsewhere(findings_ids)
        if self.context["request"].method == "POST":
            validate_findings_have_same_engagement(finding_objects)

            # Validate product allows full risk acceptance BEFORE creating instance
            if finding_objects.exists():
                engagement = finding_objects.first().test.engagement
                if not engagement.product.enable_full_risk_acceptance:
                    msg = "Full risk acceptance is not enabled for this product"
                    raise PermissionDenied(msg)
        elif self.context["request"].method in {"PATCH", "PUT"}:
            # Use the reverse relation instead of filtering
            existing_findings = self.instance.accepted_findings.all()
            existing_and_new_findings = existing_findings | finding_objects
            validate_findings_have_same_engagement(existing_and_new_findings)

            # Explicit check to prevent engagement switching
            risk_acceptance_engagement = self.instance.engagement
            if risk_acceptance_engagement and finding_objects.exists():
                new_findings_engagement = finding_objects.first().test.engagement
                if risk_acceptance_engagement.id != new_findings_engagement.id:
                    msg = f"Risk Acceptance belongs to engagement {risk_acceptance_engagement.id}. Cannot add findings from engagement {new_findings_engagement.id}"
                    raise ValidationError(msg)

            # Newly accepted findings must belong to a product that allows full risk acceptance,
            # matching the check applied on creation. Findings this risk acceptance already holds
            # are not re-checked, so edits that do not add findings (for example changing the
            # expiration date) keep working after the product flag is turned off.
            new_findings = finding_objects.exclude(id__in=existing_findings.values_list("id", flat=True))
            if new_findings.exists():
                product = new_findings.first().test.engagement.product
                if not product.enable_full_risk_acceptance:
                    msg = "Full risk acceptance is not enabled for this product"
                    raise PermissionDenied(msg)
        return data

    class Meta:
        model = Risk_Acceptance
        fields = "__all__"
