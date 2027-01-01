import json
import re

import requests
from rest_framework import serializers

from dojo.jira import services as jira_services
from dojo.jira.models import (
    is_valid_transition_fields,
    sla_notification_conflict,
    sla_notification_conflict_message,
    transition_fields_message,
)
from dojo.jira.queries import get_authorized_jira_projects
from dojo.models import (
    JIRA_Instance,
    JIRA_Issue,
    JIRA_Project,
)
from dojo.system_settings.behaviour import jira_issue_type_choices
from dojo.utils import parse_json_string

JIRA_ID_OR_KEY = re.compile(r"(?:[A-Z][A-Z0-9_]*-)?[1-9][0-9]*", re.IGNORECASE | re.ASCII)
JIRA_KEY = re.compile(r"[A-Z][A-Z0-9_]*-[1-9][0-9]*", re.IGNORECASE | re.ASCII)


class JIRAIssueSerializer(serializers.ModelSerializer):
    url = serializers.SerializerMethodField(read_only=True)

    class Meta:
        model = JIRA_Issue
        fields = "__all__"

    def get_fields(self):
        fields = super().get_fields()
        # The jira_project relation is writable, so restrict the choosable
        # projects to the ones the caller is allowed to edit. Otherwise the
        # field would resolve any project id from the full manager on write.
        jira_project_field = fields.get("jira_project")
        user = getattr(self.context.get("request"), "user", None)
        # Only narrow for a real authenticated request. An anonymous/absent
        # user (e.g. OpenAPI schema generation) keeps the default queryset and
        # must not be handed to the authorization filter.
        if jira_project_field is not None and user is not None and not user.is_anonymous:
            jira_project_field.queryset = get_authorized_jira_projects("edit", user=user)
        return fields

    def get_url(self, obj) -> str | None:
        return jira_services.get_issue_url(obj)

    def validate_jira_id(self, value):
        if self.instance is not None and value == self.instance.jira_id:
            return value
        if not JIRA_ID_OR_KEY.fullmatch(value):
            msg = "Enter the id or the key of a JIRA issue, for example 10001 or ABC-1."
            raise serializers.ValidationError(msg)
        return value

    def validate_jira_key(self, value):
        if self.instance is not None and value == self.instance.jira_key:
            return value
        if not JIRA_KEY.fullmatch(value):
            msg = "Enter the key of a JIRA issue, for example ABC-1."
            raise serializers.ValidationError(msg)
        return value

    def validate(self, data):
        if self.context["request"].method == "PATCH":
            engagement = data.get("engagement", self.instance.engagement)
            finding = data.get("finding", self.instance.finding)
            finding_group = data.get(
                "finding_group", self.instance.finding_group,
            )
        else:
            engagement = data.get("engagement", None)
            finding = data.get("finding", None)
            finding_group = data.get("finding_group", None)

        if (
            (engagement and not finding and not finding_group)
            or (finding and not engagement and not finding_group)
            or (finding_group and not engagement and not finding)
        ):
            pass
        else:
            msg = "Either engagement or finding or finding_group has to be set."
            raise serializers.ValidationError(msg)

        link = {
            field: data.get(field, getattr(self.instance, field, None))
            for field in ("jira_id", "jira_key", "jira_project")
        }
        mapped = {"finding": finding, "finding_group": finding_group, "engagement": engagement}
        # A saved link stays editable as long as the request points it at the same Jira issue and the same object.
        if self.instance is None or any(
            getattr(self.instance, field) != value for field, value in (link | mapped).items()
        ):
            target = finding or finding_group or engagement
            references = [(link["jira_key"], link["jira_id"])]
            # Jira can know an issue by a reference that matches no stored value (a key it kept after a project
            # move), so ask Jira which issue the reference names, as the classic finding form does.
            if (resolved := self._resolve_jira_issue(target, link)) is not None:
                references.append((resolved.key, str(resolved.id)))
            for jira_key, jira_id in references:
                linked = jira_services.already_linked(
                    target,
                    jira_key,
                    jira_id,
                    jira_project=link["jira_project"],
                    exclude_id=getattr(self.instance, "id", None),
                )
                if linked is not None:
                    msg = f"JIRA issue {link['jira_key']} is already linked to another object."
                    raise serializers.ValidationError(msg)

        return data

    @staticmethod
    def _resolve_jira_issue(target, link):
        """
        Get the Jira issue the submitted reference names, when the mapping's Jira project is configured.

        Returns None when Jira is disabled or no Jira server is configured for the mapping. Refuses a reference
        that the Jira server cannot resolve.
        """
        if not jira_services.is_enabled():
            return None
        jira_project = link["jira_project"] or jira_services.get_project(target)
        if jira_project is None or jira_project.jira_instance is None:
            return None
        reference = link["jira_id"] or link["jira_key"]
        try:
            issue = jira_services.jira_get_issue(jira_project, reference)
        except requests.exceptions.RequestException:
            issue = None
        if not issue:
            msg = f"JIRA issue {reference} does not exist or cannot be retrieved."
            raise serializers.ValidationError(msg)
        return issue


class JIRAInstanceSerializer(serializers.ModelSerializer):
    class Meta:
        model = JIRA_Instance
        fields = "__all__"
        extra_kwargs = {
            "password": {"write_only": True},
        }

    def get_fields(self):
        fields = super().get_fields()
        # The issue types are this instance's, read per request (jira_issue_type_choices).
        fields["default_issue_type"] = serializers.ChoiceField(
            choices=jira_issue_type_choices(),
            required=False,
            help_text=JIRA_Instance._meta.get_field("default_issue_type").help_text,
        )
        return fields

    def validate(self, data):
        # Keep the stored password only while the URL stays the same, as the UI does.
        if self.instance is not None and "url" in data and not data.get("password") and not jira_services.url_unchanged(self.instance, data["url"]):
            raise serializers.ValidationError({"password": "This field is required when changing the URL."})
        return super().validate(data)


class JIRAProjectSerializer(serializers.ModelSerializer):
    class Meta:
        model = JIRA_Project
        fields = "__all__"

    def validate(self, data):
        if self.context["request"].method == "PATCH":
            engagement = data.get("engagement", self.instance.engagement)
            product = data.get("product", self.instance.product)
        else:
            engagement = data.get("engagement", None)
            product = data.get("product", None)

        if (engagement and product) or (not engagement and not product):
            msg = "Either engagement or product has to be set."
            raise serializers.ValidationError(msg)

        for json_field in ("custom_fields", "close_transition_fields", "reopen_transition_fields"):
            if json_field in data and isinstance(data[json_field], str):
                try:
                    data[json_field] = parse_json_string(data[json_field])
                except json.JSONDecodeError as e:
                    raise serializers.ValidationError({json_field: f"Invalid JSON: {e}"}) from e

        for json_field in ("close_transition_fields", "reopen_transition_fields"):
            if json_field in data and not is_valid_transition_fields(data[json_field]):
                raise serializers.ValidationError({json_field: transition_fields_message()})

        # A field the request leaves out keeps its stored value (or its default on create).
        send, suppress = (
            data.get(field, getattr(self.instance, field, False))
            for field in ("product_jira_sla_notification", "suppress_sla_notification_comments")
        )
        if sla_notification_conflict(send, suppress):
            raise serializers.ValidationError({"suppress_sla_notification_comments": sla_notification_conflict_message()})

        return data


class EngagementUpdateJiraEpicSerializer(serializers.Serializer):
    epic_name = serializers.CharField(required=False, max_length=200)
    epic_priority = serializers.CharField(required=False, allow_null=True)
