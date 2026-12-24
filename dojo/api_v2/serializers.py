import json
import logging
import re
import time
from datetime import datetime

import django_tagulous as tagulous
import six
from django.contrib.auth.models import Permission
from django.core.exceptions import ValidationError
from django.db import connection, transaction
from django.db.utils import IntegrityError
from django.utils import timezone
from django.utils.translation import gettext_lazy as _
from drf_spectacular.utils import extend_schema_field
from rest_framework import serializers
from rest_framework.exceptions import NotFound
from rest_framework.exceptions import ValidationError as RestFrameworkValidationError

from dojo.endpoint.queries import get_authorized_endpoints
from dojo.importers.auto_create_context import AutoCreateContextManager
from dojo.importers.base_importer import BaseImporter
from dojo.importers.default_importer import DefaultImporter
from dojo.importers.default_reimporter import DefaultReImporter
from dojo.importers.name_aliases import normalize_import_name_aliases
from dojo.location.feature import locations_enabled
from dojo.location.models import Location, LocationProductReference
from dojo.location.queries import get_authorized_locations
from dojo.models import (
    DEDUPLICATION_EXECUTION_MODE_CHOICES,
    IMPORT_ACTIONS,
    SEVERITIES,
    SEVERITY_CHOICES,
    STATS_FIELDS,
    App_Analysis,
    Development_Environment,
    Dojo_User,
    DojoMeta,
    Endpoint,
    Engagement,
    FileUpload,
    Finding,
    Finding_Group,
    Language_Type,
    Languages,
    Network_Locations,
    Notes,
    Product,
    SLA_Configuration,
    Sonarqube_Issue,
    Sonarqube_Issue_Transition,
    Test,
    User,
)
from dojo.product.queries import get_authorized_products
from dojo.product_announcements import (
    LargeScanSizeProductAnnouncement,
    ScanTypeProductAnnouncement,
)
from dojo.system_settings.behaviour import get_setting as get_behaviour_setting
from dojo.tools.factory import (
    get_choices_sorted,
    requires_file,
)
from dojo.utils import is_scan_file_too_large, parse_json_string
from dojo.validators import ImporterFileExtensionValidator, tag_validator

logger = logging.getLogger(__name__)
deduplicationLogger = logging.getLogger("dojo.specific-loggers.deduplication")


def get_product_id_from_dict(data):
    product_id = data.get("product", None)
    if product_id:
        if isinstance(product_id, Product):
            product_id = product_id.id
        elif isinstance(product_id, str) and not product_id.isdigit():
            msg = "product must be an integer"
            raise serializers.ValidationError(msg)
    return product_id


class StatusStatisticsSerializer(serializers.Serializer):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        for stat in STATS_FIELDS:
            self.fields[stat.lower()] = serializers.IntegerField()


class SeverityStatusStatisticsSerializer(serializers.Serializer):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        for sev in SEVERITIES:
            self.fields[sev.lower()] = StatusStatisticsSerializer()

        self.fields["total"] = StatusStatisticsSerializer()


class DeltaStatisticsSerializer(serializers.Serializer):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        for action in IMPORT_ACTIONS:
            self.fields[
                action[1].lower()
            ] = SeverityStatusStatisticsSerializer()


class ImportStatisticsSerializer(serializers.Serializer):
    before = SeverityStatusStatisticsSerializer(
        required=False,
        help_text=_("Finding statistics as stored in Defect Dojo before the import"),
    )
    delta = DeltaStatisticsSerializer(
        required=False,
        help_text=_("Finding statistics of modifications made by the reimport. Only available when TRACK_IMPORT_HISTORY has not been disabled."),
    )
    after = SeverityStatusStatisticsSerializer(
        help_text=_("Finding statistics as stored in Defect Dojo after the import"),
    )


def dedupe_tag_names(names):
    """
    Keep the first name of each group that Postgres UPPER() folds together, in input order.

    Tagulous finds a tag with UPPER(name) = UPPER(%s). Postgres and Python fold some letters differently
    (dotless i, long s, final sigma), so the fold runs in the database unless every name is ASCII.
    """
    if not names:
        return []
    if all(name.isascii() for name in names):
        first = {}
        for name in names:
            first.setdefault(name.upper(), name)
        return list(first.values())
    with connection.cursor() as cursor:
        cursor.execute(
            "SELECT n FROM ("
            " SELECT DISTINCT ON (UPPER(n)) n, i FROM unnest(%s::text[]) WITH ORDINALITY AS t(n, i)"
            " ORDER BY UPPER(n), i"
            ") AS first_spelling ORDER BY i",
            [names],
        )
        return [row[0] for row in cursor.fetchall()]


@extend_schema_field(
    serializers.ListField(child=serializers.CharField()),
)  # also takes basic python types
class TagListSerializerField(serializers.ListField):
    child = serializers.CharField()
    default_error_messages = {
        "not_a_list": _(
            'Expected a list of items but got type "{input_type}".',
        ),
        "invalid_json": _(
            "Invalid json list. A tag list submitted in string"
            " form must be valid json.",
        ),
        "not_a_str": _("All list items must be of string type."),
        "tag_too_long": _("Ensure each tag has no more than {max_length} characters."),
    }
    order_by = None

    def __init__(self, **kwargs):
        pretty_print = kwargs.pop("pretty_print", True)

        style = kwargs.pop("style", {})
        kwargs["style"] = {"base_template": "textarea.html"}
        kwargs["style"].update(style)

        super().__init__(**kwargs)

        self.pretty_print = pretty_print

    def to_internal_value(self, data):
        if isinstance(data, list) and data == [""] and self.allow_empty:
            return []
        if isinstance(data, six.string_types):
            # An empty or blank string is the empty list, the same as [].
            if not data.strip():
                return []
            try:
                data = parse_json_string(data)
            except ValueError:
                self.fail("invalid_json")

        logger.debug("data as json: %s", data)

        if not isinstance(data, list):
            self.fail("not_a_list", input_type=type(data).__name__)

        data_safe = []
        for s in data:
            # Ensure if the element in the list is  string
            if not isinstance(s, six.string_types):
                self.fail("not_a_str")
            # Run the children validation
            self.child.run_validation(s)
            # Split the tags up in any way we need to
            substrings = re.findall(r'(?:"[^"]*"|[^",]+)', s)
            # Validate the tag to ensure it doesn't contain invalid characters
            max_length = Finding.tags.tag_model._meta.get_field("name").max_length
            for sub in substrings:
                tag_validator(sub, exception_class=RestFrameworkValidationError)
                # The tag table's name column is varchar(max_length) and every tag field
                # lowercases before saving, so measure the lowercased tag: a longer one
                # fails the INSERT with a DataError (a 500) instead of a 400 here.
                if len(sub.lower()) > max_length:
                    self.fail("tag_too_long", max_length=max_length)
            data_safe.extend(substrings)

        data_safe = dedupe_tag_names(data_safe)
        logger.debug("result after rendering tags: %s", data_safe)
        return data_safe

    def to_representation(self, value):
        if not isinstance(value, list):
            # we can't use isinstance because TagRelatedManager is non-existing class
            # it cannot be imported or referenced, so we fallback to string
            # comparison
            if type(value).__name__ == "TagRelatedManager":
                value = value.get_tag_list()
            elif isinstance(value, str):
                value = tagulous.utils.parse_tags(value)
            else:
                msg = f"unable to convert {type(value).__name__} into list of tags"
                raise ValueError(msg)
        return value


class MetaSerializer(serializers.ModelSerializer):
    product = serializers.PrimaryKeyRelatedField(
        queryset=Product.objects.all(),
        required=False,
        default=None,
        allow_null=True,
    )
    endpoint = serializers.PrimaryKeyRelatedField(
        queryset=Location.objects.all(),
        required=False,
        default=None,
        allow_null=True,
    )
    location = serializers.PrimaryKeyRelatedField(
        queryset=Location.objects.all(),
        required=False,
        default=None,
        allow_null=True,
    )
    # A Location is shared by every product that recorded the same value, so location
    # metadata is scoped to one product. ``editable=False`` on the model keeps it out of
    # ``ModelSerializer``'s generated fields, so it is declared here to be writable.
    location_product = serializers.PrimaryKeyRelatedField(
        queryset=Product.objects.all(),
        required=False,
        default=None,
        allow_null=True,
    )
    finding = serializers.PrimaryKeyRelatedField(
        queryset=Finding.objects.all(),
        required=False,
        default=None,
        allow_null=True,
    )

    def validate(self, data):
        if locations_enabled():
            # Legacy clients name the location through ``endpoint``. The field defaults to
            # None, so only an endpoint that was actually given may stand in for ``location``;
            # popping unconditionally used to replace a real location with None.
            endpoint = data.pop("endpoint", None)
            if endpoint is not None:
                data["location"] = endpoint
        if (location_product := data.get("location_product")) is not None:
            if (location := data.get("location")) is None:
                raise serializers.ValidationError({"location_product": "location_product only applies to location metadata."})
            if not LocationProductReference.objects.filter(location=location, product=location_product).exists():
                raise serializers.ValidationError({"location_product": "The product does not reference this location."})
        elif (location := data.get("location")) is not None and locations_enabled():
            # Location metadata belongs to one product. A location recorded by a single
            # product is scoped to it; one recorded by several products takes the caller's
            # product when that is unambiguous, and otherwise the request has to say which one.
            referencing = Product.objects.filter(locations__location=location)
            if referencing.count() == 1:
                data["location_product"] = referencing.get()
            elif referencing.count() > 1:
                user = getattr(self.context.get("request"), "user", None)
                products = get_authorized_products("edit", user=user).filter(locations__location=location) if user else Product.objects.none()
                if products.count() != 1:
                    raise serializers.ValidationError({"location_product": "location_product is required for location metadata."})
                data["location_product"] = products.get()
        DojoMeta(**data).clean()
        return data

    # TODO: Delete this after the move to Locations
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        if not locations_enabled():
            self.fields["endpoint"] = serializers.PrimaryKeyRelatedField(
                queryset=Endpoint.objects.all(),
                required=False,
                default=None,
                allow_null=True,
            )

    class Meta:
        model = DojoMeta
        fields = "__all__"


class MetadataSerializer(serializers.Serializer):
    name = serializers.CharField(max_length=120)
    value = serializers.CharField(max_length=300)


class MetaMainSerializer(serializers.Serializer):
    id = serializers.IntegerField(read_only=True)

    product = serializers.PrimaryKeyRelatedField(
        queryset=Product.objects.all(),
        required=False,
        default=None,
        allow_null=True,
    )
    finding = serializers.PrimaryKeyRelatedField(
        queryset=Finding.objects.all(),
        required=False,
        default=None,
        allow_null=True,
    )
    metadata = MetadataSerializer(many=True)

    # TODO: Delete this after the move to Locations
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        if not locations_enabled():
            self.fields["endpoint"] = serializers.PrimaryKeyRelatedField(
                queryset=Endpoint.objects.all(),
                required=False,
                default=None,
                allow_null=True,
            )

    def validate(self, data):
        product_id = data.get("product", None)
        endpoint_id = data.get("endpoint", None)
        finding_id = data.get("finding", None)
        metadata = data.get("metadata")

        for item in metadata:
            # this will only verify that one and only one of product, endpoint, or finding is passed...
            DojoMeta(product=product_id,
                     endpoint=endpoint_id,
                     finding=finding_id,
                     name=item.get("name"),
                     value=item.get("value")).clean()

        return data


# Engagement serializers live in dojo/engagement/api/serializer.py.
# EngagementSerializer is re-exported here because ReportGenerateSerializer and
# RiskAcceptanceSerializer (below) still reference it. The other engagement
# serializers are imported directly from dojo.engagement.api by their consumers.
from dojo.engagement.api.serializer import (  # noqa: E402, F401 -- backward compat
    EngagementCheckListSerializer,
    EngagementSerializer,
)
from dojo.file_uploads.api.serializer import (  # noqa: E402, F401 -- re-export; prefetcher + lazy consumers in finding/test/engagement
    FileSerializer,
    RawFileSerializer,
)
from dojo.note_type.api.serializer import NoteTypeSerializer  # noqa: E402, F401 -- re-export for prefetcher discovery
from dojo.notes.api.serializer import (  # noqa: E402, F401 -- re-export; prefetcher + RiskAcceptanceToNotesSerializer + lazy consumers
    NoteHistorySerializer,
    NoteSerializer,
)

# Product serializers live in dojo/product/api/serializer.py. ProductSerializer is
# re-exported because ReportGenerateSerializer (below) still references it;
# ProductMetaSerializer because dojo/asset/api/serializers.py imports it.
from dojo.product.api.serializer import (  # noqa: E402 -- backward compat
    ProductMetaSerializer,  # noqa: F401 -- backward compat
    ProductSerializer,
)
from dojo.product_type.api.serializer import ProductTypeSerializer  # noqa: E402
from dojo.user.api.serializer import (  # noqa: E402, F401 -- backward compat + prefetcher discovery
    AddUserSerializer,
    UserContactInfoSerializer,
    UserProfileSerializer,
    UserSerializer,
    UserStubSerializer,
)


class AppAnalysisSerializer(serializers.ModelSerializer):
    tags = TagListSerializerField(required=False)

    class Meta:
        model = App_Analysis
        fields = "__all__"


from dojo.endpoint.api.serializer import (  # noqa: E402, F401 -- re-export; prefetcher discovery requires all moved ModelSerializers here
    EndpointParamsSerializer,
    EndpointSerializer,
    EndpointStatusSerializer,
)
from dojo.jira.api.serializers import (  # noqa: E402, F401 -- backward compat re-export
    JIRAInstanceSerializer,
    JIRAIssueSerializer,
    JIRAProjectSerializer,
)
from dojo.regulations.api.serializer import RegulationSerializer  # noqa: E402, F401 -- re-export; prefetcher discovery


class SonarqubeIssueSerializer(serializers.ModelSerializer):
    class Meta:
        model = Sonarqube_Issue
        fields = "__all__"


class SonarqubeIssueTransitionSerializer(serializers.ModelSerializer):
    class Meta:
        model = Sonarqube_Issue_Transition
        fields = "__all__"


from dojo.development_environment.api.serializer import (  # noqa: E402 -- re-export; prefetcher discovery
    DevelopmentEnvironmentSerializer,  # noqa: F401 -- re-export; prefetcher discovery
)

# Risk acceptance serializers live in dojo/risk_acceptance/api/serializer.py. Re-exported here
# for backward compat: RiskAcceptanceSerializer is lazy-imported by dojo/finding/api/serializer.py
# (schema overrides); the ModelSerializers must also stay discoverable by the prefetcher.
from dojo.risk_acceptance.api.serializer import (  # noqa: E402 -- backward compat / prefetcher discovery
    RiskAcceptanceProofSerializer,  # noqa: F401
    RiskAcceptanceSerializer,  # noqa: F401 -- lazy-imported by finding schema overrides + prefetcher
    RiskAcceptanceToNotesSerializer,  # noqa: F401
)
from dojo.test.api.serializer import (  # noqa: E402, F401 -- backward compat re-export
    TestCreateSerializer,
    TestSerializer,
    TestTypeCreateSerializer,
    TestTypeSerializer,
)


class DeferredChoiceField(serializers.ChoiceField):

    """
    A ChoiceField whose choices come from ``choices_source``, a callable, read the first time they are needed.

    The scan type choices leave out the inactive ``Test_Type`` rows, which live in the database. Built in the
    class body they were read once, when the module was imported, so every later request saw whatever the
    database said then. Deferred, each serializer instance reads them when it first validates or describes the
    field (DRF deep-copies the declared field for every instance). Setting ``choices`` directly, as a subclass
    may in ``__init__``, replaces them without calling ``choices_source``.
    """

    def __init__(self, choices_source, **kwargs):
        self._choices_source = choices_source
        super().__init__(choices=(), **kwargs)
        self._deferred = True

    def _resolve(self):
        if self._deferred:
            self.choices = self._choices_source()

    def _get_choices(self):
        self._resolve()
        return self._choices

    def _set_choices(self, choices):
        self._deferred = False
        super()._set_choices(choices)

    choices = property(_get_choices, _set_choices)

    @property
    def grouped_choices(self):
        self._resolve()
        return self._grouped_choices

    @grouped_choices.setter
    def grouped_choices(self, value):
        self._grouped_choices = value

    @property
    def choice_strings_to_values(self):
        self._resolve()
        return self._choice_strings_to_values

    @choice_strings_to_values.setter
    def choice_strings_to_values(self, value):
        self._choice_strings_to_values = value


class CommonImportScanSerializer(serializers.Serializer):
    scan_date = serializers.DateField(
        required=False,
        help_text=_("Scan completion date will be used on all findings."),
    )

    minimum_severity = serializers.ChoiceField(
        choices=SEVERITY_CHOICES,
        default="Info",
        help_text=_("Minimum severity level to be imported"),
    )
    active = serializers.BooleanField(
        help_text=_("Force findings to be active/inactive or default to the original tool (None)"), required=False,
    )
    verified = serializers.BooleanField(
        help_text=_("Force findings to be verified/not verified or default to the original tool (None)"), required=False,
    )
    endpoint_to_add = serializers.PrimaryKeyRelatedField(
        queryset=Location.objects.all(),
        required=False,
        default=None,
        help_text=_("Enter the ID of a Location that is associated with the target Product. New Findings will be added to that Location."),
    )
    file = serializers.FileField(
        allow_empty_file=True,
        required=False,
        validators=[ImporterFileExtensionValidator()],
    )
    product_type_name = serializers.CharField(
        required=False,
        help_text=_("Also referred to as 'Organization' name."),
    )
    product_name = serializers.CharField(
        required=False,
        help_text=_("Also referred to as 'Asset' name."),
    )
    # Aliases, translated to product_type_name / product_name before the request reaches the
    # permission classes (dojo.importers.name_aliases). Declared so the API schema lists them.
    organization_name = serializers.CharField(
        required=False,
        write_only=True,
        help_text=_("Same as product_type_name. Send one or the other, or both with the same value."),
    )
    asset_name = serializers.CharField(
        required=False,
        write_only=True,
        help_text=_("Same as product_name. Send one or the other, or both with the same value."),
    )
    engagement_name = serializers.CharField(required=False)
    engagement_end_date = serializers.DateField(
        required=False,
        help_text=_("End Date for Engagement. Default is current time + 365 days. Required format year-month-day"),
    )
    source_code_management_uri = serializers.URLField(
        max_length=600,
        required=False,
        help_text=_("Resource link to source code"),
    )

    test_title = serializers.CharField(required=False)
    auto_create_context = serializers.BooleanField(required=False)
    deduplication_on_engagement = serializers.BooleanField(required=False)
    lead = serializers.PrimaryKeyRelatedField(
        allow_null=True, default=None, queryset=User.objects.all(),
    )
    push_to_jira = serializers.BooleanField(default=False)
    deduplication_execution_mode = serializers.ChoiceField(
        required=False,
        allow_null=True,
        choices=DEDUPLICATION_EXECUTION_MODE_CHOICES,
        help_text="Override how import post-processing (deduplication, jira push, grading, ...) is executed for "
        "this request. 'async' dispatches post-processing to the background and responds immediately (default). "
        "'async_wait' dispatches to the background but waits for deduplication to finish before responding, so "
        "notifications and the returned statistics reflect the deduplicated state. 'sync' runs everything inline. "
        "If omitted, falls back to the user's profile setting (deduplication_execution_mode).",
    )
    environment = serializers.CharField(required=False)
    # allow_blank: on reimport an explicitly sent empty value clears the test's field, while
    # a field left out keeps it (update_test_meta).
    build_id = serializers.CharField(
        required=False, allow_blank=True, help_text=_("ID of the build that was scanned. On reimport, leave it out to keep the test's stored value or send it empty to clear it."),
    )
    branch_tag = serializers.CharField(
        required=False, allow_blank=True, help_text=_("Branch or Tag that was scanned. On reimport, leave it out to keep the test's stored value or send it empty to clear it."),
    )
    commit_hash = serializers.CharField(
        required=False, allow_blank=True, help_text=_("Commit that was scanned. On reimport, leave it out to keep the test's stored value or send it empty to clear it."),
    )
    service = serializers.CharField(
        required=False,
        help_text=_("A service is a self-contained piece of functionality within a Product. "
        "This is an optional field which is used in deduplication and closing of old findings when set. "
        "This affects the whole engagement/product depending on your deduplication scope."),
    )
    group_by = serializers.ChoiceField(
        required=False,
        choices=Finding_Group.GROUP_BY_OPTIONS,
        help_text=_("Choose an option to automatically group new findings by the chosen option."),
    )
    create_finding_groups_for_all_findings = serializers.BooleanField(
        help_text=_("If set to false, finding groups will only be created when there is more than one grouped finding"),
        required=False,
        default=True,
    )
    # extra fields populated in response
    # need to use the _id suffix as without the serializer framework gets
    # confused
    test_id = serializers.IntegerField(read_only=True)
    engagement_id = serializers.IntegerField(read_only=True)
    product_id = serializers.IntegerField(
        read_only=True,
        help_text=_("Also referred to as 'Asset' ID."),
    )
    product_type_id = serializers.IntegerField(
        read_only=True,
        help_text=_("Also referred to as 'Organization' ID."),
    )
    # Deliberately not allow_null: a response that never set the key (a background
    # import, which has no Test_Import yet) omits it instead of reporting null.
    test_import_id = serializers.IntegerField(
        read_only=True,
        required=False,
        help_text=_("ID of the Test_Import record this import or reimport created, "
        "which lists the findings it created, closed, reactivated and left untouched "
        "(see /api/v2/test_imports/). Null when import history tracking is disabled."),
    )
    statistics = ImportStatisticsSerializer(read_only=True, required=False)
    deduplication_complete = serializers.BooleanField(
        read_only=True,
        required=False,
        help_text="Whether deduplication had finished by the time this response was produced. "
        "True for 'sync' and for 'async_wait' when deduplication completed within the timeout; "
        "False for 'async' (deduplication is still running in the background) or when an "
        "'async_wait' import timed out waiting for it.",
    )
    pro = serializers.ListField(read_only=True, required=False)
    apply_tags_to_findings = serializers.BooleanField(
        help_text=_("If set to True, the tags will be applied to the findings"),
        required=False,
    )
    apply_tags_to_endpoints = serializers.BooleanField(
        help_text=_("If set to True, the tags will be applied to the locations"),
        required=False,
    )

    # TODO: Delete this after the move to Locations
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        # Scope endpoint_to_add to the locations/endpoints the requesting user is authorized for.
        user = getattr(self.context.get("request"), "user", None)
        # An unauthenticated user (e.g. AnonymousUser during OpenAPI schema
        # generation, where the request has no real user) is truthy but cannot
        # be authorization-scoped; treat it as no user so the field falls back to
        # an empty queryset instead of raising on the AnonymousUser instance.
        if user is not None and not user.is_authenticated:
            user = None
        if not locations_enabled():
            # TODO: why do we allow only existing endpoints?
            self.fields["endpoint_to_add"] = serializers.PrimaryKeyRelatedField(
                queryset=get_authorized_endpoints("view", user=user) if user else Endpoint.objects.none(),
                required=False,
                default=None,
                help_text=_("Enter the ID of an Endpoint that is associated with the target Product. New Findings will be added to that Endpoint."),
            )
        else:
            self.fields["endpoint_to_add"].queryset = (
                get_authorized_locations("view", user=user) if user else Location.objects.none()
            )

    def get_importer(
        self,
        **kwargs: dict,
    ) -> BaseImporter:
        """
        Returns a new instance of an importer that extends
        the BaseImporter class
        """
        return DefaultImporter(**kwargs)

    def process_scan(
        self,
        data: dict,
        context: dict,
    ) -> None:
        """
        Process the scan with all of the supplied data fully massaged
        into the format we are expecting

        Raises exceptions in the event of an error
        """
        try:
            # Lazy: rendering the context reads the test (and its type) even when debug is off
            logger.debug("process_scan called with context: %s", context)
            start_time = time.perf_counter()
            importer = self.get_importer(**context)
            context["test"], _, _, _, _, _, test_import = importer.process_scan(
                context.pop("scan", None),
            )
            # Update the response body with some new data
            if test := context.get("test"):
                data["test"] = test.id
                data["test_id"] = test.id
                data["test_import_id"] = test_import.id if test_import else None
                data["engagement_id"] = test.engagement.id
                data["product_id"] = test.engagement.product.id
                data["product_type_id"] = test.engagement.product.prod_type.id
                data["statistics"] = {"after": test.statistics}
                data["deduplication_complete"] = importer.deduplication_complete
            duration = time.perf_counter() - start_time
            LargeScanSizeProductAnnouncement(response_data=data, duration=duration)
            ScanTypeProductAnnouncement(response_data=data, scan_type=context.get("scan_type"))
        # convert to exception otherwise django rest framework will swallow them as 400 error
        # exceptions are already logged in the importer
        except SyntaxError as se:
            raise Exception(se)
        except ValueError as ve:
            raise Exception(ve)

    def to_internal_value(self, data):
        # The import views translate the aliases before their permission checks; this covers callers
        # that use the serializer directly, and keeps the aliases out of validated_data.
        return super().to_internal_value(normalize_import_name_aliases(data))

    def validate(self, data: dict) -> dict:
        scan_type = data.get("scan_type")
        file = data.get("file")
        if not file and requires_file(scan_type):
            msg = f"Uploading a Report File is required for {scan_type}"
            raise serializers.ValidationError(msg)
        if file and is_scan_file_too_large(file):
            msg = f"Report file is too large. Maximum supported size is {get_behaviour_setting("SCAN_FILE_MAX_SIZE")} MB"
            raise serializers.ValidationError(msg)
        return data

    def validate_scan_date(self, value: str) -> None:
        if value and value > timezone.localdate():
            msg = "The scan_date cannot be in the future!"
            raise serializers.ValidationError(msg)
        return value

    def setup_common_context(self, data: dict) -> dict:
        """
        Process all of the user supplied inputs to massage them into the correct
        format the importer is expecting to see
        """
        context = dict(data)
        # update some vars
        context["scan"] = data.pop("file", None)

        if context.get("auto_create_context"):
            environment = Development_Environment.objects.get_or_create(name=data.get("environment", "Development"))[0]
        else:
            try:
                environment = Development_Environment.objects.get(name=data.get("environment", "Development"))
            except Development_Environment.DoesNotExist:
                msg = "Environment named " + data.get("environment", "Development") + " does not exist."
                raise ValidationError(msg)

        context["environment"] = environment
        # Set the active/verified status based upon the overrides
        if "active" in self.initial_data:
            context["active"] = data.get("active")
        else:
            context["active"] = None
        if "verified" in self.initial_data:
            context["verified"] = data.get("verified")
        else:
            context["verified"] = None
        if endpoints_to_add := data.get("endpoint_to_add"):
            if locations_enabled():
                # Note: The serializer resolves Location references, but we must pass along to the importer
                # AbstractLocation objects, hence the .url access.
                context["endpoints_to_add"] = [endpoints_to_add.url]
            else:
                # TODO: Delete this after the move to Locations
                context["endpoints_to_add"] = [endpoints_to_add]
        else:
            context["endpoints_to_add"] = None
        # Convert the tags to a list if needed. At this point, the
        # TaggitListSerializer has already removed commas supplied
        # by the user, so this operation will consistently return
        # a list to be used by the importer
        if tags := context.get("tags"):
            if isinstance(tags, str):
                context["tags"] = tags.split(", ")
        # have to make the scan_date_time timezone aware otherwise uploads via
        # the API would fail (but unit tests for api upload would pass...)
        context["scan_date"] = (
            timezone.make_aware(
                datetime.combine(context.get("scan_date"), datetime.min.time()),
            )
            if context.get("scan_date")
            else None
        )

        # engagement end date was not being used at all and so target_end would also turn into None
        # in this case, do not want to change target_end unless engagement_end exists
        eng_end_date = context.get("engagement_end_date")
        if eng_end_date:
            context["target_end"] = context.get("engagement_end_date")

        # Resolve the effective import execution mode: request override (if any)
        # takes precedence over the user's profile setting, otherwise default async.
        request = self.context.get("request")
        user = getattr(request, "user", None)
        context["deduplication_execution_mode"] = Dojo_User.resolve_deduplication_execution_mode(
            user, data.get("deduplication_execution_mode"),
        )

        return context


class ImportScanSerializer(CommonImportScanSerializer):
    scan_type = DeferredChoiceField(get_choices_sorted)
    engagement = serializers.PrimaryKeyRelatedField(
        queryset=Engagement.objects.all(), required=False,
    )
    tags = TagListSerializerField(
        required=False, allow_empty=True, help_text=_("Add tags that help describe this scan."),
    )
    close_old_findings = serializers.BooleanField(
        required=False,
        default=False,
        help_text=_("Old findings no longer present in the new report get closed as mitigated when importing. "
                    "If service has been set, only the findings for this service will be closed; "
                    "if no service is set, only findings without a service will be closed. "
                    "This only affects findings within the same engagement."),
    )
    close_old_findings_product_scope = serializers.BooleanField(
        required=False,
        default=False,
        help_text=_("Old findings no longer present in the new report get closed as mitigated when importing. "
                    "If service has been set, only the findings for this service will be closed; "
                    "if no service is set, only findings without a service will be closed. "
                    "This only affects findings within the same product."
                    "By default, it is false meaning that only old findings of the same type in the engagement are in scope."),
    )
    close_old_findings_asset_scope = serializers.BooleanField(
        required=False,
        write_only=True,
        help_text=_("Same as close_old_findings_product_scope. Send one or the other, or both with the same value."),
    )
    version = serializers.CharField(
        required=False, help_text=_("Version that was scanned."),
    )
    # extra fields populated in response
    # need to use the _id suffix as without the serializer framework gets
    # confused
    test = serializers.IntegerField(
        read_only=True,
    )  # left for backwards compatibility

    def set_context(
        self,
        data: dict,
    ) -> dict:
        context = self.setup_common_context(data)
        # Process the auto create context inputs
        self.process_auto_create_create_context(context)

        return context

    def process_auto_create_create_context(
        self,
        context: dict,
    ) -> None:
        """
        Extract all of the pertinent args used to auto create any product
        types, products, or engagements. This function will also validate
        those inputs for any required info that is not present. In the event
        of an error, an exception will be raised and bubble up to the user
        """
        auto_create = AutoCreateContextManager.for_request(self.context.get("request"))
        # Process the context to make an conversions needed. Catch any exceptions
        # in this case and wrap them in a DRF exception
        try:
            auto_create.process_import_meta_data_from_dict(context)
            # Attempt to create an engagement
            context["engagement"] = auto_create.get_or_create_engagement(**context)
        except (ValueError, TypeError) as e:
            # Raise an explicit drf exception here
            raise ValidationError(str(e))

    def save(self, *, push_to_jira=False):
        # Go through the validate method
        data = self.validated_data
        # Extract the data from the form
        context = self.set_context(data)
        # set the jira option again as it was overridden
        context["push_to_jira"] = push_to_jira
        # Import the scan with all of the supplied data
        self.process_scan(data, context)


class ReImportScanSerializer(CommonImportScanSerializer):

    help_do_not_reactivate = _(
        "Keep closed findings closed when they appear in the report again, instead of reactivating them. "
        "New findings are still created, and open findings are processed as usual.",
    )
    do_not_reactivate = serializers.BooleanField(
        default=False, required=False, help_text=help_do_not_reactivate,
    )
    scan_type = DeferredChoiceField(get_choices_sorted, required=True)
    test = serializers.PrimaryKeyRelatedField(
        required=False, queryset=Test.objects.all(),
    )
    # Close the old findings if the parameter is not provided. This is to
    # maintain the old API behavior after reintroducing the close_old_findings parameter
    # also for ReImport.
    close_old_findings = serializers.BooleanField(
        required=False,
        default=True,
        help_text=_("Old findings no longer present in the new report get closed as mitigated when importing. "
                    "If service has been set, only the findings for this service will be closed; "
                    "if no service is set, only findings without a service will be closed. "
                    "This only affects findings within the same test."),
    )
    close_old_findings_product_scope = serializers.BooleanField(
        required=False,
        default=False,
        help_text=_("This has no effect on reimport"),
    )
    close_old_findings_asset_scope = serializers.BooleanField(
        required=False,
        write_only=True,
        help_text=_("Same as close_old_findings_product_scope. Send one or the other, or both with the same value."),
    )
    version = serializers.CharField(
        required=False,
        allow_blank=True,
        help_text=_("Version that will be set on existing Test object. Leave it out to keep the existing value; send it empty to clear it."),
    )
    tags = TagListSerializerField(
        required=False,
        allow_empty=True,
        help_text=_("Modify existing tags that help describe this scan. (Existing test tags will be overwritten)"),
    )

    def set_context(
        self,
        data: dict,
    ) -> dict:

        return self.setup_common_context(data)

    def process_auto_create_create_context(
        self,
        auto_create_manager: AutoCreateContextManager,
        context: dict,
    ) -> None:
        """
        Extract all of the pertinent args used to auto create any product
        types, products, or engagements. This function will also validate
        those inputs for any required info that is not present. In the event
        of an error, an exception will be raised and bubble up to the user
        """
        # Process the context to make an conversions needed. Catch any exceptions
        # in this case and wrap them in a DRF exception
        try:
            auto_create_manager.process_import_meta_data_from_dict(context)
            context["product"] = auto_create_manager.get_target_product_if_exists(**context)
            context["engagement"] = auto_create_manager.get_target_engagement_if_exists(**context)
            context["test"] = auto_create_manager.get_target_test_if_exists(**context)
        except (ValueError, TypeError) as e:
            # Raise an explicit drf exception here
            raise ValidationError(str(e))

    def get_reimporter(
        self,
        **kwargs: dict,
    ) -> BaseImporter:
        """
        Returns a new instance of a reimporter that extends
        the BaseImporter class
        """
        return DefaultReImporter(**kwargs)

    def process_scan(
        self,
        auto_create_manager: AutoCreateContextManager,
        data: dict,
        context: dict,
    ) -> None:
        """
        Process the scan with all of the supplied data fully massaged
        into the format we are expecting

        Raises exceptions in the event of an error
        """
        statistics_before, statistics_delta = None, None
        try:
            # Lazy: rendering the context reads the test (and its type) even when debug is off
            logger.debug("process_scan called with context: %s", context)
            start_time = time.perf_counter()
            processor = None
            test_import = None
            if test := context.get("test"):
                statistics_before = test.statistics
                processor = self.get_reimporter(**context)
                context["test"], _, _, _, _, _, test_import = processor.process_scan(
                    context.pop("scan", None),
                )
                if test_import:
                    statistics_delta = test_import.statistics
            elif context.get("auto_create_context"):
                # Attempt to create an engagement
                logger.debug("reimport for non-existing test, using import to create new test")
                context["engagement"] = auto_create_manager.get_or_create_engagement(**context)
                # Do not close old findings when creating a brand new test: there are no
                # existing findings to compare against, and close_old_findings would
                # incorrectly close findings from other tests in the same scope.
                processor = self.get_importer(
                    **{**context, "close_old_findings": False},
                )
                with processor.import_lock_scope():
                    context["test"], created = auto_create_manager.get_or_create_test(processor, **context)
                    if created:
                        context["test"], _, _, _, _, _, test_import = processor.process_scan(
                            context.pop("scan", None),
                        )
                if not created:
                    # A concurrent request created the test first, so this one reimports into it.
                    # Not through self: a subclass that wraps process_scan is already running for
                    # this request, and going through self would run its own work a second time.
                    ReImportScanSerializer.process_scan(self, auto_create_manager, data, context)
                    return
            else:
                msg = "A test could not be found!"
                raise NotFound(msg)
            # Update the response body with some new data
            if test := context.get("test"):
                data["test"] = test
                data["test_id"] = test.id
                data["test_import_id"] = test_import.id if test_import else None
                data["engagement_id"] = test.engagement.id
                data["product_id"] = test.engagement.product.id
                data["product_type_id"] = test.engagement.product.prod_type.id
                data["statistics"] = {}
                if statistics_before:
                    data["statistics"]["before"] = statistics_before
                if statistics_delta:
                    data["statistics"]["delta"] = statistics_delta
                data["statistics"]["after"] = test.statistics
                if processor is not None:
                    data["deduplication_complete"] = processor.deduplication_complete
            duration = time.perf_counter() - start_time
            LargeScanSizeProductAnnouncement(response_data=data, duration=duration)
            ScanTypeProductAnnouncement(response_data=data, scan_type=context.get("scan_type"))
        # convert to exception otherwise django rest framework will swallow them as 400 error
        # exceptions are already logged in the importer
        except SyntaxError as se:
            raise Exception(se)
        except ValueError as ve:
            raise Exception(ve)

    def save(self, *, push_to_jira=False):
        # Go through the validate method
        data = self.validated_data
        # Extract the data from the form
        context = self.set_context(data)
        # set the jira option again as it was overridden
        context["push_to_jira"] = push_to_jira
        # Process the auto create context inputs
        auto_create_manager = AutoCreateContextManager.for_request(self.context.get("request"))
        self.process_auto_create_create_context(auto_create_manager, context)
        # Import the scan with all of the supplied data
        self.process_scan(auto_create_manager, data, context)


from dojo.endpoint.api.serializer import EndpointMetaImporterSerializer  # noqa: E402, F401 -- re-export


class LanguageTypeSerializer(serializers.ModelSerializer):
    class Meta:
        model = Language_Type
        fields = "__all__"


class LanguageSerializer(serializers.ModelSerializer):
    class Meta:
        model = Languages
        fields = "__all__"


class ImportLanguagesSerializer(serializers.Serializer):
    product = serializers.PrimaryKeyRelatedField(
        queryset=Product.objects.all(), required=True,
    )
    file = serializers.FileField(required=True)

    def save(self):
        data = self.validated_data
        product = data["product"]
        languages = data["file"]

        try:
            data = languages.read()
            try:
                deserialized = json.loads(str(data, "utf-8"))
            except Exception:
                deserialized = json.loads(data)
        except Exception:
            msg = "Invalid format"
            raise serializers.ValidationError(msg)

        # Filter out ignored keys and deduplicate
        language_names = list(dict.fromkeys(
            name for name in deserialized if name not in {"header", "SUM"}
        ))
        # Ensure any new Language_Type records exist (ignore conflicts from
        # concurrent requests or already-existing types)
        Language_Type.objects.bulk_create(
            [Language_Type(language=name) for name in language_names],
            ignore_conflicts=True,
        )
        # Single query to fetch all Language_Type objects we need (indexed lookup)
        language_types = {
            lt.language: lt
            for lt in Language_Type.objects.filter(language__in=language_names)
        }
        # Prepare Languages objects for upsert
        languages_to_upsert = [
            Languages(
                product=product,
                language=language_types[name],
                files=deserialized[name].get("nFiles", 0),
                blank=deserialized[name].get("blank", 0),
                comment=deserialized[name].get("comment", 0),
                code=deserialized[name].get("code", 0),
            )
            for name in language_names
        ]
        # Upsert Languages and remove stale ones atomically
        try:
            with transaction.atomic():
                Languages.objects.bulk_create(
                    languages_to_upsert,
                    update_conflicts=True,
                    unique_fields=["language", "product"],
                    update_fields=["files", "blank", "comment", "code"],
                )
                # Remove languages no longer present in the file
                Languages.objects.filter(product=product).exclude(
                    language__in=language_types.values(),
                ).delete()
        except IntegrityError as e:
            msg = f"Failed to import languages due to a data integrity issue: {e}"
            raise serializers.ValidationError(msg)

    def validate(self, data):
        if is_scan_file_too_large(data["file"]):
            msg = f"File is too large. Maximum supported size is {get_behaviour_setting("SCAN_FILE_MAX_SIZE")} MB"
            raise serializers.ValidationError(msg)
        return data


class AddNewNoteOptionSerializer(serializers.ModelSerializer):
    class Meta:
        model = Notes
        fields = ["entry", "private", "note_type"]


class AddNewFileOptionSerializer(serializers.ModelSerializer):
    class Meta:
        model = FileUpload
        fields = "__all__"


class ReportGenerateOptionSerializer(serializers.Serializer):
    REPORT_TYPE_CHOICES = (
        ("JSON", "JSON"),
        ("HTML", "HTML"),
        ("CSV", "CSV"),
        ("Excel", "Excel"),
    )

    include_finding_notes = serializers.BooleanField(default=False)
    include_finding_images = serializers.BooleanField(default=False)
    include_executive_summary = serializers.BooleanField(default=False)
    include_table_of_contents = serializers.BooleanField(default=False)
    report_type = serializers.ChoiceField(
        choices=REPORT_TYPE_CHOICES,
        default="JSON",
        help_text="Format for the generated report.",
    )


class ExecutiveSummarySerializer(serializers.Serializer):
    engagement_name = serializers.CharField(max_length=200)
    engagement_target_start = serializers.DateField()
    engagement_target_end = serializers.DateField()
    test_type_name = serializers.CharField(max_length=200)
    test_target_start = serializers.DateTimeField()
    test_target_end = serializers.DateTimeField()
    test_environment_name = serializers.CharField(max_length=200)
    test_strategy_ref = serializers.URLField(
        max_length=200, min_length=None, allow_blank=True,
    )
    total_findings = serializers.IntegerField()


# Finding serializers live in dojo/finding/api/serializer.py. FindingSerializer and
# FindingToNotesSerializer are re-exported here because ReportGenerateSerializer
# (below) still references them. The remaining finding serializers are re-exported so
# they remain discoverable as members of this module by the prefetcher
# (dojo/api_v2/prefetch/prefetcher.py inspects this module to build its model->serializer
# map); changing that membership would silently change prefetch responses.
from dojo.finding.api.serializer import (  # noqa: E402 -- backward compat
    BurpRawRequestResponseMultiSerializer,  # noqa: F401 -- backward compat / prefetcher discovery
    BurpRawRequestResponseSerializer,  # noqa: F401 -- backward compat
    FindingCloseSerializer,  # noqa: F401 -- backward compat / prefetcher discovery
    FindingCreateSerializer,  # noqa: F401 -- backward compat / prefetcher discovery
    FindingEngagementSerializer,  # noqa: F401 -- backward compat / prefetcher discovery
    FindingEnvironmentSerializer,  # noqa: F401 -- backward compat / prefetcher discovery
    FindingGroupSerializer,  # noqa: F401 -- backward compat / prefetcher discovery
    FindingMetaSerializer,  # noqa: F401 -- backward compat / prefetcher discovery
    FindingProdTypeSerializer,  # noqa: F401 -- backward compat / prefetcher discovery
    FindingProductSerializer,  # noqa: F401 -- backward compat / prefetcher discovery
    FindingSerializer,
    FindingTemplateSerializer,  # noqa: F401 -- backward compat / prefetcher discovery
    FindingTestTypeSerializer,  # noqa: F401 -- backward compat / prefetcher discovery
    FindingToNotesSerializer,
    VulnerabilityIdSerializer,  # noqa: F401 -- backward compat / prefetcher discovery
)


class ReportGenerateSerializer(serializers.Serializer):
    executive_summary = ExecutiveSummarySerializer(many=False, allow_null=True)
    product_type = ProductTypeSerializer(many=False, read_only=True)
    product = ProductSerializer(many=False, read_only=True)
    engagement = EngagementSerializer(many=False, read_only=True)
    report_name = serializers.CharField(max_length=200)
    report_info = serializers.CharField(max_length=200)
    test = TestSerializer(many=False, read_only=True)
    endpoint = EndpointSerializer(many=False, read_only=True)
    findings = FindingSerializer(many=True, read_only=True)
    user = UserStubSerializer(many=False, read_only=True)
    team_name = serializers.CharField(max_length=200)
    title = serializers.CharField(max_length=200)
    user_id = serializers.IntegerField()
    host = serializers.CharField(max_length=200)
    finding_notes = FindingToNotesSerializer(
        many=True, allow_null=True, required=False,
    )

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        # Locations are the default under V3; V3EndpointCompatibleSerializer presents them with the
        # same endpoint-compatible shape the V3 /endpoints route uses. Legacy Endpoints are the
        # V2-only exception. The lazy import avoids a circular import: endpoint_compat imports this
        # module (and its viewset references ReportGenerateSerializer in @extend_schema at
        # class-definition time).
        if locations_enabled():
            from dojo.location.api.endpoint_compat import (  # noqa: PLC0415
                V3EndpointCompatibleSerializer,
            )
            self.fields["endpoints"] = V3EndpointCompatibleSerializer(many=True, read_only=True)
        else:
            # TODO: Delete this after the move to Locations
            self.fields["endpoints"] = EndpointSerializer(many=True, read_only=True)


from dojo.jira.api.serializers import (  # noqa: E402, F401 backward compat
    EngagementUpdateJiraEpicSerializer,
)


class TagSerializer(serializers.Serializer):
    tags = TagListSerializerField(required=True)


from dojo.system_settings.api.serializer import SystemSettingsSerializer  # noqa: E402, F401 -- backward compat


class CeleryStatusSerializer(serializers.Serializer):
    worker_status = serializers.BooleanField(read_only=True)
    broker_status = serializers.BooleanField(read_only=True)
    queue_length = serializers.IntegerField(allow_null=True, read_only=True)
    task_time_limit = serializers.IntegerField(allow_null=True, read_only=True)
    task_soft_time_limit = serializers.IntegerField(allow_null=True, read_only=True)
    task_default_expires = serializers.IntegerField(allow_null=True, read_only=True)


class CeleryQueueTaskDetailSerializer(serializers.Serializer):
    task_name = serializers.CharField(read_only=True)
    count = serializers.IntegerField(read_only=True)
    oldest_position = serializers.IntegerField(read_only=True)
    newest_position = serializers.IntegerField(read_only=True)
    oldest_eta = serializers.CharField(allow_null=True, read_only=True)
    newest_eta = serializers.CharField(allow_null=True, read_only=True)
    earliest_expires = serializers.CharField(allow_null=True, read_only=True)
    latest_expires = serializers.CharField(allow_null=True, read_only=True)


from dojo.notifications.api.serializer import NotificationsSerializer  # noqa: E402, F401  -- backward compat


class NetworkLocationsSerializer(serializers.ModelSerializer):
    class Meta:
        model = Network_Locations
        fields = "__all__"


class SLAConfigurationSerializer(serializers.ModelSerializer):
    class Meta:
        model = SLA_Configuration
        exclude = (
            "async_updating",
        )

    def validate(self, data):
        async_updating = getattr(self.instance, "async_updating", None)
        if async_updating:
            for field in ["critical", "enforce_critical", "high", "enforce_high", "medium", "enforce_medium", "low", "enforce_low"]:
                old_days = getattr(self.instance, field, None)
                new_days = data.get(field, None)
                if old_days is not None and new_days is not None and (old_days != new_days):
                    msg = "Finding SLA expiration dates are currently being calculated. The SLA days for this SLA configuration cannot be changed until the calculation is complete."
                    raise serializers.ValidationError(msg)
        return data


class DeletePreviewSerializer(serializers.Serializer):
    model = serializers.CharField(read_only=True)
    id = serializers.IntegerField(read_only=True, allow_null=True)
    name = serializers.CharField(read_only=True)


class ConfigurationPermissionSerializer(serializers.ModelSerializer):
    class Meta:
        model = Permission
        exclude = ("content_type",)


from dojo.announcement.api.serializer import (  # noqa: E402 -- re-export; prefetcher discovery
    AnnouncementSerializer,  # noqa: F401 -- re-export; prefetcher discovery
)
from dojo.notifications.api.serializer import NotificationWebhooksSerializer  # noqa: E402, F401  -- backward compat
