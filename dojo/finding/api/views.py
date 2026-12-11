import base64
import logging

import django_tagulous as tagulous
from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import DatabaseError, IntegrityError
from django.shortcuts import get_object_or_404
from django.urls import reverse
from django.utils import timezone
from drf_spectacular.types import OpenApiTypes
from drf_spectacular.utils import (
    OpenApiParameter,
    OpenApiResponse,
    extend_schema,
    extend_schema_view,
)
from rest_framework import mixins, status, viewsets
from rest_framework.decorators import action
from rest_framework.exceptions import NotFound
from rest_framework.exceptions import ValidationError as DRFValidationError
from rest_framework.parsers import MultiPartParser
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

import dojo.finding.helper as finding_helper
from dojo.api_v2 import (
    mixins as dojo_mixins,
)
from dojo.api_v2 import (
    prefetch,
)
from dojo.api_v2 import (
    serializers as api_v2_serializers,
)
from dojo.api_v2.prefetch.prefetcher import _Prefetcher
from dojo.api_v2.strict_filters import StrictDjangoFilterBackend
from dojo.api_v2.views import (
    DojoModelViewSet,
    get_request_boolean,
    report_generate_response,
)
from dojo.authorization import api_permissions as permissions
from dojo.db_utils import is_foreign_key_conflict, is_vanished_row_error
from dojo.filters import order_with_pk_tiebreak
from dojo.finding.api.filters import ApiFindingFilter, ApiTemplateFindingFilter
from dojo.finding.api.serializer import (
    BurpRawRequestResponseMultiSerializer,
    BurpRawRequestResponseSerializer,
    FindingCloseSerializer,
    FindingCreateSerializer,
    FindingMetaSerializer,
    FindingNoteSerializer,
    FindingSerializer,
    FindingTemplateSerializer,
    FindingToFilesSerializer,
    FindingToNotesSerializer,
    FindingVerifySerializer,
)
from dojo.finding.queries import get_authorized_findings
from dojo.finding.services import FINDING_DELETED_MID_UPDATE_MESSAGE
from dojo.finding.ui.views import (
    duplicate_cluster,
    reset_finding_duplicate_status_internal,
    set_finding_as_original_with_reason,
)
from dojo.jira import services as jira_services
from dojo.location.feature import locations_enabled
from dojo.models import (
    BurpRawRequestResponse,
    DojoMeta,
    FileUpload,
    Finding,
    Finding_Template,
    NoteHistory,
    Notes,
)
from dojo.notes.helper import notes_prefetch
from dojo.risk_acceptance import api as ra_api
from dojo.utils import (
    generate_file_response,
    get_system_setting,
    process_tag_notifications,
)

logger = logging.getLogger(__name__)


# Authorization: configuration
class FindingTemplatesViewSet(
    DojoModelViewSet,
):
    serializer_class = FindingTemplateSerializer
    queryset = Finding_Template.objects.none()
    filter_backends = (StrictDjangoFilterBackend,)
    filterset_class = ApiTemplateFindingFilter
    permission_classes = (permissions.UserHasConfigurationPermissionStaff,)

    def get_queryset(self):
        return Finding_Template.objects.all().order_by("id")


# FK/reverse-O2O relations that benefit from SQL JOINs (select_related).
# Used in the list() override where joins are applied to the already-sliced page,
# not to the full queryset (which would force Postgres to join millions of rows before
# sorting and applying LIMIT). Non-list actions keep them in prefetch_related.
_FINDING_LIST_SELECT_RELATED = (
    "test",
    "test__test_type",
    "test__engagement",
    "test__environment",
    "test__engagement__product",
    "test__engagement__product__prod_type",
    "jira_issue",
)

# M2M / reverse-FK relations that must stay as prefetch_related (separate IN-queries).
# Defined once so get_queryset() and list() stay in sync.
_FINDING_LIST_PREFETCH_RELATED_BASE = (
    "reviewers",
    "found_by",
    notes_prefetch(),
    "risk_acceptance_set",
    "tags",
    "finding_group_set",
    "files",
    "burprawrequestresponse_set",
    "status_finding",
    "finding_meta",
    # cwes is serialized on every row; unprefetched it costs a query per finding
    "finding_cwe_set",
)

_FINDING_LIST_PREFETCH_RELATED_LOCATIONS = (
    "locations__location__url",
    *_FINDING_LIST_PREFETCH_RELATED_BASE,
)

_FINDING_LIST_PREFETCH_RELATED_ENDPOINTS = (
    "endpoints",
    *_FINDING_LIST_PREFETCH_RELATED_BASE,
)


def related_fields_jira_prefetches(request) -> tuple[str, ...]:
    """
    The JIRA rows ``related_fields`` reads to render each issue's url, for a request that asks for it.

    The url comes from the issue's project's instance, or, for an issue with no project (older records), from the
    project ``get_jira_project`` falls back to: the engagement's, then the product's. Unloaded, each costs a query
    per issue. Nothing is loaded while JIRA is disabled, because the url is then never read.
    """
    if request is None or request.query_params.get("related_fields", "false") != "true":
        return ()
    if not jira_services.is_enabled():
        return ()
    return (
        "jira_issue__jira_project__jira_instance",
        "test__engagement__jira_project__jira_instance",
        "test__engagement__product__jira_project_set__jira_instance",
    )


# Authorization: object-based
@extend_schema_view(
    list=extend_schema(
        parameters=[
            OpenApiParameter(
                "related_fields",
                OpenApiTypes.BOOL,
                OpenApiParameter.QUERY,
                required=False,
                description="Expand finding external relations (engagement, environment, product, \
                                            product_type, test, test_type)",
            ),
            OpenApiParameter(
                "prefetch",
                OpenApiTypes.STR,
                OpenApiParameter.QUERY,
                required=False,
                description="List of fields for which to prefetch model instances and add those to the response",
            ),
        ],
    ),
    retrieve=extend_schema(
        parameters=[
            OpenApiParameter(
                "related_fields",
                OpenApiTypes.BOOL,
                OpenApiParameter.QUERY,
                required=False,
                description="Expand finding external relations (engagement, environment, product, \
                                            product_type, test, test_type)",
            ),
            OpenApiParameter(
                "prefetch",
                OpenApiTypes.STR,
                OpenApiParameter.QUERY,
                required=False,
                description="List of fields for which to prefetch model instances and add those to the response",
            ),
        ],
    ),
    destroy=extend_schema(
        parameters=[
            OpenApiParameter(
                "push_to_jira",
                OpenApiTypes.BOOL,
                OpenApiParameter.QUERY,
                required=False,
                description="Close or reassign the linked JIRA issue when deleting this finding.",
            ),
        ],
    ),
)
class FindingViewSet(
    prefetch.PrefetchListMixin,
    prefetch.PrefetchRetrieveMixin,
    mixins.UpdateModelMixin,
    mixins.DestroyModelMixin,
    mixins.CreateModelMixin,
    ra_api.AcceptedFindingsMixin,
    viewsets.GenericViewSet,
    dojo_mixins.DeletePreviewModelMixin,
):
    serializer_class = FindingSerializer
    queryset = Finding.objects.none()
    filter_backends = (StrictDjangoFilterBackend,)
    filterset_class = ApiFindingFilter
    permission_classes = (
        IsAuthenticated,
        permissions.UserHasFindingPermission,
    )

    # Overriding mixins.UpdateModeMixin perform_update() method to grab push_to_jira
    # data and add that as a parameter to .save()
    def perform_update(self, serializer):
        # IF JIRA is enabled and this product has a JIRA configuration
        push_to_jira = serializer.validated_data.get("push_to_jira")
        jira_project = jira_services.get_project(serializer.instance)
        if get_system_setting("enable_jira") and jira_project:
            push_to_jira = push_to_jira or jira_project.push_all_issues

        finding_pk = serializer.instance.pk
        try:
            serializer.save(push_to_jira=push_to_jira)
        except DatabaseError as exc:
            # A finding PATCH is not wrapped in a single transaction
            # (ATOMIC_REQUESTS is False), so a concurrent delete of this finding --
            # a reimport close_old_findings, a bulk delete, or another pipeline step --
            # can remove the parent dojo_finding row mid-update. The child writes then
            # reference a finding_id that is already gone and raise a foreign-key
            # violation: the dojo_finding_tags through-row, and on Pro the
            # pro_enhanced_finding companion. That is not a server defect -- the
            # resource the client PATCHed no longer exists -- so answer 404 rather than
            # letting a bare FK violation fall through to a 500. The finding row's own
            # save is a forced UPDATE (Finding.save), so a delete landing before it is a
            # forced-update miss rather than a silent re-insert, and is answered the same
            # way. A genuine defect (the finding is still present) keeps surfacing as the
            # original error.
            vanished = is_foreign_key_conflict(exc) or is_vanished_row_error(exc)
            if vanished and not Finding.objects.filter(pk=finding_pk).exists():
                raise NotFound(FINDING_DELETED_MID_UPDATE_MESSAGE) from exc
            raise

    def destroy(self, request, *args, **kwargs):
        instance = self.get_object()
        try:
            push_to_jira = get_request_boolean(request, "push_to_jira")
        except DRFValidationError as error:
            raise DRFValidationError({"push_to_jira": error.detail}) from error
        finding_helper.delete_finding_with_conflict_retry(instance, push_to_jira=push_to_jira)
        return Response(status=status.HTTP_204_NO_CONTENT)

    def get_queryset(self):
        prefetches = (
            _FINDING_LIST_PREFETCH_RELATED_LOCATIONS
            if locations_enabled()
            else _FINDING_LIST_PREFETCH_RELATED_ENDPOINTS
        )
        if getattr(self, "action", None) != "list":
            prefetches = (*prefetches, *_FINDING_LIST_SELECT_RELATED)

        findings = get_authorized_findings("view").prefetch_related(*prefetches)

        # No blanket .distinct(): get_authorized_findings filters by a scalar product-id IN (no row
        # multiplication), the prefetches above don't join, and ApiFindingFilter rewrites its to-many
        # value filters (endpoints/found_by/reviewers/finding_group/risk_acceptance) as Exists() while
        # ordering by to-many fields aggregates via MultivaluedOrderingFilter. The tag filters are
        # Exists()-based as well (TagNameFilter and friends). A query-wide DISTINCT over the full wide-row finding
        # result set forces an expensive sort/hash-aggregate on every list request, so it's dropped.
        return findings.prefetch_related(*related_fields_jira_prefetches(getattr(self, "request", None)))

    def filter_queryset(self, queryset):
        # The list is paged by a plain ORDER BY ... LIMIT now that tag filters add no DISTINCT: end
        # every ordering (an empty o= included) on the pk so pages never repeat or skip a finding.
        return order_with_pk_tiebreak(super().filter_queryset(queryset))

    def list(self, request, *args, **kwargs):
        """
        ID-first list: paginate on the narrow finding table (IDs only), then hydrate only the page's rows.

        Without this, adding select_related to get_queryset() would force
        Postgres to join every finding to 7 related tables *before* it can
        ORDER BY and LIMIT, which is catastrophic at scale (3M+ findings).
        """
        prefetch_params = request.GET.get("prefetch", "")
        prefetch_params = (
            prefetch_params.split(",")
            if "," in prefetch_params
            else request.GET.getlist("prefetch")
        )
        prefetcher = _Prefetcher(request=request)

        # 1. Filter the queryset (includes annotations from ordering
        #    filters, e.g. MultivaluedOrderingFilter's _ord_found_by,
        #    and the pk tiebreaker from filter_queryset above).
        queryset = self.filter_queryset(self.get_queryset())

        # 2. Paginate on IDs only.  Strip prefetches so Postgres
        #    sorts/limits on the narrow finding table without firing any
        #    M2M IN-queries.  values_list keeps the SQL to
        #    SELECT id FROM dojo_finding WHERE … ORDER BY … LIMIT 25.
        page_ids = list(
            self.paginate_queryset(
                queryset.prefetch_related(None).values_list("pk", flat=True),
            ),
        )

        # 3. Hydrate from the viewset's own queryset so authorization,
        #    annotations, and subclass prefetches carry through.
        #    select_related JOINs only the page-size rows (typically 25).
        #    No order_by — we sort in Python by page_ids position so the
        #    exact pagination ordering is preserved (avoids tie-breaking
        #    instability from a second ORDER BY on the same keys, and
        #    avoids FieldError when MultivaluedOrderingFilter annotations
        #    like _ord_found_by are in the ordering).
        if page_ids:
            hydrated_by_pk = {
                f.pk: f
                for f in self.get_queryset()
                .filter(pk__in=page_ids)
                .select_related(*_FINDING_LIST_SELECT_RELATED)
            }
            # 4. Preserve the exact ordering the paginator produced.
            page = [hydrated_by_pk[pk] for pk in page_ids if pk in hydrated_by_pk]
        else:
            page = []

        # 5. Deduplicate FK instances so the serializer's per-instance
        #    caches (e.g. Tagulous tag cache on Test) are shared across
        #    findings that point to the same FK, preventing O(n) extra
        #    queries when ?prefetch=test is used with select_related.
        seen_tests = {}
        seen_jira = {}
        for finding in page:
            if finding.test_id is not None:
                if finding.test_id in seen_tests:
                    finding.test = seen_tests[finding.test_id]
                else:
                    seen_tests[finding.test_id] = finding.test
            jira = getattr(finding, "jira_issue", None)
            if jira is not None:
                if jira.pk in seen_jira:
                    finding.jira_issue = seen_jira[jira.pk]
                else:
                    seen_jira[jira.pk] = jira

        serializer = self.get_serializer()
        results = [serializer.to_representation(entry) for entry in page]
        # One pass over the whole page, so related objects are authorized and serialized once
        prefetcher.prefetch_entries(page, prefetch_params)

        response = self.get_paginated_response(results)
        response.data["prefetch"] = prefetcher.prefetched_data
        return response

    def get_serializer_class(self):
        if self.request and self.request.method == "POST":
            return FindingCreateSerializer
        return FindingSerializer

    @extend_schema(
        methods=["POST"],
        request=FindingCloseSerializer,
        responses={status.HTTP_200_OK: FindingCloseSerializer},
    )
    @action(detail=True, methods=["post"], permission_classes=(IsAuthenticated, permissions.UserHasFindingRelatedObjectPermission))
    def close(self, request, pk=None):
        finding = self.get_object()

        if request.method == "POST":
            finding_close = FindingCloseSerializer(
                data=request.data,
                context={"request": request},
            )
            if finding_close.is_valid():
                # Remove the prefetched tags to avoid issues with delegating to celery
                finding.tags._remove_prefetched_objects()
                # Use shared helper to perform close operations
                finding_helper.close_finding(
                    finding=finding,
                    user=request.user,
                    is_mitigated=finding_close.validated_data["is_mitigated"],
                    mitigated=(finding_close.validated_data.get("mitigated") if finding_helper.can_edit_mitigated_data(request.user) else timezone.now()),
                    mitigated_by=finding_close.validated_data.get("mitigated_by") or (request.user if not finding_helper.can_edit_mitigated_data(request.user) else None),
                    false_p=finding_close.validated_data.get("false_p", False),
                    out_of_scope=finding_close.validated_data.get("out_of_scope", False),
                    duplicate=finding_close.validated_data.get("duplicate", False),
                    note_entry=finding_close.validated_data.get("note"),
                    note_type=finding_close.validated_data.get("note_type"),
                )
            else:
                return Response(
                    finding_close.errors, status=status.HTTP_400_BAD_REQUEST,
                )
        serialized_finding = FindingCloseSerializer(finding, context={"request": request})
        return Response(serialized_finding.data)

    @extend_schema(
        methods=["POST"],
        request=FindingVerifySerializer,
        responses={status.HTTP_200_OK: FindingSerializer},
    )
    @action(detail=True, methods=["post"], permission_classes=(IsAuthenticated, permissions.UserHasFindingRelatedObjectPermission))
    def verify(self, request, pk=None):
        finding = self.get_object()

        serializer = FindingVerifySerializer(data=request.data)
        if not serializer.is_valid():
            return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)

        # Remove prefetched tags to keep queryset state in sync
        finding.tags._remove_prefetched_objects()

        finding_helper.verify_finding(
            finding=finding,
            user=request.user,
            note_entry=serializer.validated_data.get("note"),
            note_type=serializer.validated_data.get("note_type"),
        )

        serialized_finding = FindingSerializer(finding, context={"request": request})
        return Response(serialized_finding.data)

    @extend_schema(
        methods=["GET"],
        responses={status.HTTP_200_OK: api_v2_serializers.TagSerializer},
    )
    @extend_schema(
        methods=["POST"],
        request=api_v2_serializers.TagSerializer,
        responses={
            status.HTTP_200_OK: api_v2_serializers.TagSerializer,
            status.HTTP_400_BAD_REQUEST: OpenApiResponse(
                description="Returned if the tags in the request body are not valid",
            ),
        },
    )
    @action(detail=True, methods=["get", "post"], permission_classes=(IsAuthenticated, permissions.UserHasFindingRelatedObjectPermission))
    def tags(self, request, pk=None):
        finding = self.get_object()

        if request.method == "POST":
            new_tags = api_v2_serializers.TagSerializer(data=request.data)
            if new_tags.is_valid():
                all_tags = finding.tags
                all_tags = api_v2_serializers.TagSerializer({"tags": all_tags}).data[
                    "tags"
                ]
                for tag in new_tags.validated_data["tags"]:
                    for sub_tag in tagulous.utils.parse_tags(tag):
                        if sub_tag not in all_tags:
                            all_tags.append(sub_tag)

                new_tags = tagulous.utils.render_tags(all_tags)

                finding.tags = new_tags
                finding.save()
            else:
                return Response(
                    new_tags.errors, status=status.HTTP_400_BAD_REQUEST,
                )
        tags = finding.tags
        serialized_tags = api_v2_serializers.TagSerializer({"tags": tags})
        return Response(serialized_tags.data)

    @extend_schema(
        methods=["GET"],
        responses={
            status.HTTP_200_OK: BurpRawRequestResponseSerializer,
        },
    )
    @extend_schema(
        methods=["POST"],
        request=BurpRawRequestResponseSerializer,
        responses={
            status.HTTP_201_CREATED: BurpRawRequestResponseSerializer,
        },
    )
    @action(detail=True, methods=["get", "post"], permission_classes=(IsAuthenticated, permissions.UserHasFindingRelatedObjectPermission))
    def request_response(self, request, pk=None):
        finding = self.get_object()

        if request.method == "POST":
            burps = BurpRawRequestResponseSerializer(
                data=request.data, many=isinstance(request.data, list),
            )
            if burps.is_valid():
                for pair in burps.validated_data["req_resp"]:
                    burp_rr = BurpRawRequestResponse(
                        finding=finding,
                        burpRequestBase64=base64.b64encode(
                            pair["request"].encode("utf-8"),
                        ),
                        burpResponseBase64=base64.b64encode(
                            pair["response"].encode("utf-8"),
                        ),
                    )
                    burp_rr.clean()
                    burp_rr.save()
            else:
                return Response(
                    burps.errors, status=status.HTTP_400_BAD_REQUEST,
                )
        # Not necessarily Burp scan specific - these are just any request/response pairs
        burp_req_resp = BurpRawRequestResponse.objects.filter(finding=finding)
        var = settings.MAX_REQRESP_FROM_API
        if var > -1:
            burp_req_resp = burp_req_resp[:var]

        burp_list = []
        for burp in burp_req_resp:
            request = burp.get_request()
            response = burp.get_response()
            burp_list.append({"request": request, "response": response})
        serialized_burps = BurpRawRequestResponseSerializer(
            {"req_resp": burp_list},
        )
        return Response(serialized_burps.data)

    @extend_schema(
        methods=["GET"],
        responses={status.HTTP_200_OK: FindingToNotesSerializer},
    )
    @extend_schema(
        methods=["POST"],
        request=api_v2_serializers.AddNewNoteOptionSerializer,
        responses={status.HTTP_201_CREATED: api_v2_serializers.NoteSerializer},
    )
    @action(detail=True, methods=["get", "post"], permission_classes=(IsAuthenticated, permissions.UserHasFindingNotePermission))
    def notes(self, request, pk=None):
        finding = self.get_object()
        if request.method == "POST":
            new_note = api_v2_serializers.AddNewNoteOptionSerializer(
                data=request.data,
            )
            if new_note.is_valid():
                entry = new_note.validated_data["entry"]
                private = new_note.validated_data.get("private", False)
                note_type = new_note.validated_data.get("note_type", None)
            else:
                return Response(
                    new_note.errors, status=status.HTTP_400_BAD_REQUEST,
                )

            if finding.notes:
                notes = finding.notes.filter(note_type=note_type).first()
                if notes and note_type and note_type.is_single:
                    return Response("Only one instance of this note_type allowed on a finding.", status=status.HTTP_400_BAD_REQUEST)

            author = request.user
            note = Notes(
                entry=entry,
                author=author,
                private=private,
                note_type=note_type,
            )
            note.save()
            # Add an entry to the note history
            history = NoteHistory.objects.create(data=note.entry, time=note.date, current_editor=note.author)
            note.history.add(history)
            # Now add the note to the object
            finding.last_reviewed = note.date
            finding.last_reviewed_by = author
            finding.save(update_fields=["last_reviewed", "last_reviewed_by", "updated"])
            finding.notes.add(note)
            # Determine if we need to send any notifications for user mentioned
            process_tag_notifications(
                request=request,
                note=note,
                parent_url=request.build_absolute_uri(
                    reverse("view_finding", args=(finding.id,)),
                ),
                parent_title=f"Finding: {finding.title}",
                parent=finding,
            )

            if finding.has_jira_issue:
                jira_services.add_comment(finding, note)
            elif finding.has_jira_group_issue:
                jira_services.add_comment(finding.finding_group, note)

            serialized_note = api_v2_serializers.NoteSerializer(
                {"author": author, "entry": entry, "private": private},
            )
            return Response(
                serialized_note.data, status=status.HTTP_201_CREATED,
            )
        notes = finding.notes.all()

        serialized_notes = FindingToNotesSerializer(
            {"finding_id": finding, "notes": notes}, context=self.get_serializer_context(),
        )
        return Response(serialized_notes.data, status=status.HTTP_200_OK)

    @extend_schema(
        methods=["GET"],
        responses={status.HTTP_200_OK: FindingToFilesSerializer},
    )
    @extend_schema(
        methods=["POST"],
        request=api_v2_serializers.AddNewFileOptionSerializer,
        responses={status.HTTP_201_CREATED: api_v2_serializers.FileSerializer},
    )
    @action(
        detail=True, methods=["get", "post"], parser_classes=(MultiPartParser,), permission_classes=(IsAuthenticated, permissions.UserHasFindingFilePermission),
    )
    def files(self, request, pk=None):
        finding = self.get_object()
        if request.method == "POST":
            new_file = api_v2_serializers.FileSerializer(data=request.data)
            if new_file.is_valid():
                title = new_file.validated_data["title"]
                file = new_file.validated_data["file"]
            else:
                return Response(
                    new_file.errors, status=status.HTTP_400_BAD_REQUEST,
                )

            file = FileUpload(title=title, file=file)
            file.save()
            finding.files.add(file)

            serialized_file = api_v2_serializers.FileSerializer(file)
            return Response(
                serialized_file.data, status=status.HTTP_201_CREATED,
            )

        files = finding.files.all()
        serialized_files = FindingToFilesSerializer(
            {"finding_id": finding, "files": files},
        )
        return Response(serialized_files.data, status=status.HTTP_200_OK)

    @extend_schema(
        methods=["GET"],
        responses={
            status.HTTP_200_OK: api_v2_serializers.RawFileSerializer,
        },
    )
    @action(
        detail=True,
        methods=["get"],
        url_path=r"files/download/(?P<file_id>\d+)", permission_classes=(IsAuthenticated, permissions.UserHasFindingFilePermission),
    )
    def download_file(self, request, file_id, pk=None):
        finding = self.get_object()
        # Get the file object
        file_object_qs = finding.files.filter(id=file_id)
        file_object = (
            file_object_qs.first() if len(file_object_qs) > 0 else None
        )
        if file_object is None:
            return Response(
                {"error": "File ID not associated with Finding"},
                status=status.HTTP_404_NOT_FOUND,
            )
        # send file
        return generate_file_response(file_object)

    @extend_schema(
        request=FindingNoteSerializer,
        responses={status.HTTP_204_NO_CONTENT: ""},
    )
    @action(detail=True, methods=["patch"], permission_classes=(IsAuthenticated, permissions.UserHasFindingNotePermission))
    def remove_note(self, request, pk=None):
        """Remove Note From Finding Note"""
        finding = self.get_object()
        notes = finding.notes.all()
        if request.data["note_id"]:
            note = get_object_or_404(Notes.objects, id=request.data["note_id"])
            if note not in notes:
                return Response(
                    {"error": "Selected Note is not assigned to this Finding"},
                    status=status.HTTP_400_BAD_REQUEST,
                )
        else:
            return Response(
                {"error": "('note_id') parameter missing"},
                status=status.HTTP_400_BAD_REQUEST,
            )
        if (
            note.author.username == request.user.username
            or request.user.is_superuser
        ):
            finding.notes.remove(note)
            note.delete()
        else:
            return Response(
                {"error": "Delete Failed, You are not the Note's author"},
                status=status.HTTP_400_BAD_REQUEST,
            )

        return Response(
            {"Success": "Selected Note has been Removed successfully"},
            status=status.HTTP_204_NO_CONTENT,
        )

    @extend_schema(
        methods=["PUT", "PATCH"],
        request=api_v2_serializers.TagSerializer,
        responses={status.HTTP_204_NO_CONTENT: ""},
    )
    @action(detail=True, methods=["put", "patch"], permission_classes=(IsAuthenticated, permissions.UserHasFindingRelatedObjectPermission))
    def remove_tags(self, request, pk=None):
        """Remove Tag(s) from finding list of tags"""
        finding = self.get_object()
        delete_tags = api_v2_serializers.TagSerializer(data=request.data)
        if delete_tags.is_valid():
            all_tags = finding.tags
            all_tags = api_v2_serializers.TagSerializer({"tags": all_tags}).data[
                "tags"
            ]

            # serializer turns it into a string, but we need a list
            del_tags = delete_tags.validated_data["tags"]
            if len(del_tags) < 1:
                return Response(
                    {"error": "Empty Tag List Not Allowed"},
                    status=status.HTTP_400_BAD_REQUEST,
                )

            for tag in del_tags:
                if tag not in all_tags:
                    return Response(
                        {
                            "error": f"'{tag}' is not a valid tag in list '{all_tags}'",
                        },
                        status=status.HTTP_400_BAD_REQUEST,
                    )
                all_tags.remove(tag)
            new_tags = tagulous.utils.render_tags(all_tags)
            finding.tags = new_tags
            finding.save()
            return Response(
                {"success": "Tag(s) Removed"},
                status=status.HTTP_204_NO_CONTENT,
            )
        return Response(
            delete_tags.errors, status=status.HTTP_400_BAD_REQUEST,
        )

    @extend_schema(
        responses={
            status.HTTP_200_OK: FindingSerializer(many=True),
        },
    )
    @action(
        detail=True,
        methods=["get"],
        url_path=r"duplicate",
        filter_backends=[],
        pagination_class=None,
        permission_classes=(IsAuthenticated, permissions.UserHasFindingRelatedObjectPermission),
    )
    def get_duplicate_cluster(self, request, pk):
        finding = self.get_object()
        result = duplicate_cluster(request, finding)
        serializer = FindingSerializer(
            instance=result, many=True, context={"request": request},
        )
        return Response(serializer.data, status=status.HTTP_200_OK)

    @extend_schema(
        request=OpenApiTypes.NONE,
        responses={status.HTTP_204_NO_CONTENT: ""},
    )
    @action(detail=True, methods=["post"], url_path=r"duplicate/reset", permission_classes=(IsAuthenticated, permissions.UserHasFindingRelatedObjectPermission))
    def reset_finding_duplicate_status(self, request, pk):
        self.get_object()
        checked_duplicate_id = reset_finding_duplicate_status_internal(
            request.user, pk,
        )
        if checked_duplicate_id is None:
            return Response(status=status.HTTP_400_BAD_REQUEST)
        return Response(status=status.HTTP_204_NO_CONTENT)

    @extend_schema(
        request=OpenApiTypes.NONE,
        parameters=[
            OpenApiParameter(
                "new_fid", OpenApiTypes.INT, OpenApiParameter.PATH,
            ),
        ],
        responses={status.HTTP_204_NO_CONTENT: "", status.HTTP_400_BAD_REQUEST: OpenApiTypes.OBJECT},
    )
    @action(
        detail=True, methods=["post"], url_path=r"original/(?P<new_fid>\d+)", permission_classes=(IsAuthenticated, permissions.UserHasFindingRelatedObjectPermission),
    )
    def set_finding_as_original(self, request, pk, new_fid):
        self.get_object()
        refusal = set_finding_as_original_with_reason(request.user, pk, new_fid)
        if refusal:
            return Response({"detail": refusal}, status=status.HTTP_400_BAD_REQUEST)
        return Response(status=status.HTTP_204_NO_CONTENT)

    @extend_schema(
        request=api_v2_serializers.ReportGenerateOptionSerializer,
        responses={status.HTTP_200_OK: api_v2_serializers.ReportGenerateSerializer},
    )
    @action(
        detail=False, methods=["post"],
        # IsAuthenticated only: report generation requires View permission,
        # enforced by the permission-filtered get_queryset(). The viewset's
        # permission_classes would check Edit (POST), which is too restrictive.
        permission_classes=[IsAuthenticated],
    )
    def generate_report(self, request):
        findings = self.get_queryset()
        options = {}
        # prepare post data
        report_options = api_v2_serializers.ReportGenerateOptionSerializer(
            data=request.data,
        )
        if report_options.is_valid():
            options["include_finding_notes"] = report_options.validated_data[
                "include_finding_notes"
            ]
            options["include_finding_images"] = report_options.validated_data[
                "include_finding_images"
            ]
            options[
                "include_executive_summary"
            ] = report_options.validated_data["include_executive_summary"]
            options[
                "include_table_of_contents"
            ] = report_options.validated_data["include_table_of_contents"]
            options["report_type"] = report_options.validated_data["report_type"]
        else:
            return Response(
                report_options.errors, status=status.HTTP_400_BAD_REQUEST,
            )

        return report_generate_response(request, findings, options)

    @staticmethod
    def _raise_if_metadata_finding_vanished(finding, exc):
        """
        Answer 404 when a metadata write lost a race with a delete of its finding.

        The metadata action is not wrapped in a single transaction (ATOMIC_REQUESTS is
        False), so a concurrent delete of the finding can remove the dojo_finding row
        between get_object() and the dojo_dojometa insert, which then fails with a
        foreign-key violation. The finding the caller wrote to no longer exists, so this
        is a 404, matching perform_update. An FK violation while the finding is still
        present is a genuine defect and is re-raised unchanged. Any other IntegrityError
        returns, so the caller keeps its own handling (the unique-name answer).
        """
        if not is_foreign_key_conflict(exc):
            return
        if not Finding.objects.filter(pk=finding.pk).exists():
            msg = "This finding was deleted while the request was being processed."
            raise NotFound(msg) from exc
        raise exc

    def _get_metadata(self, request, finding):
        metadata = DojoMeta.objects.filter(finding=finding)
        serializer = FindingMetaSerializer(
            instance=metadata, many=True,
        )
        return Response(serializer.data, status=status.HTTP_200_OK)

    def _edit_metadata(self, request, finding):
        metadata_name = request.query_params.get("name", None)
        if metadata_name is None:
            return Response(
                "Metadata name is required", status=status.HTTP_400_BAD_REQUEST,
            )

        metadata_data = FindingMetaSerializer(data=request.data)
        if not metadata_data.is_valid():
            return Response(
                metadata_data.errors, status=status.HTTP_400_BAD_REQUEST,
            )

        try:
            DojoMeta.objects.update_or_create(
                name=metadata_name,
                finding=finding,
                defaults={
                    "name": metadata_data.validated_data["name"],
                    "value": metadata_data.validated_data["value"],
                },
            )

            return Response(data=metadata_data.data, status=status.HTTP_200_OK)
        except IntegrityError as exc:
            self._raise_if_metadata_finding_vanished(finding, exc)
            return Response(
                "Update failed because the new name already exists",
                status=status.HTTP_400_BAD_REQUEST,
            )

    def _add_metadata(self, request, finding):
        metadata_data = FindingMetaSerializer(data=request.data)

        if metadata_data.is_valid():
            name = metadata_data.validated_data["name"]
            value = metadata_data.validated_data["value"]

            metadata = DojoMeta(finding=finding, name=name, value=value)
            try:
                metadata.validate_unique()
                metadata.save()
            except IntegrityError as exc:
                self._raise_if_metadata_finding_vanished(finding, exc)
                raise
            except ValidationError:
                return Response(
                    "Create failed probably because the name of the metadata already exists",
                    status=status.HTTP_400_BAD_REQUEST,
                )

            return Response(data=metadata_data.data, status=status.HTTP_200_OK)
        return Response(
            metadata_data.errors, status=status.HTTP_400_BAD_REQUEST,
        )

    def _remove_metadata(self, request, finding):
        name = request.query_params.get("name", None)
        if name is None:
            return Response(
                "A metadata name must be provided",
                status=status.HTTP_400_BAD_REQUEST,
            )

        metadata = get_object_or_404(
            DojoMeta.objects, finding=finding, name=name,
        )
        metadata.delete()

        return Response("Metadata deleted", status=status.HTTP_200_OK)

    @extend_schema(
        methods=["GET"],
        responses={
            status.HTTP_200_OK: FindingMetaSerializer(many=True),
            status.HTTP_404_NOT_FOUND: OpenApiResponse(
                description="Returned if finding does not exist",
            ),
        },
    )
    @extend_schema(
        methods=["DELETE"],
        parameters=[
            OpenApiParameter(
                "name",
                OpenApiTypes.STR,
                OpenApiParameter.QUERY,
                required=True,
                description="Name of the metadata entry to delete",
            ),
        ],
        responses={
            status.HTTP_200_OK: OpenApiResponse(
                description="Returned if the metadata was correctly deleted",
            ),
            status.HTTP_404_NOT_FOUND: OpenApiResponse(
                description="Returned if finding does not exist",
            ),
            status.HTTP_400_BAD_REQUEST: OpenApiResponse(
                description="Returned if there was a problem with the metadata information",
            ),
        },
    )
    @extend_schema(
        methods=["PUT"],
        request=FindingMetaSerializer,
        parameters=[
            OpenApiParameter(
                "name",
                OpenApiTypes.STR,
                OpenApiParameter.QUERY,
                required=True,
                description="Name of the metadata entry to edit. If no entry has this name, one is created.",
            ),
        ],
        responses={
            status.HTTP_200_OK: FindingMetaSerializer,
            status.HTTP_404_NOT_FOUND: OpenApiResponse(
                description="Returned if finding does not exist",
            ),
            status.HTTP_400_BAD_REQUEST: OpenApiResponse(
                description="Returned if there was a problem with the metadata information",
            ),
        },
    )
    @extend_schema(
        methods=["POST"],
        request=FindingMetaSerializer,
        responses={
            status.HTTP_200_OK: FindingMetaSerializer,
            status.HTTP_404_NOT_FOUND: OpenApiResponse(
                description="Returned if finding does not exist",
            ),
            status.HTTP_400_BAD_REQUEST: OpenApiResponse(
                description="Returned if there was a problem with the metadata information",
            ),
        },
    )
    @action(
        detail=True,
        methods=["post", "put", "delete", "get"],
        filter_backends=[],
        pagination_class=None,
        permission_classes=(IsAuthenticated, permissions.UserHasFindingRelatedObjectPermission),
    )
    def metadata(self, request, pk=None):
        finding = self.get_object()

        if request.method == "GET":
            return self._get_metadata(request, finding)
        if request.method == "POST":
            return self._add_metadata(request, finding)
        if request.method in {"PUT", "PATCH"}:
            return self._edit_metadata(request, finding)
        if request.method == "DELETE":
            return self._remove_metadata(request, finding)

        return Response(
            {"error", "unsupported method"}, status=status.HTTP_400_BAD_REQUEST,
        )


class BurpRawRequestResponseViewSet(
    DojoModelViewSet,
):
    serializer_class = BurpRawRequestResponseMultiSerializer
    queryset = BurpRawRequestResponse.objects.none()
    filter_backends = (StrictDjangoFilterBackend,)
    filterset_fields = ["finding"]
    permission_classes = (
        IsAuthenticated,
        permissions.UserHasBurpRawRequestResponsePermission,
    )

    def get_queryset(self):
        return (
            BurpRawRequestResponse.objects.filter(
                finding__in=get_authorized_findings(
                    "view",
                ),
            )
            .exclude(
                burpRequestBase64__exact=b"",
                burpResponseBase64__exact=b"",
            )
            .order_by("id")
        )
