# #  findings
import base64
import contextlib
import copy
import logging
import mimetypes
import re
from collections import OrderedDict, defaultdict
from pathlib import Path

import pghistory
from django.conf import settings
from django.contrib import messages
from django.core import serializers
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import models, transaction
from django.db.models import Case, Count, F, IntegerField, Min, Q, QuerySet, Value, When
from django.db.models.functions import Coalesce, ExtractDay, Length, TruncDate
from django.db.models.query import Prefetch
from django.http import Http404, HttpRequest, HttpResponse, HttpResponseRedirect, JsonResponse, StreamingHttpResponse
from django.shortcuts import get_object_or_404, render
from django.urls import NoReverseMatch, reverse
from django.utils import timezone
from django.utils.safestring import mark_safe
from django.utils.translation import gettext as _
from django.utils.translation import gettext_lazy
from django.views import View
from django.views.decorators.http import require_POST
from imagekit import ImageSpec
from imagekit.processors import ResizeToFill

import dojo.finding.helper as finding_helper
import dojo.risk_acceptance.helper as ra_helper
from dojo.authorization.authorization import (
    user_has_global_permission_or_403,
    user_has_permission,
    user_has_permission_or_403,
)
from dojo.endpoint.queries import get_authorized_endpoints
from dojo.finding.deduplication import (
    _fetch_fp_candidates_for_batch,
    cluster_root,
    do_false_positive_history_batch,
    finding_mitigated,
    finding_not_human_set_status,
    is_deduplication_on_engagement_mismatch,
    manual_duplicate_hides_open_finding,
    match_finding_to_existing_findings,
)
from dojo.finding.queries import get_authorized_findings, get_authorized_findings_for_queryset, prefetch_for_findings
from dojo.finding.ui.filters import (
    AcceptedFindingFilter,
    AcceptedFindingFilterWithoutObjectLookups,
    FindingFilter,
    FindingFilterWithoutObjectLookups,
    SimilarFindingFilter,
    SimilarFindingFilterWithoutObjectLookups,
    TemplateFindingFilter,
)
from dojo.finding.ui.forms import (
    ApplyFindingTemplateForm,
    ClearFindingReviewForm,
    CloseFindingForm,
    CopyFindingForm,
    DefectFindingForm,
    DeleteFindingForm,
    DeleteFindingTemplateForm,
    EditPlannedRemediationDateFindingForm,
    FindingBulkUpdateForm,
    FindingForm,
    FindingTemplateForm,
    MergeFindings,
    ReviewFindingForm,
)
from dojo.finding_group.queries import get_authorized_finding_groups
from dojo.forms import (
    GITHUBFindingForm,
    JIRAFindingForm,
    NoteForm,
    TypedNoteForm,
)
from dojo.jira import services as jira_services
from dojo.labels import get_labels
from dojo.location.feature import locations_enabled
from dojo.location.queries import get_authorized_locations
from dojo.location.status import FindingLocationStatus
from dojo.location.utils import copy_location_references
from dojo.models import (
    IMPORT_UNTOUCHED_FINDING,
    BurpRawRequestResponse,
    Dojo_User,
    Endpoint,
    Endpoint_Status,
    Engagement,
    FileAccessToken,
    Finding,
    Finding_Template,
    GITHUB_Issue,
    GITHUB_PKey,
    Note_Type,
    NoteHistory,
    Notes,
    Product,
    System_Settings,
    Test,
    Test_Import,
    Test_Import_Finding_Action,
    Test_Type,
)
from dojo.notes.helper import visible_notes
from dojo.notifications.helper import create_notification
from dojo.tags.utils import bulk_add_tags_to_instances
from dojo.test.queries import get_authorized_tests
from dojo.test.ui.filters import TestImportFilter, TestImportFindingActionFilter
from dojo.utils import (
    FileIterWrapper,
    Product_Tab,
    add_breadcrumb,
    add_error_message_to_response,
    add_external_issue,
    add_field_errors_to_response,
    add_success_message_to_response,
    calculate_grade,
    get_page_items,
    get_page_items_and_count,
    get_return_url,
    get_system_setting,
    get_visible_scan_types,
    get_words_for_field,
    process_tag_notifications,
    redirect,
    redirect_to_return_url_or_else,
    reopen_external_issue,
    schedule_product_grade,
    status_tab,
    update_external_issue,
)
from dojo.vulnerability.queries import vulnerability_id_prefetch

JFORM_PUSH_TO_JIRA_MESSAGE = "jform.push_to_jira: %s"

logger = logging.getLogger(__name__)
labels = get_labels()


def prefetch_for_similar_findings(findings):
    prefetched_findings = findings
    if isinstance(
        findings, QuerySet,
    ):  # old code can arrive here with prods being a list because the query was already executed
        prefetched_findings = prefetched_findings.prefetch_related("reporter")
        prefetched_findings = prefetched_findings.prefetch_related(
            "jira_issue__jira_project__jira_instance",
        )
        prefetched_findings = prefetched_findings.prefetch_related("test__test_type")
        prefetched_findings = prefetched_findings.prefetch_related(
            "test__engagement__jira_project__jira_instance",
        )
        prefetched_findings = prefetched_findings.prefetch_related(
            "test__engagement__product__jira_project_set__jira_instance",
        )
        prefetched_findings = prefetched_findings.prefetch_related("found_by")
        prefetched_findings = prefetched_findings.prefetch_related(
            "risk_acceptance_set",
        )
        prefetched_findings = prefetched_findings.prefetch_related(
            "risk_acceptance_set__accepted_findings",
        )
        prefetched_findings = prefetched_findings.prefetch_related("original_finding")
        prefetched_findings = prefetched_findings.prefetch_related("duplicate_finding__test__engagement")
        # filter out noop reimport actions from finding status history
        prefetched_findings = prefetched_findings.prefetch_related(
            Prefetch(
                "test_import_finding_action_set",
                queryset=Test_Import_Finding_Action.objects.exclude(
                    action=IMPORT_UNTOUCHED_FINDING,
                ),
            ),
        )
        """
        we could try to prefetch only the latest note with SubQuery and OuterRef,
        but I'm getting that MySql doesn't support limits in subqueries.
        """
        prefetched_findings = prefetched_findings.prefetch_related("notes")
        prefetched_findings = prefetched_findings.prefetch_related("tags")
        prefetched_findings = prefetched_findings.prefetch_related(
            vulnerability_id_prefetch(),
        )
    else:
        logger.debug("unable to prefetch because query was already executed")

    return prefetched_findings


class BaseListFindings:
    def __init__(
        self,
        filter_name: str = "All",
        product_id: int | None = None,
        engagement_id: int | None = None,
        test_id: int | None = None,
        order_by: str = "numerical_severity",
        prefetch_type: str = "all",
        finding_group_id: int | None = None,
    ):
        self.filter_name = filter_name
        self.product_id = product_id
        self.engagement_id = engagement_id
        self.test_id = test_id
        self.order_by = order_by
        self.prefetch_type = prefetch_type
        self.finding_group_id = finding_group_id

    def get_filter_name(self):
        if not hasattr(self, "filter_name"):
            self.filter_name = "All"
        return self.filter_name

    def get_order_by(self):
        if not hasattr(self, "order_by"):
            self.order_by = "numerical_severity"
        return self.order_by

    def get_prefetch_type(self):
        if not hasattr(self, "prefetch_type"):
            self.prefetch_type = "all"
        return self.prefetch_type

    def get_product_id(self):
        if not hasattr(self, "product_id"):
            self.product_id = None
        return self.product_id

    def get_engagement_id(self):
        if not hasattr(self, "engagement_id"):
            self.engagement_id = None
        return self.engagement_id

    def get_test_id(self):
        if not hasattr(self, "test_id"):
            self.test_id = None
        return self.test_id

    def get_finding_group_id(self):
        if not hasattr(self, "finding_group_id"):
            self.finding_group_id = None
        return self.finding_group_id

    def filter_findings_by_object(self, findings: QuerySet[Finding]):
        if product_id := self.get_product_id():
            return findings.filter(test__engagement__product__id=product_id)
        if engagement_id := self.get_engagement_id():
            return findings.filter(test__engagement=engagement_id)
        if test_id := self.get_test_id():
            return findings.filter(test=test_id)
        if finding_group_id := self.get_finding_group_id():
            return findings.filter(finding_group=finding_group_id)
        return findings

    def filter_findings_by_filter_name(self, findings: QuerySet[Finding]):
        filter_name = self.get_filter_name()
        if filter_name == "Open":
            return findings.filter(finding_helper.OPEN_FINDINGS_QUERY)
        if filter_name == "Verified":
            return findings.filter(finding_helper.VERIFIED_FINDINGS_QUERY)
        if filter_name == "Out of Scope":
            return findings.filter(finding_helper.OUT_OF_SCOPE_FINDINGS_QUERY)
        if filter_name == "False Positive":
            return findings.filter(finding_helper.FALSE_POSITIVE_FINDINGS_QUERY)
        if filter_name == "Inactive":
            return findings.filter(finding_helper.INACTIVE_FINDINGS_QUERY)
        if filter_name == "Accepted":
            return findings.filter(finding_helper.ACCEPTED_FINDINGS_QUERY)
        if filter_name == "Closed":
            return findings.filter(finding_helper.CLOSED_FINDINGS_QUERY)
        return findings

    def filter_findings_by_form(self, request: HttpRequest, findings: QuerySet[Finding]):
        # Apply default ordering if no ordering parameter is provided
        # This maintains backward compatibility with the previous behavior
        if not request.GET.get("o"):
            findings = findings.order_by(self.get_order_by())

        # Set up the args for the form
        args = [request.GET, findings]
        # Set the initial form args
        kwargs = {
            "user": request.user,
            "pid": self.get_product_id(),
            "eid": self.get_engagement_id(),
            "tid": self.get_test_id(),
        }

        return self.finding_filter_class(accepted=self.get_filter_name() == "Accepted")(*args, **kwargs)

    def finding_filter_class(self, *, accepted: bool):
        """The filter a findings list uses: the Accepted list adds the risk acceptance fields."""
        if get_system_setting("filter_string_matching", False):
            return AcceptedFindingFilterWithoutObjectLookups if accepted else FindingFilterWithoutObjectLookups
        return AcceptedFindingFilter if accepted else FindingFilter

    def get_filtered_findings(self):
        findings = get_authorized_findings("view")
        # Annotate computed SLA age in days: sla_expiration_date - (sla_start_date or date)
        # Handle NULL sla_expiration_date by using Coalesce to provide a large default value
        # so NULLs sort last when sorting ascending (most urgent first)
        findings = findings.annotate(
            sla_age_days=Coalesce(
                ExtractDay(
                    F("sla_expiration_date") - Coalesce(F("sla_start_date"), TruncDate("created")),
                ),
                Value(999999),  # Large value to push NULLs to the end when sorting ascending
                output_field=models.IntegerField(),
            ),
        )
        # Don't apply initial order_by here - let OrderingFilter handle it via request.GET['o']
        # This prevents conflicts between initial ordering and user-requested sorting
        findings = self.filter_findings_by_object(findings)
        return self.filter_findings_by_filter_name(findings)

    def get_fully_filtered_findings(self, request: HttpRequest):
        findings = self.get_filtered_findings()
        return self.filter_findings_by_form(request, findings)


# The statuses every findings list offers in its switch, with the URL name each one maps to.
FINDING_STATUS_TABS = (("Open", "open"), ("Accepted", "accepted"), ("Closed", "closed"), ("All", "all"))
# A status reached from an asset's or engagement's Findings menu that the switch does not
# offer: it is shown, selected, after Open, so the page still says where the person is.
# Which findings each status holds, as the list for that status filters them.
FINDING_STATUS_QUERIES = {
    "Open": finding_helper.OPEN_FINDINGS_QUERY,
    "Verified": finding_helper.VERIFIED_FINDINGS_QUERY,
    "Out of Scope": finding_helper.OUT_OF_SCOPE_FINDINGS_QUERY,
    "False Positive": finding_helper.FALSE_POSITIVE_FINDINGS_QUERY,
    "Inactive": finding_helper.INACTIVE_FINDINGS_QUERY,
    "Accepted": finding_helper.ACCEPTED_FINDINGS_QUERY,
    "Closed": finding_helper.CLOSED_FINDINGS_QUERY,
    "All": None,
}
FINDING_EXTRA_STATUSES = {
    "Verified": "verified",
    "Out of Scope": "out_of_scope",
    "False Positive": "false_positive",
    "Inactive": "inactive",
}


def finding_status_label(filter_name):
    labels = {
        "Open": _("Open"),
        "Accepted": _("Accepted"),
        "Closed": _("Closed"),
        "All": _("All"),
        "Verified": _("Verified"),
        "Out of Scope": _("Out of scope"),
        "False Positive": _("False positive"),
        "Inactive": _("Inactive"),
    }
    return labels[filter_name]


# What an empty list of each status says when no filter emptied it: why it is empty.
FINDING_EMPTY_MESSAGES = {
    "Open": (gettext_lazy("No open findings"), gettext_lazy("Findings show up here when scan results are imported or a finding is added by hand.")),
    "All": (gettext_lazy("No findings found."), gettext_lazy("Findings show up here when scan results are imported or a finding is added by hand.")),
    "Accepted": (gettext_lazy("No accepted findings"), gettext_lazy("A finding shows up here once a risk acceptance covers it.")),
    "Closed": (gettext_lazy("Nothing closed yet"), gettext_lazy("Findings that are closed, by hand or because a reimport no longer reports them, show up here.")),
    "Verified": (gettext_lazy("No verified findings"), gettext_lazy("Findings show up here once someone marks them verified.")),
    "Out of Scope": (gettext_lazy("No out-of-scope findings"), gettext_lazy("Findings marked out of scope show up here.")),
    "False Positive": (gettext_lazy("No false positives"), gettext_lazy("Findings marked as false positives show up here.")),
    "Inactive": (gettext_lazy("No inactive findings"), gettext_lazy("Findings that are no longer active show up here.")),
}


class ListFindings(View, BaseListFindings):
    def status_url(self, slug):
        """The list URL for one status in this list's scope, or None if there is none."""
        if product_id := self.get_product_id():
            name, args = f"product_{slug}_findings", (product_id,)
        elif engagement_id := self.get_engagement_id():
            name, args = f"engagement_{slug}_findings", (engagement_id,)
        elif self.get_test_id():
            return None
        else:
            name, args = f"{slug}_findings", ()
        try:
            return reverse(name, args=args)
        except NoReverseMatch:
            return None

    def status_filterset(self, request: HttpRequest, page_filter, base: QuerySet[Finding], *, accepted: bool):
        """
        The filter that counts one status's tab: the filter that status's own list would use.

        The Accepted list's filter is the others' plus the risk acceptance fields, so the page's
        own filter, already validated, does for every tab unless one of those extra fields has a
        value. Only then is the other filter built, since building one reads the database.
        """
        page_class = type(page_filter)
        tab_class = self.finding_filter_class(accepted=accepted)
        if tab_class is page_class:
            return page_filter
        extra = set(tab_class.base_filters).symmetric_difference(page_class.base_filters)
        if not any(
            value
            for key in request.GET
            if any(re.fullmatch(rf"{re.escape(name)}(_min|_max|_after|_before|_\d+)?", key) for name in extra)
            for value in request.GET.getlist(key)
        ):
            return page_filter
        filterset = tab_class(
            request.GET,
            base,
            user=request.user,
            pid=self.get_product_id(),
            eid=self.get_engagement_id(),
            tid=self.get_test_id(),
        )
        filterset.is_valid()
        return filterset

    def count_statuses(self, request: HttpRequest, page_filter, statuses) -> dict[str, int]:
        """
        How many findings the page's filters leave in each status: one aggregate per filter
        (one in all but the rarest case), instead of a count and a new filter form per status.
        """
        current = self.filter_name
        self.filter_name = "All"
        try:
            base = self.get_filtered_findings()
        finally:
            self.filter_name = current
        groups = {}
        for name in statuses:
            filterset = self.status_filterset(request, page_filter, base, accepted=name == "Accepted")
            groups.setdefault(id(filterset), (filterset, []))[1].append(name)
        counts = {}
        for filterset, names in groups.values():
            # Count over the matching ids, not the filtered queryset itself: that one is
            # DISTINCT, which would make the aggregate copy every finding column first.
            ids = filterset.filter_queryset(base.all()).order_by().values("id")
            totals = Finding.objects.filter(id__in=ids).aggregate(**{
                f"status_{index}": Count("id", filter=FINDING_STATUS_QUERIES[name])
                for index, name in enumerate(names)
            })
            counts |= {name: totals[f"status_{index}"] for index, name in enumerate(names)}
        return counts

    def get_status_tabs(self, request: HttpRequest, page_filter, current_count: int):
        """
        The page's status switch: each status in this scope with how many findings the
        page's filters leave in it. The current status reuses the count the page already has.
        """
        current = self.get_filter_name()
        statuses = [name for name, _slug in FINDING_STATUS_TABS]
        if current in FINDING_EXTRA_STATUSES:
            statuses.insert(1, current)
        slugs = dict(FINDING_STATUS_TABS) | FINDING_EXTRA_STATUSES
        urls = {name: url for name in statuses if (url := self.status_url(slugs[name])) is not None}
        if not self.get_product_id() and not self.get_engagement_id():
            # The global list spans every finding the user can see, so counting each status
            # would scan all of them on every render. Its switch is shown without counts.
            return [
                status_tab(request, finding_status_label(name), url, None, active=name == current)
                for name, url in urls.items()
            ]
        counts = self.count_statuses(request, page_filter, [name for name in urls if name != current])
        counts[current] = current_count
        return [
            status_tab(request, finding_status_label(name), url, counts[name], active=name == current)
            for name, url in urls.items()
        ]

    def get_empty_state(self, request: HttpRequest, product_tab):
        """
        What this list says when nothing is in it and no filter is the reason: why, and the
        next step. Open and All lists offer an import where the person may import; the
        other statuses point back to the open findings.
        """
        filter_name = self.get_filter_name()
        title, message = FINDING_EMPTY_MESSAGES[filter_name]
        state = {"title": title, "message": message, "icon": "bug"}
        if filter_name in {"Open", "All"}:
            if engagement_id := self.get_engagement_id():
                if user_has_permission(request.user, self.engagement, "import"):
                    state |= {"action_url": reverse("import_scan_results", args=(engagement_id,)), "action_text": _("Import Scan Results")}
            elif product_tab and user_has_permission(request.user, product_tab.product, "import"):
                state |= {"action_url": reverse("import_scan_results_prod", args=(product_tab.product.id,)), "action_text": _("Import Scan Results")}
            elif not product_tab:
                state |= {"action_url": reverse("product"), "action_text": get_labels().ASSET_READ_LIST_LABEL}
        elif open_url := self.status_url("open"):
            state |= {"action_url": open_url, "action_text": _("View open findings")}
        return state

    def get_initial_context(self, request: HttpRequest):
        context = {
            "filter_name": self.get_filter_name(),
            "show_product_column": True,
            "custom_breadcrumb": None,
            "product_tab": None,
            "jira_project": None,
            "github_config": None,
            "bulk_edit_form": FindingBulkUpdateForm(request.GET),
            "enable_table_filtering": get_system_setting("enable_ui_table_based_searching"),
            "title_words": get_words_for_field(Finding, "title"),
            "component_words": get_words_for_field(Finding, "component_name"),
            "visible_test_types": get_visible_scan_types(),
        }
        # Look to see if the product was used
        if product_id := self.get_product_id():
            product = get_object_or_404(Product, id=product_id)
            user_has_permission_or_403(request.user, product, "view")
            context["show_product_column"] = False
            context["product_tab"] = Product_Tab(product, title="Findings", tab="findings")
            context["jira_project"] = jira_services.get_project(product)
            if github_config := GITHUB_PKey.objects.filter(product=product).first():
                context["github_config"] = github_config.git_conf_id
        elif engagement_id := self.get_engagement_id():
            engagement = get_object_or_404(Engagement, id=engagement_id)
            user_has_permission_or_403(request.user, engagement, "view")
            self.engagement = engagement
            context["show_product_column"] = False
            context["product_tab"] = Product_Tab(engagement.product, title=engagement.name, tab="engagements")
            context["jira_project"] = jira_services.get_project(engagement)
            if github_config := GITHUB_PKey.objects.filter(product__engagement=engagement).first():
                context["github_config"] = github_config.git_conf_id

        return request, context

    def get_template(self):
        return "dojo/findings_list.html"

    def add_breadcrumbs(self, request: HttpRequest, context: dict):
        # show custom breadcrumb if user has filtered by exactly 1 endpoint
        if "endpoints" in request.GET:
            endpoint_ids = request.GET.getlist("endpoints", [])
            if len(endpoint_ids) == 1 and endpoint_ids[0]:
                endpoint_id = endpoint_ids[0]
                # The findings `endpoints` filter is V3-gated (dojo/filters.py):
                # under V3 it resolves against Location, otherwise against the
                # legacy Endpoint model. Resolve the breadcrumb id against that
                # same model so neither mode 404s a valid id. Scope to objects
                # the user may view so the breadcrumb cannot disclose the
                # existence/URL of one they cannot access (404 for both missing
                # and unauthorized ids).
                if locations_enabled():
                    authorized = get_authorized_locations("view", user=request.user)
                else:
                    authorized = get_authorized_endpoints("view", user=request.user)
                endpoint = get_object_or_404(authorized, id=endpoint_id)
                context["filter_name"] = "Vulnerable Endpoints"
                context["custom_breadcrumb"] = OrderedDict(
                    [
                        ("Endpoints", reverse("vulnerable_endpoints")),
                        (endpoint, reverse("view_endpoint", args=(endpoint.id,))),
                    ],
                )
        # Show the "All findings" breadcrumb if nothing is coming from the product or engagement
        elif not self.get_engagement_id() and not self.get_product_id():
            add_breadcrumb(title="Findings", top_level=not len(request.GET), request=request)

        return request, context

    def get(self, request: HttpRequest, product_id: int | None = None, engagement_id: int | None = None, test_id: int | None = None):
        # Store the product, engagement, and test ids
        self.product_id = product_id
        self.engagement_id = engagement_id
        self.test_id = test_id
        # Get the initial context
        request, context = self.get_initial_context(request)
        # Get the filtered findings
        filtered_findings = self.get_fully_filtered_findings(request)
        # trick to prefetch after paging to avoid huge join generated by select count(*) from Paginator
        paged_findings = get_page_items(request, filtered_findings.qs, 25)
        # prefetch the related objects in the findings
        paged_findings.object_list = prefetch_for_findings(
            paged_findings.object_list,
            self.get_prefetch_type())
        # Add some breadcrumbs
        request, context = self.add_breadcrumbs(request, context)
        # Add the filtered and paged findings into the context
        context |= {
            "findings": paged_findings,
            "filtered": filtered_findings,
            "status_tabs": self.get_status_tabs(request, filtered_findings, paged_findings.paginator.count),
        }
        if not paged_findings.paginator.count:
            context["empty_state"] = self.get_empty_state(request, context["product_tab"])
        # Render the view
        return render(request, self.get_template(), context)


class ListOpenFindings(ListFindings):
    def get(self, request: HttpRequest, product_id: int | None = None, engagement_id: int | None = None, test_id: int | None = None):
        self.filter_name = "Open"
        return super().get(request, product_id=product_id, engagement_id=engagement_id, test_id=test_id)


class ListVerifiedFindings(ListFindings):
    def get(self, request: HttpRequest, product_id: int | None = None, engagement_id: int | None = None, test_id: int | None = None):
        self.filter_name = "Verified"
        return super().get(request, product_id=product_id, engagement_id=engagement_id, test_id=test_id)


class ListOutOfScopeFindings(ListFindings):
    def get(self, request: HttpRequest, product_id: int | None = None, engagement_id: int | None = None, test_id: int | None = None):
        self.filter_name = "Out of Scope"
        return super().get(request, product_id=product_id, engagement_id=engagement_id, test_id=test_id)


class ListFalsePositiveFindings(ListFindings):
    def get(self, request: HttpRequest, product_id: int | None = None, engagement_id: int | None = None, test_id: int | None = None):
        self.filter_name = "False Positive"
        return super().get(request, product_id=product_id, engagement_id=engagement_id, test_id=test_id)


class ListInactiveFindings(ListFindings):
    def get(self, request: HttpRequest, product_id: int | None = None, engagement_id: int | None = None, test_id: int | None = None):
        self.filter_name = "Inactive"
        return super().get(request, product_id=product_id, engagement_id=engagement_id, test_id=test_id)


class ListAcceptedFindings(ListFindings):
    def get(self, request: HttpRequest, product_id: int | None = None, engagement_id: int | None = None, test_id: int | None = None):
        self.filter_name = "Accepted"
        return super().get(request, product_id=product_id, engagement_id=engagement_id, test_id=test_id)


class ListClosedFindings(ListFindings):
    def get(self, request: HttpRequest, product_id: int | None = None, engagement_id: int | None = None, test_id: int | None = None):
        self.filter_name = "Closed"
        self.order_by = "-mitigated"
        return super().get(request, product_id=product_id, engagement_id=engagement_id, test_id=test_id)


class ViewFinding(View):
    def get_finding(self, finding_id: int):
        finding_qs = prefetch_for_findings(Finding.objects.filter(id=finding_id), exclude_untouched=False)
        return get_object_or_404(finding_qs, id=finding_id)

    def get_dojo_user(self, request: HttpRequest):
        user = request.user
        return get_object_or_404(Dojo_User, id=user.id)

    def get_previous_and_next_findings(self, finding: Finding):
        # Get the whole list of findings in the current test
        findings = (
            Finding.objects.filter(test=finding.test)
            .order_by("numerical_severity")
            .values_list("id", flat=True)
        )
        logger.debug(findings)
        # Set some reasonable defaults
        next_finding_id = finding.id
        prev_finding_id = finding.id
        last_pos = (len(findings)) - 1
        # get the index of the current finding
        current_finding_index = list(findings).index(finding.id)
        # Try to get the previous ID
        with contextlib.suppress(IndexError, ValueError):
            prev_finding_id = findings[current_finding_index - 1]
        # Try to get the next ID
        with contextlib.suppress(IndexError, ValueError):
            next_finding_id = findings[current_finding_index + 1]

        return {
            "prev_finding_id": prev_finding_id,
            "next_finding_id": next_finding_id,
            "findings_list": findings,
            "findings_list_lastElement": findings[last_pos],
        }

    def get_request_response(self, finding: Finding):
        request_response = None
        burp_request = None
        burp_response = None
        try:
            request_response = BurpRawRequestResponse.objects.filter(finding=finding).first()
            if request_response is not None:
                burp_request = base64.b64decode(request_response.burpRequestBase64)
                burp_response = base64.b64decode(request_response.burpResponseBase64)
        except Exception as e:
            logger.debug("unsuspected error: %s", e)

        return {
            "burp_request": burp_request,
            "burp_response": burp_response,
        }

    def get_test_import_data(self, request: HttpRequest, finding: Finding):
        test_imports = Test_Import.objects.filter(findings_affected=finding)
        test_import_filter = TestImportFilter(request.GET, test_imports)

        test_import_finding_actions = finding.test_import_finding_action_set
        test_import_finding_actions_count = test_import_finding_actions.all().count()
        test_import_finding_actions = test_import_finding_actions.filter(test_import__in=test_import_filter.qs)
        test_import_finding_action_filter = TestImportFindingActionFilter(request.GET, test_import_finding_actions)

        paged_test_import_finding_actions = get_page_items_and_count(request, test_import_finding_action_filter.qs, 5, prefix="test_import_finding_actions")
        paged_test_import_finding_actions.object_list = paged_test_import_finding_actions.object_list.prefetch_related("test_import")

        latest_test_import_finding_action = finding.test_import_finding_action_set.order_by("-created").first

        return {
            "test_import_filter": test_import_filter,
            "test_import_finding_action_filter": test_import_finding_action_filter,
            "paged_test_import_finding_actions": paged_test_import_finding_actions,
            "latest_test_import_finding_action": latest_test_import_finding_action,
            "test_import_finding_actions_count": test_import_finding_actions_count,
        }

    def get_similar_findings(self, request: HttpRequest, finding: Finding):
        similar_findings_enabled = get_system_setting("enable_similar_findings", True)
        if similar_findings_enabled is False:
            return {
                "similar_findings_enabled": similar_findings_enabled,
                "duplicate_cluster": duplicate_cluster(request, finding),
                "similar_findings": None,
                "similar_findings_filter": None,
            }
        # add related actions for non-similar and non-duplicate cluster members
        finding.related_actions = calculate_possible_related_actions_for_similar_finding(
            request, finding, finding,
        )
        # An original in another product is not rendered, so it needs no actions.
        original = finding.duplicate_finding_in_product
        if original:
            original.related_actions = (
                calculate_possible_related_actions_for_similar_finding(
                    request, finding, original,
                )
            )
        filter_string_matching = get_system_setting("filter_string_matching", False)
        finding_filter_class = SimilarFindingFilterWithoutObjectLookups if filter_string_matching else SimilarFindingFilter
        similar_findings_filter = finding_filter_class(
            request.GET,
            queryset=get_authorized_findings("view")
            .filter(test__engagement__product=finding.test.engagement.product)
            .exclude(id=finding.id),
            user=request.user,
            finding=finding,
        )
        logger.debug("similar query: %s", similar_findings_filter.qs.query)
        similar_findings = get_page_items(
            request,
            similar_findings_filter.qs,
            settings.SIMILAR_FINDINGS_MAX_RESULTS,
            prefix="similar",
        )
        similar_findings.object_list = prefetch_for_similar_findings(
            similar_findings.object_list,
        )
        for similar_finding in similar_findings:
            similar_finding.related_actions = (
                calculate_possible_related_actions_for_similar_finding(
                    request, finding, similar_finding,
                )
            )

        return {
            "similar_findings_enabled": similar_findings_enabled,
            "duplicate_cluster": duplicate_cluster(request, finding),
            "similar_findings": similar_findings,
            "similar_findings_filter": similar_findings_filter,
        }

    def get_jira_data(self, finding: Finding):
        (
            can_be_pushed_to_jira,
            can_be_pushed_to_jira_error,
            error_code,
        ) = jira_services.can_be_pushed(finding)
        # Check the error code
        if error_code:
            logger.debug(error_code)

        return {
            "can_be_pushed_to_jira": can_be_pushed_to_jira,
            "can_be_pushed_to_jira_error": can_be_pushed_to_jira_error,
        }

    def get_note_form(self, request: HttpRequest):
        # Set up the args for the form
        args = [request.POST] if request.method == "POST" else []
        # Set the initial form args
        kwargs = {}

        return NoteForm(*args, **kwargs)

    def get_typed_note_form(self, request: HttpRequest, context: dict):
        # Set up the args for the form
        args = [request.POST] if request.method == "POST" else []
        # Set the initial form args
        kwargs = {
            "available_note_types": context.get("available_note_types"),
        }

        return TypedNoteForm(*args, **kwargs)

    def get_form(self, request: HttpRequest, context: dict):
        return (
            self.get_typed_note_form(request, context)
            if context.get("note_type_activation")
            else self.get_note_form(request)
        )

    def process_form(self, request: HttpRequest, finding: Finding, context: dict):
        if context["form"].is_valid():
            # Create the note object
            new_note = context["form"].save(commit=False)
            new_note.author = request.user
            new_note.date = timezone.now()
            new_note.save()
            # Add an entry to the note history
            history = NoteHistory(
                data=new_note.entry, time=new_note.date, current_editor=new_note.author,
            )
            history.save()
            new_note.history.add(history)
            # Associate the note with the finding
            finding.notes.add(new_note)
            finding.last_reviewed = new_note.date
            finding.last_reviewed_by = context["user"]
            finding.save()
            # Determine if the note should be sent to jira
            if finding.has_jira_issue:
                jira_services.add_comment(finding, new_note)
            elif finding.has_jira_group_issue:
                jira_services.add_comment(finding.finding_group, new_note)
            # Send the notification of the note being added
            url = request.build_absolute_uri(
                reverse("view_finding", args=(finding.id,)),
            )
            title = f"Finding: {finding.title}"
            process_tag_notifications(request, new_note, url, title, parent=finding)
            # Add a message to the request
            messages.add_message(
                request, messages.SUCCESS, _("Note saved."), extra_tags="alert-success",
            )

            return request, True

        return request, False

    def get_initial_context(self, request: HttpRequest, finding: Finding, user: Dojo_User):
        notes = finding.notes.all()
        note_type_activation = Note_Type.objects.filter(is_active=True).count()
        available_note_types = None
        if note_type_activation:
            available_note_types = find_available_notetypes(notes)
        # Set the current context
        context = {
            "finding": finding,
            "dojo_user": user,
            "user": request.user,
            "notes": visible_notes(notes, request.user),
            "files": finding.files.all(),
            "note_type_activation": note_type_activation,
            "available_note_types": available_note_types,
            "enable_table_filtering": get_system_setting("enable_ui_table_based_searching"),
            "product_tab": Product_Tab(
                finding.test.engagement.product, title="View Finding", tab="findings",
            ),
        }
        # Set the form using the context, and then update the context
        form = self.get_form(request, context)
        context["form"] = form

        return context

    def get_template(self):
        return "dojo/view_finding.html"

    def get(self, request: HttpRequest, finding_id: int):
        # Get the initial objects
        finding = self.get_finding(finding_id)
        user = self.get_dojo_user(request)
        # Make sure the user is authorized
        user_has_permission_or_403(user, finding, "view")
        # Set up the initial context
        context = self.get_initial_context(request, finding, user)
        # Add in the other extras
        context |= self.get_previous_and_next_findings(finding)
        # Add in more of the other extras
        context |= self.get_request_response(finding)
        context |= self.get_similar_findings(request, finding)
        context |= self.get_test_import_data(request, finding)
        context |= self.get_jira_data(finding)
        # Render the form
        return render(request, self.get_template(), context)

    def post(self, request: HttpRequest, finding_id):
        # Get the initial objects
        finding = self.get_finding(finding_id)
        user = self.get_dojo_user(request)
        # Make sure the user is authorized
        user_has_permission_or_403(user, finding, "view")
        # Quick perms check to determine if the user has access to add a note to the finding
        user_has_permission_or_403(user, finding, "add")
        # Set up the initial context
        context = self.get_initial_context(request, finding, user)
        # Determine the validity of the form
        request, success = self.process_form(request, finding, context)
        # Handle the case of a successful form
        if success:
            return HttpResponseRedirect(reverse("view_finding", args=(finding_id,)))
        # Add in more of the other extras
        context |= self.get_request_response(finding)
        context |= self.get_similar_findings(request, finding)
        context |= self.get_test_import_data(request, finding)
        context |= self.get_jira_data(finding)
        # Render the form
        return render(request, self.get_template(), context)


class EditFinding(View):
    def get_finding(self, finding_id: int):
        return get_object_or_404(Finding, id=finding_id)

    def get_request_response(self, finding: Finding):
        req_resp = None
        if burp_rr := BurpRawRequestResponse.objects.filter(finding=finding).first():
            req_resp = (burp_rr.get_request(), burp_rr.get_response())

        return req_resp

    def get_finding_form(self, request: HttpRequest, finding: Finding):
        # Get the burp request if available
        req_resp = self.get_request_response(finding)
        # Set up the args for the form
        args = [request.POST] if request.method == "POST" else []
        # Set the initial form args
        kwargs = {
            "instance": finding,
            "req_resp": req_resp,
            "can_edit_mitigated_data": finding_helper.can_edit_mitigated_data(request.user),
            "initial": {"vulnerability_ids": "\n".join(finding.vulnerability_ids)},
        }

        return FindingForm(*args, **kwargs)

    def get_jira_form(self, request: HttpRequest, finding: Finding, finding_form: FindingForm = None):
        # Determine if jira should be used
        if (jira_project := jira_services.get_project(finding)) is not None:
            # Determine if push all findings is enabled
            push_all_findings = jira_services.is_push_all_issues(finding)
            # Set up the args for the form
            args = [request.POST] if request.method == "POST" else []
            # Set the initial form args
            kwargs = {
                "push_all": push_all_findings,
                "prefix": "jiraform",
                "instance": finding,
                "jira_project": jira_project,
                "finding_form": finding_form,
            }

            return JIRAFindingForm(*args, **kwargs)
        return None

    def get_github_form(self, request: HttpRequest, finding: Finding):
        # Determine if github should be used
        if get_system_setting("enable_github"):
            # Ensure there is a github conf correctly configured for the product
            config_present = GITHUB_PKey.objects.filter(product=finding.test.engagement.product)
            if config_present := config_present.exclude(git_conf_id=None):
                # Set up the args for the form
                args = [request.POST] if request.method == "POST" else []
                # Set the initial form args
                kwargs = {
                    "enabled": finding.has_github_issue(),
                    "prefix": "githubform",
                }

                return GITHUBFindingForm(*args, **kwargs)
        return None

    def get_initial_context(self, request: HttpRequest, finding: Finding):
        # Get the finding form first since it is used in another place
        finding_form = self.get_finding_form(request, finding)
        return {
            "form": finding_form,
            "finding": finding,
            "jform": self.get_jira_form(request, finding, finding_form=finding_form),
            "gform": self.get_github_form(request, finding),
            "return_url": get_return_url(request),
            "product_tab": Product_Tab(
                finding.test.engagement.product, title="Edit Finding", tab="findings",
            ),
        }

    def validate_status_change(self, request: HttpRequest, finding: Finding, context: dict):
        # If the finding is already not active, skip this extra validation
        if not finding.active:
            return request
        # Validate the proper notes are added for mitigation
        if (not context["form"]["active"].value() or context["form"]["false_p"].value() or context["form"]["out_of_scope"].value()) and not context["form"]["duplicate"].value():
            note_type_activation = Note_Type.objects.filter(is_active=True).count()
            closing_disabled = 0
            if note_type_activation:
                closing_disabled = len(get_missing_mandatory_notetypes(finding))
            if closing_disabled != 0:
                error_inactive = ValidationError(
                    "Can not set a finding as inactive without adding all mandatory notes",
                    code="inactive_without_mandatory_notes",
                )
                error_false_p = ValidationError(
                    "Can not set a finding as false positive without adding all mandatory notes",
                    code="false_p_without_mandatory_notes",
                )
                error_out_of_scope = ValidationError(
                    "Can not set a finding as out of scope without adding all mandatory notes",
                    code="out_of_scope_without_mandatory_notes",
                )
                if context["form"]["active"].value() is False:
                    context["form"].add_error("active", error_inactive)
                if context["form"]["false_p"].value():
                    context["form"].add_error("false_p", error_false_p)
                if context["form"]["out_of_scope"].value():
                    context["form"].add_error("out_of_scope", error_out_of_scope)
                messages.add_message(
                    request,
                    messages.ERROR,
                    ("Can not set a finding as inactive, "
                        "false positive or out of scope without adding all mandatory notes"),
                    extra_tags="alert-danger",
                )

        return request

    def process_mitigated_data(self, request: HttpRequest, finding: Finding, context: dict):
        # If active is not checked and CAN_EDIT_MITIGATED_DATA,
        # mitigate the finding and the associated endpoints status
        if finding_helper.can_edit_mitigated_data(request.user) and ((
            context["form"]["active"].value() is False
            or context["form"]["false_p"].value()
            or context["form"]["out_of_scope"].value()
        ) and context["form"]["duplicate"].value() is False):
            now = timezone.now()
            finding.is_mitigated = True

            if locations_enabled():
                for ref in finding.locations.all():
                    ref.set_status(
                        FindingLocationStatus.Mitigated,
                        context["form"].cleaned_data.get("mitigated_by") or request.user,
                        context["form"].cleaned_data.get("mitigated") or now,
                    )
            else:
                # TODO: Delete this after the move to Locations
                endpoint_status = finding.status_finding.all()
                for status in endpoint_status:
                    status.mitigated_by = (
                        context["form"].cleaned_data.get("mitigated_by") or request.user
                    )
                    status.mitigated_time = (
                        context["form"].cleaned_data.get("mitigated") or now
                    )
                    status.mitigated = True
                    status.last_modified = timezone.now()
                    status.save()

    def process_false_positive_history(self, finding: Finding, *, old_false_p: bool = False):
        if get_system_setting("false_positive_history", False):
            # If the finding is being marked as a false positive we dont need to call the
            # fp history function because it will be called by the save function.
            # If finding was a false positive and is being reactivated: retroactively reactivates all equal findings.
            # old_false_p must be captured before form.save(commit=False) mutates the finding in place.
            if old_false_p and not finding.false_p and get_system_setting("retroactive_false_positive_history"):
                logger.debug("FALSE_POSITIVE_HISTORY: Reactivating existing findings based on: %s", finding)
                # QuerySet.update() bypasses Django signals, which is intentional here — it mirrors
                # the previous save_no_options() calls that also disabled all post-save processing.
                # match_finding_to_existing_findings returns a lazy QS with no .only() applied,
                # so any field can be added here without needing a corresponding .only() change in deduplication.py#_fetch_fp_candidates_for_batch.
                match_finding_to_existing_findings(
                    finding, product=finding.test.engagement.product,
                ).filter(false_p=True).update(
                    false_p=False,
                    active=finding.active,
                    verified=finding.verified,
                    out_of_scope=finding.out_of_scope,
                    is_mitigated=finding.is_mitigated,
                )

    def process_burp_request_response(self, finding: Finding, context: dict):
        if "request" in context["form"].cleaned_data or "response" in context["form"].cleaned_data:
            try:
                burp_rr, _ = BurpRawRequestResponse.objects.get_or_create(finding=finding)
            except BurpRawRequestResponse.MultipleObjectsReturned:
                burp_rr = BurpRawRequestResponse.objects.filter(finding=finding).first()
            burp_rr.burpRequestBase64 = base64.b64encode(
                context["form"].cleaned_data["request"].encode(),
            )
            burp_rr.burpResponseBase64 = base64.b64encode(
                context["form"].cleaned_data["response"].encode(),
            )
            burp_rr.clean()
            burp_rr.save()

    def process_finding_form(self, request: HttpRequest, finding: Finding, context: dict):
        if context["form"].is_valid():
            # process some of the easy stuff first
            # Capture false_p before form.save(commit=False) mutates the finding in place,
            # so process_false_positive_history can detect a false-positive → active transition.
            old_false_p = finding.false_p
            new_finding = context["form"].save(commit=False)
            new_finding.test = finding.test
            new_finding.numerical_severity = Finding.get_numerical_severity(new_finding.severity)
            new_finding.last_reviewed = timezone.now()
            new_finding.last_reviewed_by = request.user
            new_finding.tags = context["form"].cleaned_data["tags"]
            # Handle group related things
            if "group" in context["form"].cleaned_data:
                finding_group = context["form"].cleaned_data["group"]
                finding_helper.update_finding_group(new_finding, finding_group)
            # Handle risk exception related things
            if "risk_accepted" in context["form"].cleaned_data and context["form"]["risk_accepted"].value():
                if new_finding.test.engagement.product.enable_simple_risk_acceptance:
                    ra_helper.simple_risk_accept(request.user, new_finding, perform_save=False)
            elif new_finding.risk_accepted:
                ra_helper.risk_unaccept(request.user, new_finding, perform_save=False)
            # Save and add new locations; replace=True so deselected endpoints are removed
            associated_locations = finding_helper.add_locations(new_finding, context["form"], replace=True)
            # Remove unrelated endpoints
            if locations_enabled():
                for ref in new_finding.locations.all():
                    if ref.location not in associated_locations:
                        ref.location.disassociate_from_finding(new_finding)
            else:
                # TODO: Delete this after the move to Locations
                endpoint_status_list = Endpoint_Status.objects.filter(finding=new_finding)
                for endpoint_status in endpoint_status_list:
                    if endpoint_status.endpoint not in new_finding.endpoints.all():
                        endpoint_status.delete()
            # Handle some of the other steps
            self.process_mitigated_data(request, new_finding, context)
            self.process_false_positive_history(new_finding, old_false_p=old_false_p)
            self.process_burp_request_response(new_finding, context)
            # Save the vulnerability IDs
            finding_helper.save_vulnerability_ids(new_finding, context["form"].cleaned_data["vulnerability_ids"].split())
            finding_helper.save_cwes(new_finding)
            # Add a success message
            messages.add_message(
                request,
                messages.SUCCESS,
                _("Finding saved successfully."),
                extra_tags="alert-success",
            )

            return finding, request, True
        add_error_message_to_response("The form has errors, please correct them below.")
        add_field_errors_to_response(context["form"])

        return finding, request, False

    def process_jira_form(self, request: HttpRequest, finding: Finding, context: dict):
        # Capture case if the jira not being enabled
        if context["jform"] is None:
            return request, True, False

        if context["jform"] and context["jform"].is_valid():
            jira_message = None
            logger.debug("jform.jira_issue: %s", context["jform"].cleaned_data.get("jira_issue"))
            logger.debug(JFORM_PUSH_TO_JIRA_MESSAGE, context["jform"].cleaned_data.get("push_to_jira"))
            # can't use helper as when push_all_jira_issues is True, the checkbox gets disabled and is always false
            push_to_jira_checkbox = context["jform"].cleaned_data.get("push_to_jira")
            push_all_jira_issues = jira_services.is_push_all_issues(finding)
            push_to_jira = push_all_jira_issues or push_to_jira_checkbox or jira_services.is_keep_in_sync(finding)
            logger.debug("push_to_jira: %s", push_to_jira)
            logger.debug("push_all_jira_issues: %s", push_all_jira_issues)
            logger.debug("has_jira_group_issue: %s", finding.has_jira_group_issue)
            # if the jira issue key was changed, update database
            new_jira_issue_key = context["jform"].cleaned_data.get("jira_issue")
            # we only support linking / changing if there is no group issue
            if not finding.has_jira_group_issue:
                if finding.has_jira_issue:
                    """
                    everything in DD around JIRA integration is based on the internal id
                    of the issue in JIRA instead of on the public jira issue key.
                    I have no idea why, but it means we have to retrieve the issue from JIRA
                    to get the internal JIRA id. we can assume the issue exist,
                    which is already checked in the validation of the form
                    """
                    if not new_jira_issue_key:
                        jira_services.unlink_finding(request, finding)
                        jira_message = "Link to JIRA issue removed successfully."
                    elif new_jira_issue_key != finding.jira_issue.jira_key:
                        jira_services.unlink_finding(request, finding)
                        jira_services.link_finding(request, finding, new_jira_issue_key)
                        jira_message = "Changed JIRA link successfully."
                elif new_jira_issue_key:
                    jira_services.link_finding(request, finding, new_jira_issue_key)
                    jira_message = "Linked a JIRA issue successfully."
            # any existing finding should be updated
            # Determine if a message should be added
            if jira_message:
                messages.add_message(
                    request, messages.SUCCESS, jira_message, extra_tags="alert-success",
                )

            return request, True, push_to_jira
        add_field_errors_to_response(context["jform"])

        return request, False, False

    def process_github_form(self, request: HttpRequest, finding: Finding, context: dict, old_status: str):
        if "githubform-push_to_github" not in request.POST:
            return request, True

        if context["gform"].is_valid():
            if GITHUB_Issue.objects.filter(finding=finding).exists():
                update_external_issue(finding.id, old_status, "github")
            else:
                add_external_issue(finding.id, "github")

            return request, True
        add_field_errors_to_response(context["gform"])

        return request, False

    def process_forms(self, request: HttpRequest, finding: Finding, context: dict):
        form_success_list = []
        # Set vars for the completed forms
        old_status = finding.status()
        old_finding = copy.copy(finding)
        # Validate finding mitigation
        request = self.validate_status_change(request, finding, context)
        # Check the validity of the form overall
        new_finding, request, success = self.process_finding_form(request, finding, context)
        form_success_list.append(success)
        request, success, push_to_jira = self.process_jira_form(request, new_finding, context)
        form_success_list.append(success)
        request, success = self.process_github_form(request, new_finding, context, old_status)
        form_success_list.append(success)
        # Determine if all forms were successful
        all_forms_valid = all(form_success_list)
        # Check the validity of all the forms
        if all_forms_valid:
            # if we're removing the "duplicate" in the edit finding screen
            # do not relaunch deduplication, otherwise, it's never taken into account
            if old_finding.duplicate and not new_finding.duplicate:
                new_finding.duplicate_finding = None
                new_finding.save(push_to_jira=push_to_jira, dedupe_option=False)
            else:
                new_finding.save(push_to_jira=push_to_jira)
            # we only push the group after storing the finding to make sure
            # the updated data of the finding is pushed as part of the group
            if push_to_jira and finding.finding_group:
                jira_services.push(finding.finding_group)

        return request, all_forms_valid

    def get_template(self):
        return "dojo/edit_finding.html"

    def get(self, request: HttpRequest, finding_id: int):
        # Get the initial objects
        finding = self.get_finding(finding_id)
        # Make sure the user is authorized
        user_has_permission_or_403(request.user, finding, "edit")
        # Set up the initial context
        context = self.get_initial_context(request, finding)
        # Render the form
        return render(request, self.get_template(), context)

    def post(self, request: HttpRequest, finding_id: int):
        # Get the initial objects
        finding = self.get_finding(finding_id)
        # Make sure the user is authorized
        user_has_permission_or_403(request.user, finding, "edit")
        # Set up the initial context
        context = self.get_initial_context(request, finding)
        # Process the form
        request, success = self.process_forms(request, finding, context)
        # Handle the case of a successful form
        if success:
            return redirect_to_return_url_or_else(request, reverse("view_finding", args=(finding_id,)))
        # Render the form
        return render(request, self.get_template(), context)


class DeleteFinding(View):
    def get_finding(self, finding_id: int):
        return get_object_or_404(Finding, id=finding_id)

    def process_form(self, request: HttpRequest, finding: Finding, context: dict):
        if context["form"].is_valid():
            product = finding.test.engagement.product
            finding_helper.delete_finding_with_conflict_retry(
                finding, push_to_jira=context["form"].cleaned_data.get("push_to_jira"),
            )
            # Update the grade of the product async
            schedule_product_grade(product.id)
            # Add a message to the request that the finding was successfully deleted
            messages.add_message(
                request,
                messages.SUCCESS,
                _("Finding deleted successfully."),
                extra_tags="alert-success",
            )

            # Note: this notification has not be moved to "@receiver(post_delete, sender=Finding)" method as many other notifications
            # Because it could generate too much noise, we keep it here only for findings created by hand in WebUI
            # TODO: but same should be implemented for API endpoint

            # Send a notification that the finding had been deleted
            create_notification(
                event="finding_deleted",
                title=f"Deletion of {finding.title}",
                description=f'The finding "{finding.title}" was deleted by {request.user}',
                product=product,
                url=request.build_absolute_uri(reverse("all_findings")),
                recipients=[finding.test.engagement.lead],
                icon="exclamation-triangle",
            )
            # return the request
            return request, True

        # Add a failure message
        messages.add_message(
            request,
            messages.ERROR,
            _("Unable to delete finding, please try again."),
            extra_tags="alert-danger",
        )

        return request, False

    def post(self, request: HttpRequest, finding_id):
        # Get the initial objects
        finding = self.get_finding(finding_id)
        # Make sure the user is authorized
        user_has_permission_or_403(request.user, finding, "delete")
        # Get the finding form
        context = {
            "form": DeleteFindingForm(request.POST, instance=finding),
        }
        # Process the form
        request, success = self.process_form(request, finding, context)
        # Handle the case of a successful form
        if success:
            return redirect_to_return_url_or_else(request, reverse("view_test", args=(finding.test.id,)))
        raise PermissionDenied


def close_finding(request, fid):
    finding = get_object_or_404(Finding, id=fid)
    # in order to close a finding, we need to capture why it was closed
    # we can do this with a Note
    note_type_activation = Note_Type.objects.filter(is_active=True)
    missing_note_types = get_missing_mandatory_notetypes(finding) if len(note_type_activation) else note_type_activation
    form = CloseFindingForm(
        instance=finding,
        missing_note_types=missing_note_types,
        can_edit_mitigated_data=finding_helper.can_edit_mitigated_data(request.user),
    )
    if request.method == "POST":
        form = CloseFindingForm(
            request.POST,
            instance=finding,
            missing_note_types=missing_note_types,
            can_edit_mitigated_data=finding_helper.can_edit_mitigated_data(request.user),
        )

        if form.is_valid():
            messages.add_message(request, messages.SUCCESS, _("Note Saved."), extra_tags="alert-success")

            if len(missing_note_types) <= 1:
                finding_helper.close_finding(
                    finding=finding,
                    user=request.user,
                    is_mitigated=True,
                    mitigated=form.cleaned_data.get("mitigated"),
                    mitigated_by=form.cleaned_data.get("mitigated_by") or request.user,
                    false_p=form.cleaned_data.get("false_p", False),
                    out_of_scope=form.cleaned_data.get("out_of_scope", False),
                    duplicate=form.cleaned_data.get("duplicate", False),
                    note_entry=form.cleaned_data.get("entry"),
                    note_type=form.cleaned_data.get("note_type"),
                )

                messages.add_message(
                    request,
                    messages.SUCCESS,
                    _("Finding closed."),
                    extra_tags="alert-success",
                )

                # Notification sent by helper
                return HttpResponseRedirect(
                    reverse("view_test", args=(finding.test.id,)),
                )
            return HttpResponseRedirect(
                reverse("close_finding", args=(finding.id,)),
            )

    product_tab = Product_Tab(
        finding.test.engagement.product, title="Close", tab="findings",
    )

    return render(
        request,
        "dojo/close_finding.html",
        {
            "finding": finding,
            "product_tab": product_tab,
            "active_tab": "findings",
            "user": request.user,
            "form": form,
            "note_types": missing_note_types,
        },
    )


def verify_finding(request, fid):
    finding = get_object_or_404(Finding, id=fid)

    if finding.verified:
        messages.add_message(
            request,
            messages.INFO,
            _("Finding already verified."),
            extra_tags="alert-info",
        )
        return redirect_to_return_url_or_else(
            request,
            reverse("view_finding", args=(finding.id,)),
        )

    form = NoteForm(data=request.POST or None)
    form.fields["entry"].required = False
    form.fields["entry"].label = _("Comment (optional)")

    if request.method == "POST" and form.is_valid():
        entry = form.cleaned_data.get("entry", "")
        finding_helper.verify_finding(
            finding=finding,
            user=request.user,
            note_entry=entry,
        )

        messages.add_message(
            request,
            messages.SUCCESS,
            _("Finding verified."),
            extra_tags="alert-success",
        )

        return redirect_to_return_url_or_else(
            request,
            reverse("view_finding", args=(finding.id,)),
        )

    product_tab = Product_Tab(
        finding.test.engagement.product,
        title="Verify Finding",
        tab="findings",
    )

    return render(
        request,
        "dojo/verify_finding.html",
        {
            "finding": finding,
            "product_tab": product_tab,
            "user": request.user,
            "form": form,
            "active_tab": "findings",
        },
    )


def defect_finding_review(request, fid):
    finding = get_object_or_404(Finding, id=fid)
    # in order to close a finding, we need to capture why it was closed
    # we can do this with a Note
    if request.method == "POST":
        form = DefectFindingForm(request.POST)
        if form.is_valid():
            now = timezone.now()
            new_note = form.save(commit=False)
            new_note.author = request.user
            new_note.date = now
            new_note.save()
            finding.notes.add(new_note)
            finding.under_review = False
            defect_choice = form.cleaned_data["defect_choice"]

            if defect_choice == "Close Finding":
                finding.active = False
                finding.verified = True
                finding.mitigated = now
                finding.mitigated_by = request.user
                finding.is_mitigated = True
                finding.last_reviewed = finding.mitigated
                finding.last_reviewed_by = request.user
                finding.endpoints.clear()
            else:
                finding.active = True
                finding.verified = True
                finding.mitigated = None
                finding.mitigated_by = None
                finding.is_mitigated = False
                finding.last_reviewed = now
                finding.last_reviewed_by = request.user

            # Manage the jira status changes
            push_to_jira = False
            # Determine if the finding is in a group. if so, not push to jira
            finding_in_group = finding.has_finding_group
            # Check if there is a jira issue that needs to be updated
            jira_issue_exists = finding.has_jira_issue or (finding.finding_group and finding.finding_group.has_jira_issue)
            # Only push if the finding is not in a group
            if jira_issue_exists:
                # Determine if any automatic sync should occur
                jira_instance = jira_services.get_instance(finding)
                push_to_jira = jira_services.is_push_all_issues(finding) \
                    or (jira_instance and jira_instance.finding_jira_sync)
            # Add the closing note
            if push_to_jira and not finding_in_group:
                if defect_choice == "Close Finding":
                    new_note.entry += "\nJira issue set to resolved."
                else:
                    new_note.entry += "\nJira issue re-opened."
                jira_services.add_comment(finding, new_note, force_push=True)
            # Save the finding
            finding.save(push_to_jira=(push_to_jira and not finding_in_group))

            # we only push the group after saving the finding to make sure
            # the updated data of the finding is pushed as part of the group
            if push_to_jira and finding_in_group:
                jira_services.push(finding.finding_group)

            messages.add_message(
                request, messages.SUCCESS, _("Defect Reviewed"), extra_tags="alert-success",
            )
            return HttpResponseRedirect(reverse("view_test", args=(finding.test.id,)))

    else:
        form = DefectFindingForm()

    product_tab = Product_Tab(
        finding.test.engagement.product, title="Jira Status Review", tab="findings",
    )

    return render(
        request,
        "dojo/defect_finding_review.html",
        {
            "finding": finding,
            "product_tab": product_tab,
            "user": request.user,
            "form": form,
        },
    )


@require_POST
def reopen_finding(request, fid):
    finding = get_object_or_404(Finding, id=fid)
    finding.active = True
    finding.mitigated = None
    finding.mitigated_by = request.user
    finding.is_mitigated = False
    finding.last_reviewed = finding.mitigated
    finding.last_reviewed_by = request.user
    finding.under_review = False
    # Same reasoning as close_finding: an open review does not survive the
    # status change, so its requester/reviewers go with it. Reopening matters
    # more than closing here — the finding comes back active, so stale
    # reviewers would show up in reviewer-scoped queues as live work.
    finding.review_requested_by = None
    if locations_enabled():
        for ref in finding.locations.all():
            ref.set_status(FindingLocationStatus.Active, request.user, timezone.now())
    else:
        endpoint_status = finding.status_finding.all()
        for status in endpoint_status:
            status.mitigated_by = None
            status.mitigated_time = None
            status.mitigated = False
            status.last_modified = timezone.now()
            status.save()
    # Clear the risk acceptance, if present
    ra_helper.risk_unaccept(request.user, finding)
    finding.save(dedupe_option=False, push_to_jira=False)
    # After the save so a failed save doesn't leave the M2M already emptied.
    finding.reviewers.clear()
    if jira_services.is_push_all_issues(finding) or jira_services.is_keep_in_sync(finding):
        jira_services.push(finding)

    reopen_external_issue(finding.id, "re-opened by defectdojo", "github")

    messages.add_message(
        request, messages.SUCCESS, _("Finding Reopened."), extra_tags="alert-success",
    )

    # Note: this notification has not be moved to "@receiver(pre_save, sender=Finding)" method as many other notifications
    # Because it could generate too much noise, we keep it here only for findings created by hand in WebUI
    # TODO: but same should be implemented for API endpoint

    create_notification(
        event="finding_reopened",
        title=_("Reopening of %s") % finding.title,
        finding=finding,
        description=f'The finding "{finding.title}" was reopened by {request.user}',
        url=reverse("view_finding", args=(finding.id,)),
    )
    return HttpResponseRedirect(reverse("view_finding", args=(finding.id,)))


def copy_finding(request, fid):
    finding = get_object_or_404(Finding, id=fid)
    product = finding.test.engagement.product
    tests = get_authorized_tests("edit").filter(
        engagement=finding.test.engagement,
    )
    form = CopyFindingForm(tests=tests)

    if request.method == "POST":
        form = CopyFindingForm(request.POST, tests=tests)
        if form.is_valid():
            test = form.cleaned_data.get("test")
            product = finding.test.engagement.product
            finding_copy = finding.copy(test=test)
            schedule_product_grade(product.id)
            messages.add_message(
                request,
                messages.SUCCESS,
                _("Finding Copied successfully."),
                extra_tags="alert-success",
            )
            create_notification(
                event="finding_copied",  # TODO: - if 'copy' functionality will be supported by API as well, 'create_notification' needs to be migrated to place where it will be able to cover actions from both interfaces
                title=_("Copying of %s") % finding.title,
                description=f'The finding "{finding.title}" was copied by {request.user} to {test.title}',
                product=product,
                url=request.build_absolute_uri(
                    reverse("copy_finding", args=(finding_copy.id,)),
                ),
                recipients=[finding.test.engagement.lead],
                icon="exclamation-triangle",
            )
            return redirect_to_return_url_or_else(
                request, reverse("view_test", args=(test.id,)),
            )
        messages.add_message(
            request,
            messages.ERROR,
            _("Unable to copy finding, please try again."),
            extra_tags="alert-danger",
        )

    product_tab = Product_Tab(product, title="Copy Finding", tab="findings")
    return render(
        request,
        "dojo/copy_object.html",
        {
            "source": finding,
            "source_label": "Finding",
            "destination_label": "Test",
            "product_tab": product_tab,
            "form": form,
        },
    )


def remediation_date(request, fid):
    finding = get_object_or_404(Finding, id=fid)
    user = get_object_or_404(Dojo_User, id=request.user.id)

    if request.method == "POST":
        form = EditPlannedRemediationDateFindingForm(request.POST)

        if form.is_valid():
            finding.planned_remediation_date = request.POST.get(
                "planned_remediation_date", "",
            )
            finding.save()
            messages.add_message(
                request,
                messages.SUCCESS,
                _("Finding Planned Remediation Date saved."),
                extra_tags="alert-success",
            )
            return HttpResponseRedirect(reverse("view_finding", args=(finding.id,)))

    else:
        form = EditPlannedRemediationDateFindingForm(finding=finding)

    product_tab = Product_Tab(
        finding.test.engagement.product,
        title="Planned Remediation Date",
        tab="findings",
    )

    return render(
        request,
        "dojo/remediation_date.html",
        {"finding": finding, "product_tab": product_tab, "user": user, "form": form},
    )


@require_POST
def touch_finding(request, fid):
    finding = get_object_or_404(Finding, id=fid)
    finding.last_reviewed = timezone.now()
    finding.last_reviewed_by = request.user
    finding.save()
    return redirect_to_return_url_or_else(
        request, reverse("view_finding", args=(finding.id,)),
    )


@require_POST
def simple_risk_accept(request, fid):
    finding = get_object_or_404(Finding, id=fid)

    if not finding.test.engagement.product.enable_simple_risk_acceptance:
        raise PermissionDenied

    ra_helper.simple_risk_accept(request.user, finding)

    messages.add_message(
        request, messages.WARNING, _("Finding risk accepted."), extra_tags="alert-success",
    )

    return redirect_to_return_url_or_else(
        request, reverse("view_finding", args=(finding.id,)),
    )


@require_POST
def risk_unaccept(request, fid):
    finding = get_object_or_404(Finding, id=fid)
    ra_helper.risk_unaccept(request.user, finding)

    messages.add_message(
        request,
        messages.WARNING,
        _("Finding risk unaccepted."),
        extra_tags="alert-success",
    )

    return redirect_to_return_url_or_else(
        request, reverse("view_finding", args=(finding.id,)),
    )


def request_finding_review(request, fid):
    finding = get_object_or_404(Finding, id=fid)
    user = get_object_or_404(Dojo_User, id=request.user.id)
    form = ReviewFindingForm(finding=finding, user=user)
    # in order to review a finding, we need to capture why a review is needed
    # we can do this with a Note
    if request.method == "POST":
        if finding.under_review:
            messages.add_message(request, messages.ERROR, _("This finding is already under review."), extra_tags="alert-danger")
            return HttpResponseRedirect(reverse("view_finding", args=(finding.id,)))
        # Requesting a review on a closed or mitigated finding reopens it, so that needs edit access.
        if not finding.active or finding.is_mitigated:
            user_has_permission_or_403(request.user, finding, "edit")
        form = ReviewFindingForm(request.POST, finding=finding, user=user)

        if form.is_valid():
            now = timezone.now()
            new_note = Notes()
            # The note must stay public: the reviewers it is addressed to
            # cannot read a private note (author and superusers only).
            new_note.entry = "Review Request: " + form.cleaned_data["entry"]
            new_note.author = request.user
            new_note.date = now
            new_note.save()
            finding.notes.add(new_note)
            finding.active = True
            # Clearing verified is an edit of the finding: a user who may only view it still
            # requests the review, but leaves verified as it was.
            if user_has_permission(request.user, finding, "edit"):
                finding.verified = False
            finding.is_mitigated = False
            finding.under_review = True
            finding.review_requested_by = user
            finding.last_reviewed = now
            finding.last_reviewed_by = request.user

            reviewers = form.cleaned_data["reviewers"]
            finding.reviewers.set(reviewers)

            # Manage the jira status changes
            push_to_jira = False
            # Determine if the finding is in a group. if so, not push to jira
            finding_in_group = finding.has_finding_group
            # Check if there is a jira issue that needs to be updated
            jira_issue_exists = finding.has_jira_issue or (finding.finding_group and finding.finding_group.has_jira_issue)
            # Only push if the finding is not in a group
            if jira_issue_exists:
                # Determine if any automatic sync should occur
                jira_instance = jira_services.get_instance(finding)
                push_to_jira = jira_services.is_push_all_issues(finding) \
                    or (jira_instance and jira_instance.finding_jira_sync)
            # Add the closing note
            if push_to_jira and not finding_in_group:
                jira_services.add_comment(finding, new_note, force_push=True)
            # Save the finding
            finding.save(push_to_jira=(push_to_jira and not finding_in_group))

            # we only push the group after saving the finding to make sure
            # the updated data of the finding is pushed as part of the group
            if push_to_jira and finding_in_group:
                jira_services.push(finding.finding_group)

            reviewers = Dojo_User.objects.filter(id__in=form.cleaned_data["reviewers"])
            reviewers_string = ", ".join([f"{user} ({user.id})" for user in reviewers])
            reviewers_usernames = [user.username for user in reviewers]
            logger.debug("Asking %s for review", reviewers_string)

            create_notification(
                event="review_requested",  # TODO: - if 'review_requested' functionality will be supported by API as well, 'create_notification' needs to be migrated to place where it will be able to cover actions from both interfaces
                title=f"Finding review requested for Test created for {finding.test.engagement.product}: {finding.test.engagement.name}: {finding.test} - {finding.title}",
                requested_by=user,
                note=new_note,
                finding=finding,
                reviewers=reviewers,
                recipients=reviewers_usernames,
                description=f'User {user.get_full_name()}({user.id}) has requested that user(s) {reviewers_string} review the finding "{finding.title}" for accuracy:\n\n{new_note}',
                icon="check",
                url=reverse("view_finding", args=(finding.id,)),
            )

            messages.add_message(
                request,
                messages.SUCCESS,
                _("Finding marked for review and reviewers notified."),
                extra_tags="alert-success",
            )
            return HttpResponseRedirect(reverse("view_finding", args=(finding.id,)))

    product_tab = Product_Tab(
        finding.test.engagement.product, title="Review Finding", tab="findings",
    )

    return render(
        request,
        "dojo/review_finding.html",
        {"finding": finding, "product_tab": product_tab, "user": user, "form": form, "enable_table_filtering": get_system_setting("enable_ui_table_based_searching")},
    )


def clear_finding_review(request, fid):
    finding = get_object_or_404(Finding, id=fid)
    user = get_object_or_404(Dojo_User, id=request.user.id)
    # If the user wanting to clear the review is not the user who requested
    # the review or one of the users requested to provide the review, then
    # do not allow the user to clear the review.
    if user != finding.review_requested_by and user not in finding.reviewers.all():
        raise PermissionDenied

    # in order to clear a review for a finding, we need to capture why and how it was reviewed
    # we can do this with a Note
    if request.method == "POST":
        form = ClearFindingReviewForm(request.POST, instance=finding)

        if form.is_valid():
            now = timezone.now()
            new_note = Notes()
            new_note.entry = "Review Cleared: " + form.cleaned_data["entry"]
            new_note.author = request.user
            new_note.date = now
            new_note.save()

            finding = form.save(commit=False)

            if finding.is_mitigated:
                finding.mitigated = now
                finding.mitigated_by = request.user
            finding.under_review = False
            finding.last_reviewed = now
            finding.last_reviewed_by = request.user

            finding.reviewers.set([])
            finding.notes.add(new_note)

            # Manage the jira status changes
            push_to_jira = False
            # Determine if the finding is in a group. if so, not push to jira
            finding_in_group = finding.has_finding_group
            # Check if there is a jira issue that needs to be updated
            jira_issue_exists = finding.has_jira_issue or (finding.finding_group and finding.finding_group.has_jira_issue)
            # Only push if the finding is not in a group
            if jira_issue_exists:
                # Determine if any automatic sync should occur
                jira_instance = jira_services.get_instance(finding)
                push_to_jira = jira_services.is_push_all_issues(finding) \
                    or (jira_instance and jira_instance.finding_jira_sync)
            # Add the closing note
            if push_to_jira and not finding_in_group:
                jira_services.add_comment(finding, new_note, force_push=True)
            # Save the finding
            finding.save(push_to_jira=(push_to_jira and not finding_in_group))

            # we only push the group after saving the finding to make sure
            # the updated data of the finding is pushed as part of the group
            if push_to_jira and finding_in_group:
                jira_services.push(finding.finding_group)

            messages.add_message(
                request,
                messages.SUCCESS,
                _("Finding review has been updated successfully."),
                extra_tags="alert-success",
            )
            return HttpResponseRedirect(reverse("view_finding", args=(finding.id,)))

    else:
        form = ClearFindingReviewForm(instance=finding)

    product_tab = Product_Tab(
        finding.test.engagement.product, title="Clear Finding Review", tab="findings",
    )

    return render(
        request,
        "dojo/clear_finding_review.html",
        {"finding": finding, "product_tab": product_tab, "user": user, "form": form},
    )


@require_POST
def mktemplate(request, fid):
    finding = get_object_or_404(Finding, id=fid)
    user_has_permission_or_403(request.user, finding, "view")
    user_has_global_permission_or_403(request.user, "add")
    templates = Finding_Template.objects.filter(title=finding.title)
    if len(templates) > 0:
        messages.add_message(
            request,
            messages.ERROR,
            _("A finding template with that title already exists."),
            extra_tags="alert-danger",
        )
    else:
        template = Finding_Template(
            title=finding.title,
            cwe=finding.cwe,
            cvssv3=finding.cvssv3,
            cvssv3_score=finding.cvssv3_score,
            cvssv4=finding.cvssv4,
            cvssv4_score=finding.cvssv4_score,
            severity=finding.severity,
            description=finding.description,
            mitigation=finding.mitigation,
            impact=finding.impact,
            references=finding.references,
            numerical_severity=finding.numerical_severity,
            fix_available=finding.fix_available,
            fix_version=finding.fix_version,
            planned_remediation_version=finding.planned_remediation_version,
            effort_for_fixing=finding.effort_for_fixing,
            steps_to_reproduce=finding.steps_to_reproduce,
            severity_justification=finding.severity_justification,
            component_name=finding.component_name,
            component_version=finding.component_version,
            tags=finding.tags.all(),
        )
        template.save()
        template.tags = finding.tags.all()
        # Ensure template tags exist in Finding's tag model
        # (They should already exist since they come from a finding, but ensure for consistency)
        ensure_template_tags_in_finding_model(template)

        # Save vulnerability IDs using helper (handles both old and new format)
        finding_helper.save_vulnerability_ids_template(template, finding.vulnerability_ids)

        # Copy endpoints if they exist
        if finding.endpoints.exists():
            with Endpoint.allow_endpoint_init():  # TODO: Delete this after the move to Locations
                endpoint_urls = [str(ep) for ep in finding.endpoints.all()]
            finding_helper.save_endpoints_template(template, endpoint_urls)

        messages.add_message(
            request,
            messages.SUCCESS,
            mark_safe(
                'Finding template added successfully. You may edit it <a href="{}">here</a>.'.format(reverse("edit_template", args=(template.id,))),
            ),
            extra_tags="alert-success",
        )
    return HttpResponseRedirect(reverse("view_finding", args=(finding.id,)))


def find_template_to_apply(request, fid):
    # Templates may contain sensitive data from any product; require global permission
    # to match the authorization level of the /template list view
    user_has_global_permission_or_403(request.user, "edit")
    finding = get_object_or_404(Finding, id=fid)
    test = get_object_or_404(Test, id=finding.test.id)
    templates_by_cve = (
        Finding_Template.objects.annotate(
            cve_len=Length("cve"), order=models.Value(1, models.IntegerField()),
        )
        .filter(cve=finding.cve, cve_len__gt=0)
        .order_by("-last_used")
    )
    if templates_by_cve.count() == 0:
        templates_by_last_used = (
            Finding_Template.objects.all()
            .order_by("-last_used")
            .annotate(
                cve_len=Length("cve"), order=models.Value(2, models.IntegerField()),
            )
        )
        templates = templates_by_last_used
    else:
        templates_by_last_used = (
            Finding_Template.objects.all()
            .exclude(cve=finding.cve)
            .order_by("-last_used")
            .annotate(
                cve_len=Length("cve"), order=models.Value(2, models.IntegerField()),
            )
        )
        union_queryset = templates_by_last_used.union(templates_by_cve).order_by(
            "order", "-last_used",
        )
        # Convert union queryset to regular queryset to avoid issues with distinct() in filters
        # Get IDs from union queryset and create a new queryset filtered by those IDs
        template_ids = list(union_queryset.values_list("id", flat=True))
        templates = Finding_Template.objects.filter(id__in=template_ids).annotate(
            cve_len=Length("cve"),
            order=Case(
                *[When(id=template_id, then=models.Value(i + 1)) for i, template_id in enumerate(template_ids)],
                default=models.Value(len(template_ids) + 1),
                output_field=models.IntegerField(),
            ),
        ).order_by("order", "-last_used")

    templates = TemplateFindingFilter(request.GET, queryset=templates)
    paged_templates = get_page_items(request, templates.qs, 25)

    # just query all templates as this weird ordering above otherwise breaks Django ORM
    title_words = get_words_for_field(Finding_Template, "title")
    product_tab = Product_Tab(
        test.engagement.product, title="Apply Template to Finding", tab="findings",
    )
    return render(
        request,
        "dojo/templates.html",
        {
            "templates": paged_templates,
            "product_tab": product_tab,
            "filtered": templates,
            "title_words": title_words,
            "tid": test.id,
            "fid": fid,
            "add_from_template": False,
            "apply_template": True,
        },
    )


def choose_finding_template_options(request, tid, fid):
    finding = get_object_or_404(Finding, id=fid)
    user_has_permission_or_403(request.user, finding, "edit")
    user_has_global_permission_or_403(request.user, "edit")
    template = get_object_or_404(Finding_Template, id=tid)
    data = finding.__dict__.copy()
    # Remove tags and other non-serializable fields
    data.pop("tags", None)
    data.pop("_state", None)
    data.pop("_tags_tagulous", None)

    # Populate from template for fields that exist on template
    template_fields = ["cvssv3", "cvssv3_score", "cvssv4", "cvssv4_score",
                      "fix_available", "fix_version", "planned_remediation_version",
                      "effort_for_fixing", "steps_to_reproduce", "severity_justification",
                      "component_name", "component_version", "notes"]
    for field in template_fields:
        if hasattr(template, field):
            value = getattr(template, field)
            if value is not None:
                data[field] = value

    # Handle vulnerability_ids and endpoints (convert lists to strings)
    data["vulnerability_ids"] = "\n".join(finding.vulnerability_ids)
    if hasattr(template, "endpoints") and template.endpoints:
        endpoints_value = template.endpoints
        if isinstance(endpoints_value, list):
            data["endpoints"] = "\n".join(endpoints_value)
        else:
            data["endpoints"] = endpoints_value

    template_tag_names = [tag.name for tag in template.tags.all()]
    # Add tags as comma-separated string for TagField
    if template_tag_names:
        data["tags"] = ", ".join(template_tag_names)

    form = ApplyFindingTemplateForm(data=data, template=template)
    # Combine tags from both Finding_Template and Finding tag models
    # This ensures we don't lose tags that exist on templates but may have been removed from findings
    if "tags" in form.fields:
        finding_tag_model = Finding.tags.tag_model
        template_tag_model = Finding_Template.tags.tag_model

        # Get all tags from Finding_Template model
        template_tags = set(template_tag_model.objects.values_list("name", flat=True))
        # Get all tags from Finding model
        finding_tags = set(finding_tag_model.objects.values_list("name", flat=True))
        # Combine both sets to get all unique tag names
        all_tag_names = template_tags | finding_tags

        # Ensure all tags from both models exist in Finding's tag model (where they'll be applied)
        # Strictly speaking, creating tags here isn't necessary since TagField can create them on save,
        # but it's the safest option to avoid tags getting lost or not getting rendered properly.
        # This prevents tagulous from removing tags that only exist on templates and ensures
        # TagField can display them correctly during form rendering.
        # Store tag objects in a dict for reuse
        tag_objects = {}
        for tag_name in all_tag_names:
            tag, _ = finding_tag_model.objects.get_or_create(
                name=tag_name,
                defaults={"name": tag_name, "protected": False},
            )
            tag_objects[tag_name] = tag

        # Update autocomplete_tags to include tags from both models
        form.fields["tags"].autocomplete_tags = finding_tag_model.objects.all().order_by("name")

        # Set initial value using template tags (already created above)
        if template_tag_names:
            template_finding_tags = [tag_objects[tag_name] for tag_name in template_tag_names]
            form.fields["tags"].initial = template_finding_tags
    product_tab = Product_Tab(
        finding.test.engagement.product,
        title="Finding Template Options",
        tab="findings",
    )
    return render(
        request,
        "dojo/apply_finding_template.html",
        {
            "finding": finding,
            "product_tab": product_tab,
            "template": template,
            "form": form,
            "finding_tags": [tag.name for tag in finding.tags.all()],
        },
    )


def apply_template_to_finding(request, fid, tid):
    finding = get_object_or_404(Finding, id=fid)
    user_has_permission_or_403(request.user, finding, "edit")
    user_has_global_permission_or_403(request.user, "edit")
    template = get_object_or_404(Finding_Template, id=tid)

    if request.method == "POST":
        form = ApplyFindingTemplateForm(data=request.POST)

        if form.is_valid():
            template.last_used = timezone.now()
            template.save()

            # Apply basic fields (existing)
            finding.title = form.cleaned_data["title"]
            finding.cwe = form.cleaned_data["cwe"]
            finding.severity = form.cleaned_data["severity"]
            finding.description = form.cleaned_data["description"]
            finding.mitigation = form.cleaned_data["mitigation"]
            finding.impact = form.cleaned_data["impact"]
            finding.references = form.cleaned_data["references"]
            finding.tags = form.cleaned_data["tags"]

            # Copy template fields (using centralized helper)
            finding_helper.copy_template_fields_to_finding(
                finding=finding,
                template=template,
                form_data=form.cleaned_data,
                user=request.user,
                copy_vulnerability_ids=True,
                copy_endpoints=True,
                copy_notes=True,
            )

            # Update review fields
            finding.last_reviewed = timezone.now()
            finding.last_reviewed_by = request.user

            # Save finding (this will trigger CVSS score computation if vectors are set)
            finding.save()
        else:
            messages.add_message(
                request,
                messages.ERROR,
                _("There appears to be errors on the form, please correct below."),
                extra_tags="alert-danger",
            )
            product_tab = Product_Tab(
                finding.test.engagement.product,
                title="Apply Finding Template",
                tab="findings",
            )
            return render(
                request,
                "dojo/apply_finding_template.html",
                {
                    "finding": finding,
                    "product_tab": product_tab,
                    "template": template,
                    "form": form,
                },
            )

        return HttpResponseRedirect(reverse("view_finding", args=(finding.id,)))
    return HttpResponseRedirect(reverse("view_finding", args=(finding.id,)))


def templates(request):
    templates = Finding_Template.objects.all().order_by("cwe")
    templates = TemplateFindingFilter(request.GET, queryset=templates)
    paged_templates = get_page_items(request, templates.qs, 25)

    title_words = get_words_for_field(templates.qs, "title")

    add_breadcrumb(title="Template Listing", top_level=True, request=request)
    return render(
        request,
        "dojo/templates.html",
        {
            "templates": paged_templates,
            "filtered": templates,
            "title_words": title_words,
        },
    )


def export_templates_to_json(request):
    leads_as_json = serializers.serialize("json", Finding_Template.objects.all())
    return HttpResponse(leads_as_json, content_type="application/json")


def ensure_template_tags_in_finding_model(template):
    """
    Ensure all tags on a Finding_Template also exist in Finding's tag model.
    This prevents tags from being lost when tagulous cleans up unused tags and ensures
    tags can be properly applied when templates are used.
    """
    if not template or not template.pk:
        return

    finding_tag_model = Finding.tags.tag_model

    # Get all tag names from the template
    template_tag_names = [tag.name for tag in template.tags.all()]

    # Ensure each tag exists in Finding's tag model
    for tag_name in template_tag_names:
        finding_tag_model.objects.get_or_create(
            name=tag_name,
            defaults={"name": tag_name, "protected": False},
        )


def add_template(request):
    form = FindingTemplateForm()
    if request.method == "POST":
        form = FindingTemplateForm(request.POST)
        if form.is_valid():
            template = form.save(commit=False)
            template.numerical_severity = Finding.get_numerical_severity(
                template.severity,
            )
            # Save vulnerability IDs using helper
            finding_helper.save_vulnerability_ids_template(
                template, form.cleaned_data["vulnerability_ids"].split(),
            )
            # Save endpoints using helper
            if form.cleaned_data.get("endpoints"):
                endpoint_urls = [url.strip() for url in form.cleaned_data["endpoints"].split("\n") if url.strip()]
                finding_helper.save_endpoints_template(template, endpoint_urls)
            template.save()
            form.save_m2m()
            # Ensure template tags exist in Finding's tag model
            ensure_template_tags_in_finding_model(template)

            messages.add_message(
                request,
                messages.SUCCESS,
                _("Template created successfully."),
                extra_tags="alert-success",
            )
            return HttpResponseRedirect(reverse("templates"))
        messages.add_message(
            request,
            messages.ERROR,
            _("Template form has error, please revise and try again."),
            extra_tags="alert-danger",
        )
    add_breadcrumb(title="Add Template", top_level=False, request=request)
    return render(
        request, "dojo/add_template.html", {"form": form, "name": "Add Template"},
    )


def edit_template(request, tid):
    template = get_object_or_404(Finding_Template, id=tid)
    initial_data = {"vulnerability_ids": "\n".join(template.vulnerability_ids)}
    # Add endpoints to initial data if they exist
    if hasattr(template, "endpoints") and template.endpoints:
        endpoints_value = template.endpoints
        if isinstance(endpoints_value, list):
            initial_data["endpoints"] = "\n".join(endpoints_value)
        else:
            initial_data["endpoints"] = endpoints_value
    form = FindingTemplateForm(
        instance=template,
        initial=initial_data,
    )

    if request.method == "POST":
        form = FindingTemplateForm(request.POST, instance=template)
        if form.is_valid():
            template = form.save(commit=False)
            template.numerical_severity = Finding.get_numerical_severity(
                template.severity,
            )
            # Save vulnerability IDs using helper
            finding_helper.save_vulnerability_ids_template(
                template, form.cleaned_data["vulnerability_ids"].split(),
            )
            # Save endpoints using helper
            if form.cleaned_data.get("endpoints"):
                endpoint_urls = [url.strip() for url in form.cleaned_data["endpoints"].split("\n") if url.strip()]
                finding_helper.save_endpoints_template(template, endpoint_urls)
            template.save()
            form.save_m2m()
            # Ensure template tags exist in Finding's tag model
            ensure_template_tags_in_finding_model(template)

            messages.add_message(
                request,
                messages.SUCCESS,
                _("Template updated successfully."),
                extra_tags="alert-success",
            )
            return HttpResponseRedirect(reverse("templates"))
        messages.add_message(
            request,
            messages.ERROR,
            _("Template form has error, please revise and try again."),
            extra_tags="alert-danger",
        )

    add_breadcrumb(title="Edit Template", top_level=False, request=request)
    return render(
        request,
        "dojo/add_template.html",
        {
            "form": form,
            "name": "Edit Template",
            "template": template,
        },
    )


def delete_template(request, tid):
    template = get_object_or_404(Finding_Template, id=tid)
    if request.method == "POST":
        form = DeleteFindingTemplateForm(request.POST, instance=template)
        if form.is_valid():
            template.delete()
            messages.add_message(
                request,
                messages.SUCCESS,
                _("Finding Template deleted successfully."),
                extra_tags="alert-success",
            )
            return HttpResponseRedirect(reverse("templates"))
        messages.add_message(
            request,
            messages.ERROR,
            _("Unable to delete Template, please revise and try again."),
            extra_tags="alert-danger",
        )
        return None
    raise PermissionDenied


def download_finding_pic(request, token):
    class Thumbnail(ImageSpec):
        processors = [ResizeToFill(100, 100)]
        format = "JPEG"
        options = {"quality": 70}

    class Small(ImageSpec):
        processors = [ResizeToFill(640, 480)]
        format = "JPEG"
        options = {"quality": 100}

    class Medium(ImageSpec):
        processors = [ResizeToFill(800, 600)]
        format = "JPEG"
        options = {"quality": 100}

    class Large(ImageSpec):
        processors = [ResizeToFill(1024, 768)]
        format = "JPEG"
        options = {"quality": 100}

    class Original(ImageSpec):
        format = "JPEG"
        options = {"quality": 100}

    mimetypes.init()

    size_map = {
        "thumbnail": Thumbnail,
        "small": Small,
        "medium": Medium,
        "large": Large,
        "original": Original,
    }

    try:
        access_token = FileAccessToken.objects.get(token=token)
        if access_token.size not in list(size_map.keys()):
            raise Http404
        size = access_token.size
        access_token.delete()
        if access_token.user_id != request.user.id:
            raise PermissionDenied
    except Exception:
        raise PermissionDenied

    file_upload = access_token.file
    owners = [*file_upload.engagement_set.all(), *file_upload.test_set.all(), *file_upload.finding_set.all()]
    if not owners:
        raise PermissionDenied
    for obj in owners:
        user_has_permission_or_403(request.user, obj, "view")

    with Path(access_token.file.file.file.name).open("rb") as file:
        file_name = file.name
        image = size_map[size](source=file).generate()
        response = StreamingHttpResponse(FileIterWrapper(image))
        response["Content-Disposition"] = "inline"
        mimetype, _encoding = mimetypes.guess_type(file_name)
        response["Content-Type"] = mimetype or "application/octet-stream"
        return response


def merge_finding_product(request, pid):
    product = get_object_or_404(Product, pk=pid)
    finding_to_update = request.GET.getlist("finding_to_update")
    findings = None

    if (
        request.GET.get("merge_findings") or request.method == "POST"
    ) and finding_to_update:
        finding = Finding.objects.get(
            id=finding_to_update[0], test__engagement__product=product,
        )
        findings = Finding.objects.filter(
            id__in=finding_to_update, test__engagement__product=product,
        )
        form = MergeFindings(
            finding=finding,
            findings=findings,
            initial={"finding_to_merge_into": finding_to_update[0]},
        )

        if request.method == "POST":
            form = MergeFindings(request.POST, finding=finding, findings=findings)
            if form.is_valid():
                finding_to_merge_into = form.cleaned_data["finding_to_merge_into"]
                findings_to_merge = form.cleaned_data["findings_to_merge"]
                if form.cleaned_data["finding_action"] == "delete":
                    for finding_to_remove in findings_to_merge:
                        user_has_permission_or_403(
                            request.user, finding_to_remove, "delete",
                        )
                finding_descriptions = ""
                finding_references = ""
                notes_entry = ""
                static = False
                dynamic = False

                if finding_to_merge_into not in findings_to_merge:
                    for finding in findings_to_merge.exclude(
                        pk=finding_to_merge_into.pk,
                    ):
                        notes_entry = f"{notes_entry}\n- {finding.title} ({finding.id}),"
                        if finding.static_finding:
                            static = finding.static_finding

                        if finding.dynamic_finding:
                            dynamic = finding.dynamic_finding

                        if form.cleaned_data["append_description"]:
                            finding_descriptions = f"{finding_descriptions}\n{finding.description}"
                            # Workaround until file path is one to many
                            if finding.file_path:
                                finding_descriptions = f"{finding_descriptions}\n**File Path:** {finding.file_path}\n"

                        # If checked merge the Reference
                        if (
                            form.cleaned_data["append_reference"]
                            and finding.references is not None
                        ):
                            finding_references = f"{finding_references}\n{finding.references}"

                        # if checked merge the endpoints and locations
                        if form.cleaned_data["add_endpoints"]:
                            with Endpoint.allow_endpoint_init():  # TODO: Delete this after the move to Locations
                                finding_to_merge_into.endpoints.add(
                                    *finding.endpoints.all(),
                                )
                            if locations_enabled():
                                copy_location_references(finding, finding_to_merge_into)

                        # if checked merge the tags
                        if form.cleaned_data["tag_finding"]:
                            for tag in finding.tags.all():
                                finding_to_merge_into.tags.add(tag)

                        # if checked re-assign the burp requests to the merged finding
                        if form.cleaned_data["dynamic_raw"]:
                            BurpRawRequestResponse.objects.filter(
                                finding=finding,
                            ).update(finding=finding_to_merge_into)

                        # Add merge finding information to the note if set to inactive
                        if form.cleaned_data["finding_action"] == "inactive":
                            single_finding_notes_entry = ("Finding has been set to inactive "
                                                          f"and merged with the finding: {finding_to_merge_into.title}.")
                            note = Notes(
                                entry=single_finding_notes_entry, author=request.user,
                            )
                            note.save()
                            finding.notes.add(note)

                            # If the merged finding should be tagged as merged-into
                            if form.cleaned_data["mark_tag_finding"]:
                                finding.tags.add("merged-inactive")

                    # Update the finding to merge into
                    if finding_descriptions:
                        finding_to_merge_into.description = f"{finding_to_merge_into.description}\n\n{finding_descriptions}"

                    if finding_to_merge_into.static_finding:
                        static = finding.static_finding

                    if finding_to_merge_into.dynamic_finding:
                        dynamic = finding.dynamic_finding

                    if finding_references:
                        finding_to_merge_into.references = f"{finding_to_merge_into.references}\n{finding_references}"

                    finding_to_merge_into.static_finding = static
                    finding_to_merge_into.dynamic_finding = dynamic

                    # Update the timestamp
                    finding_to_merge_into.last_reviewed = timezone.now()
                    finding_to_merge_into.last_reviewed_by = request.user

                    # Save the data to the merged finding
                    finding_to_merge_into.save()

                    # If the finding merged into should be tagged as merged
                    if form.cleaned_data["mark_tag_finding"]:
                        finding_to_merge_into.tags.add("merged")

                    finding_action = ""
                    # Take action on the findings
                    if form.cleaned_data["finding_action"] == "inactive":
                        finding_action = "inactivated"
                        findings_to_merge.exclude(pk=finding_to_merge_into.pk).update(
                            active=False,
                            last_reviewed=timezone.now(),
                            last_reviewed_by=request.user,
                        )
                    elif form.cleaned_data["finding_action"] == "delete":
                        finding_action = "deleted"
                        # Detach the target first, or the cluster cascade delete can remove it.
                        Finding.objects.filter(
                            pk=finding_to_merge_into.pk, duplicate_finding__in=findings_to_merge,
                        ).update(duplicate=False, duplicate_finding=None)
                        for finding_to_delete in findings_to_merge:
                            finding_helper.delete_finding_with_conflict_retry(finding_to_delete, push_to_jira=None)

                    notes_entry = ("Finding consists of merged findings from the following "
                                   f"findings which have been {finding_action}: {notes_entry[:-1]}")
                    note = Notes(entry=notes_entry, author=request.user)
                    note.save()
                    finding_to_merge_into.notes.add(note)

                    messages.add_message(
                        request,
                        messages.SUCCESS,
                        _("Findings merged"),
                        extra_tags="alert-success",
                    )
                    return HttpResponseRedirect(
                        reverse("edit_finding", args=(finding_to_merge_into.id,)),
                    )
                messages.add_message(
                    request,
                    messages.ERROR,
                    _("Unable to merge findings. Findings to merge contained in finding to merge into."),
                    extra_tags="alert-danger",
                )
            else:
                messages.add_message(
                    request,
                    messages.ERROR,
                    _("Unable to merge findings. Required fields were not selected."),
                    extra_tags="alert-danger",
                )

    product_tab = Product_Tab(
        finding.test.engagement.product, title="Merge Findings", tab="findings",
    )
    custom_breadcrumb = {
        "Open Findings": reverse(
            "product_open_findings", args=(finding.test.engagement.product.id,),
        )
        + "?test__engagement__product="
        + str(finding.test.engagement.product.id),
    }

    return render(
        request,
        "dojo/merge_findings.html",
        {
            "form": form,
            "name": "Merge Findings",
            "finding": finding,
            "product_tab": product_tab,
            "title": product_tab.title,
            "custom_breadcrumb": custom_breadcrumb,
        },
    )

# bulk update and delete are combined, so we can't have the nice user_is_authorized decorator


def _bulk_delete_findings(request, pid, form, finding_to_update, finds, total_find_count):
    """Helper function to handle bulk deletion of findings."""
    if form.is_valid() and finding_to_update:
        if pid is not None:
            product = get_object_or_404(Product, id=pid)
            user_has_permission_or_403(
                request.user, product, "delete",
            )

        finds = get_authorized_findings_for_queryset(
            "delete", finds,
        ).distinct()

        skipped_find_count = total_find_count - finds.count()
        deleted_find_count = finds.count()

        push_to_jira = form.cleaned_data.get("push_to_jira")
        for find in finds:
            find.delete(push_to_jira=push_to_jira)

        if skipped_find_count > 0:
            add_error_message_to_response(
                f"Skipped deletion of {skipped_find_count} findings because you are not authorized.",
            )

        if deleted_find_count > 0:
            messages.add_message(
                request,
                messages.SUCCESS,
                f"Bulk delete of {deleted_find_count} findings was successful.",
                extra_tags="alert-success",
            )


def _bulk_update_finding_status_and_severity(finds, form, request, system_settings, prods, now):
    """Helper function to handle status and severity updates for findings."""
    skipped_duplicate_count = 0
    actually_updated_count = 0

    if form.cleaned_data["severity"] or form.cleaned_data["status"]:
        # Accumulate findings for batched FP-history processing after the per-finding loop
        fp_findings = []            # findings being marked as FP
        reactivation_findings = []  # findings being un-FP'd (retroactive reactivation)

        for find in finds:
            old_find = copy.deepcopy(find)

            if form.cleaned_data["severity"]:
                find.severity = form.cleaned_data["severity"]
                find.numerical_severity = Finding.get_numerical_severity(
                    form.cleaned_data["severity"],
                )
                find.last_reviewed = now
                find.last_reviewed_by = request.user

            if form.cleaned_data["status"]:
                # logger.debug('setting status from bulk edit form: %s', form)
                # Check if finding is duplicate and user wants to set active/verified
                if find.duplicate and (form.cleaned_data["active"] or form.cleaned_data["verified"]):
                    # Skip active/verified but allow other status changes
                    skipped_duplicate_count += 1
                    # Set other fields but not active/verified
                    find.false_p = form.cleaned_data["false_p"]
                    find.out_of_scope = form.cleaned_data["out_of_scope"]
                    find.is_mitigated = form.cleaned_data["is_mitigated"]
                    find.under_review = form.cleaned_data["under_review"]
                else:
                    # Apply all status changes normally
                    find.active = form.cleaned_data["active"]
                    find.verified = form.cleaned_data["verified"]
                    find.false_p = form.cleaned_data["false_p"]
                    find.out_of_scope = form.cleaned_data["out_of_scope"]
                    find.is_mitigated = form.cleaned_data["is_mitigated"]
                    find.under_review = form.cleaned_data["under_review"]
                find.last_reviewed = timezone.now()
                find.last_reviewed_by = request.user

            # use super to avoid all custom logic in our overriden save method
            # it will trigger the pre_save signal
            find.save_no_options()
            actually_updated_count += 1

            if system_settings.false_positive_history:
                if find.false_p:
                    fp_findings.append(find)
                elif old_find.false_p and not find.false_p:
                    reactivation_findings.append(find)

        # --- Batch FP history: one DB query per (product, algorithm) group instead of one per finding ---
        if system_settings.false_positive_history and fp_findings:
            groups: dict = defaultdict(list)
            for find in fp_findings:
                groups[find.test.engagement.product_id, find.test.deduplication_algorithm].append(find)
            for group_findings in groups.values():
                do_false_positive_history_batch(group_findings)

        # --- Batch retroactive reactivation ---
        if (
            system_settings.false_positive_history
            and system_settings.retroactive_false_positive_history
            and reactivation_findings
        ):
            all_fp_ids_to_reactivate: set = set()
            groups = defaultdict(list)
            for find in reactivation_findings:
                groups[find.test.engagement.product_id, find.test.deduplication_algorithm].append(find)
            for (_, dedup_alg), group_findings in groups.items():
                product = group_findings[0].test.engagement.product
                candidates = _fetch_fp_candidates_for_batch(group_findings, product, dedup_alg)
                for find in group_findings:
                    if dedup_alg == "unique_id_from_tool_or_hash_code":
                        by_uid, by_hash = candidates
                        uid_matches = by_uid.get(find.unique_id_from_tool, []) if find.unique_id_from_tool else []
                        hash_matches = by_hash.get(find.hash_code, []) if find.hash_code else []
                        seen: dict = {}
                        for ef in uid_matches + hash_matches:
                            seen.setdefault(ef.id, ef)
                        existing = list(seen.values())
                    elif dedup_alg == "hash_code":
                        existing = candidates.get(find.hash_code, []) if find.hash_code else []
                    elif dedup_alg == "unique_id_from_tool":
                        existing = candidates.get(find.unique_id_from_tool, []) if find.unique_id_from_tool else []
                    elif dedup_alg == "legacy":
                        lookup_key = (find.title.lower(), find.severity) if find.title else None
                        existing = candidates.get(lookup_key, []) if lookup_key else []
                    else:
                        existing = []
                    for ef in existing:
                        if ef.false_p:
                            all_fp_ids_to_reactivate.add(ef.id)

            if all_fp_ids_to_reactivate:
                logger.debug(
                    "FALSE_POSITIVE_HISTORY: Reactivating %i finding(s): %s",
                    len(all_fp_ids_to_reactivate),
                    sorted(all_fp_ids_to_reactivate),
                )
                # All reactivation findings received the same form values, so a single bulk update covers all.
                # QuerySet.update() bypasses Django signals, which is intentional here — it mirrors
                # the previous save_no_options() calls that also disabled all post-save processing.
                Finding.objects.filter(id__in=all_fp_ids_to_reactivate).update(
                    false_p=False,
                    active=form.cleaned_data["active"],
                    verified=form.cleaned_data["verified"],
                    out_of_scope=form.cleaned_data["out_of_scope"],
                    is_mitigated=form.cleaned_data["is_mitigated"],
                )

        for prod in prods:
            calculate_grade(prod.id)

    if skipped_duplicate_count > 0:
        messages.add_message(
            request,
            messages.WARNING,
            f"Skipped status update of {skipped_duplicate_count} duplicate findings. Duplicate findings cannot be active or verified.",
            extra_tags="alert-warning",
        )

    return skipped_duplicate_count, actually_updated_count


def _bulk_update_simple_fields(finds, form):
    """Helper function to handle simple field updates (date, planned_remediation_date, etc.)."""
    if form.cleaned_data["date"]:
        for finding in finds:
            finding.date = form.cleaned_data["date"]
            finding.save_no_options()

    if form.cleaned_data["planned_remediation_date"]:
        for finding in finds:
            finding.planned_remediation_date = form.cleaned_data[
                "planned_remediation_date"
            ]
            finding.save_no_options()

    if form.cleaned_data["planned_remediation_version"]:
        for finding in finds:
            finding.planned_remediation_version = form.cleaned_data[
                "planned_remediation_version"
            ]
            finding.save_no_options()


def _bulk_update_risk_acceptance(finds, form, request, prods):
    """Helper function to handle risk acceptance updates."""
    skipped_risk_accept_count = 0

    if form.cleaned_data["risk_acceptance"]:
        for finding in finds:
            if form.cleaned_data["risk_accept"]:
                if (
                    not finding.test.engagement.product.enable_simple_risk_acceptance
                ):
                    skipped_risk_accept_count += 1
                else:
                    ra_helper.simple_risk_accept(request.user, finding)
            elif form.cleaned_data["risk_unaccept"]:
                ra_helper.risk_unaccept(request.user, finding)

        for prod in prods:
            calculate_grade(prod.id)

    if skipped_risk_accept_count > 0:
        messages.add_message(
            request,
            messages.WARNING,
            (f"Skipped simple risk acceptance of {skipped_risk_accept_count} findings, "
             "simple risk acceptance is disabled on the related products"),
            extra_tags="alert-warning",
        )

    return skipped_risk_accept_count


def _bulk_update_finding_groups(finds, form):
    """Helper function to handle finding group operations."""
    return_url = None

    if form.cleaned_data["finding_group_create"]:
        logger.debug("finding_group_create checked!")
        finding_group_name = form.cleaned_data["finding_group_create_name"]
        logger.debug("finding_group_create_name: %s", finding_group_name)
        finding_group, added, skipped = finding_helper.create_finding_group(
            finds, finding_group_name,
        )

        if added:
            add_success_message_to_response(
                f"Created finding group with {added} findings",
            )
            return_url = reverse(
                "view_finding_group", args=(finding_group.id,),
            )

        if skipped:
            add_success_message_to_response(
                f"Skipped {skipped} findings in group creation, findings are already part of "
                "another group or do not belong to the group's test",
            )

        # refresh findings from db
        finds = finds.all()

    if form.cleaned_data["finding_group_add"]:
        logger.debug("finding_group_add checked!")
        fgid = form.cleaned_data["add_to_finding_group_id"]
        # Scope the target group to the ones the user may edit, the same way the
        # submitted findings are scoped above. Without this a caller could pass a
        # group id from a product they have no access to.
        finding_group = get_object_or_404(
            get_authorized_finding_groups("edit"), id=fgid,
        )
        finding_group, added, skipped = finding_helper.add_to_finding_group(
            finding_group, finds,
        )

        if added:
            add_success_message_to_response(
                f"Added {added} findings to finding group {finding_group.name}",
            )
            return_url = reverse(
                "view_finding_group", args=(finding_group.id,),
            )

        if skipped:
            add_success_message_to_response(
                f"Skipped {skipped} findings when adding to finding group {finding_group.name}, "
                "findings are already part of another group or do not belong to the "
                "group's test",
            )

        # refresh findings from db
        finds = finds.all()

    if form.cleaned_data["finding_group_remove"]:
        logger.debug("finding_group_remove checked!")
        (
            finding_groups,
            removed,
            skipped,
        ) = finding_helper.remove_from_finding_group(finds)

        if removed:
            add_success_message_to_response(
                "Removed {} findings from finding groups {}".format(
                    removed,
                    ",".join(
                        [
                            finding_group.name
                            for finding_group in finding_groups
                        ],
                    ),
                ),
            )

        if skipped:
            add_success_message_to_response(
                f"Skipped {skipped} findings when removing from any finding group, findings not part of any group",
            )

        # refresh findings from db
        finds = finds.all()

    if form.cleaned_data["finding_group_by"]:
        logger.debug("finding_group_by checked!")
        logger.debug(form.cleaned_data)
        finding_group_by_option = form.cleaned_data[
            "finding_group_by_option"
        ]
        logger.debug("finding_group_by_option: %s", finding_group_by_option)

        (
            finding_groups,
            grouped,
            skipped,
            groups_created,
        ) = finding_helper.group_findings_by(finds, finding_group_by_option)

        if grouped:
            add_success_message_to_response(
                f"Grouped {grouped} findings into {len(finding_groups)} ({groups_created} newly created) finding groups",
            )

        if skipped:
            add_success_message_to_response(
                f"Skipped {skipped} findings when grouping by {finding_group_by_option} as these findings "
                "were already in an existing group",
            )

        # refresh findings from db
        finds = finds.all()

    return return_url, finds


def _bulk_unlink_from_jira(request, finds):
    """
    Remove the DefectDojo link to the Jira issue of each finding, and of each finding group a selected finding belongs to.

    The issues themselves are left untouched in Jira. Runs before _bulk_push_to_jira, so combining
    unlink with push creates new issues in the Jira project currently configured for the product.
    """
    if not finds.exists():
        # every selected finding was skipped for permission, which is already reported
        return finds

    finding_groups = {finding.finding_group for finding in finds if finding.has_jira_group_issue}
    for group in finding_groups:
        jira_services.unlink(request, group)

    unlinked_count = 0
    for finding in finds:
        if finding.has_jira_issue:
            jira_services.unlink_finding(request, finding)
            unlinked_count += 1

    if finding_groups:
        noun = "finding group" if len(finding_groups) == 1 else "finding groups"
        add_success_message_to_response(f"{len(finding_groups)} {noun} unlinked from JIRA successfully")
    if unlinked_count > 0:
        noun = "finding" if unlinked_count == 1 else "findings"
        add_success_message_to_response(f"{unlinked_count} {noun} unlinked from JIRA successfully")
    if not finding_groups and unlinked_count == 0:
        add_error_message_to_response("None of the selected findings are linked to a JIRA issue")

    # refresh from db so the push below does not see the deleted links
    return finds.all()


def _bulk_push_to_jira(finds, form, note):
    """Helper function to handle JIRA push operations."""
    error_counts = defaultdict(lambda: 0)
    success_count = 0
    finding_groups = set(  # noqa: C401
        finding.finding_group
        for finding in finds
        if finding.has_finding_group
        and (
            jira_services.is_push_all_issues(finding)
            or jira_services.is_keep_in_sync(finding)
            or form.cleaned_data.get("push_to_jira")
        )
    )
    logger.debug("finding_groups: %s", finding_groups)
    for group in finding_groups:
        if (
            form.cleaned_data.get("push_to_jira")
            or jira_services.is_push_all_issues(group)
            or jira_services.is_keep_in_sync(group)
        ):
            (
                can_be_pushed_to_jira,
                error_message,
                _error_code,
            ) = jira_services.can_be_pushed(group)
            if not can_be_pushed_to_jira:
                error_counts[error_message] += 1
                jira_services.log_cannot_be_pushed_reason(error_message, group)
            else:
                logger.debug(
                    "pushing to jira from finding.finding_bulk_update_all()",
                )
                jira_services.push(group)
                success_count += 1

    for error_message, error_count in error_counts.items():
        add_error_message_to_response(f"{error_count} finding groups could not be pushed to JIRA: {error_message}")

    if success_count > 0:
        add_success_message_to_response(f"{success_count} finding groups pushed to JIRA successfully")

    # refresh from db
    finds = finds.all()

    error_counts = defaultdict(lambda: 0)
    success_count = 0
    for finding in finds:
        # Because we never call finding.save() in a bulk update, we need to actually
        # push the JIRA stuff here, rather than in finding.save()
        # can't use helper as when push_all_jira_issues is True,
        # the checkbox gets disabled and is always false
        # push_to_jira = jira_services.is_push_to_jira(new_finding,
        # form.cleaned_data.get('push_to_jira'))
        if (
            form.cleaned_data.get("push_to_jira")
            or jira_services.is_push_all_issues(finding)
            or jira_services.is_keep_in_sync(finding)
        ) and not finding.has_finding_group:
            (
                can_be_pushed_to_jira,
                error_message,
                _error_code,
            ) = jira_services.can_be_pushed(finding)
            if finding.has_jira_group_issue and not finding.has_jira_issue:
                error_message = (
                    "finding already pushed as part of Finding Group"
                )
                error_counts[error_message] += 1
                jira_services.log_cannot_be_pushed_reason(error_message, finding)
            elif not can_be_pushed_to_jira:
                error_counts[error_message] += 1
                jira_services.log_cannot_be_pushed_reason(error_message, finding)
            else:
                logger.debug(
                    "pushing to jira from finding.finding_bulk_update_all()",
                )
                jira_services.push(finding)
                if note is not None and isinstance(note, Notes):
                    jira_services.add_comment(finding, note)
                success_count += 1

    for error_message, error_count in error_counts.items():
        add_error_message_to_response(f"{error_count} findings could not be pushed to JIRA: {error_message}")

    if success_count > 0:
        add_success_message_to_response(f"{success_count} findings pushed to JIRA successfully")


def finding_bulk_update_all(request, pid=None):
    system_settings = System_Settings.objects.get()

    logger.debug("bulk 10")
    form = FindingBulkUpdateForm(request.POST)
    now = timezone.now()
    return_url = None

    if request.method == "POST":
        logger.debug("bulk 20")

        finding_to_update = request.POST.getlist("finding_to_update")
        # Add pghistory context for audit trail (adds to existing middleware context)
        pghistory.context(
            source="bulk_edit",
            finding_count=len(finding_to_update),
        )
        finds = Finding.objects.filter(id__in=finding_to_update).order_by("id")
        total_find_count = finds.count()
        if request.POST.get("delete_bulk_findings"):
            _bulk_delete_findings(request, pid, form, finding_to_update, finds, total_find_count)
        elif form.is_valid() and finding_to_update:
            if pid is not None:
                product = get_object_or_404(Product, id=pid)
                user_has_permission_or_403(
                    request.user, product, "edit",
                )

            # make sure users are not editing stuff they are not authorized for
            finds = get_authorized_findings_for_queryset(
                "edit", finds,
            ).distinct()
            prods = {find.test.engagement.product for find in finds}

            skipped_find_count = total_find_count - finds.count()
            updated_find_count = finds.count()

            if skipped_find_count > 0:
                add_error_message_to_response(
                    f"Skipped update of {skipped_find_count} findings because you are not authorized.",
                )

            finds = prefetch_for_findings(finds)
            note = None
            actually_updated_count = 0

            _skipped_duplicate_count, actually_updated_count = _bulk_update_finding_status_and_severity(
                finds, form, request, system_settings, prods, now,
            )

            _bulk_update_simple_fields(finds, form)

            _skipped_risk_accept_count = _bulk_update_risk_acceptance(
                finds, form, request, prods,
            )

            group_return_url, finds = _bulk_update_finding_groups(finds, form)
            if group_return_url:
                return_url = group_return_url

            if form.cleaned_data["push_to_github"]:
                logger.debug("push selected findings to github")
                for finding in finds:
                    logger.debug("will push to GitHub finding: " + str(finding))
                    old_status = finding.status()
                    if form.cleaned_data["push_to_github"]:
                        if GITHUB_Issue.objects.filter(finding=finding).exists():
                            update_external_issue(finding.id, old_status, "github")
                        else:
                            add_external_issue(finding.id, "github")

            if form.cleaned_data["notes"]:
                logger.debug("Setting bulk notes")
                note = Notes(
                    entry=form.cleaned_data["notes"],
                    author=request.user,
                    date=timezone.now(),
                )
                note.save()
                history = NoteHistory(
                    data=note.entry, time=note.date, current_editor=note.author,
                )
                history.save()
                note.history.add(history)
                for finding in finds:
                    finding.notes.add(note)
                    finding.save()

            if form.cleaned_data["tags"]:
                tags = form.cleaned_data["tags"]
                logger.debug("bulk_edit: adding tags to %d findings: %s", finds.count(), tags)
                # Delegate parsing and handling of strings/iterables to helper
                bulk_add_tags_to_instances(tag_or_tags=tags, instances=finds, tag_field_name="tags")

            # the checkbox is only shown when Jira is enabled; ignore a request that sends it anyway
            if form.cleaned_data["unlink_from_jira"] and system_settings.enable_jira:
                finds = _bulk_unlink_from_jira(request, finds)

            _bulk_push_to_jira(finds, form, note)

            # Show success message if status/severity updates were made (using actually_updated_count)
            # or if other updates were made (using updated_find_count)
            if (form.cleaned_data["severity"] or form.cleaned_data["status"]) and actually_updated_count > 0:
                messages.add_message(
                    request,
                    messages.SUCCESS,
                    f"Bulk update of {actually_updated_count} findings was successful.",
                    extra_tags="alert-success",
                )
            elif updated_find_count > 0 and (
                form.cleaned_data["date"] or form.cleaned_data["planned_remediation_date"]
                or form.cleaned_data["planned_remediation_version"] or form.cleaned_data["tags"]
                or form.cleaned_data["notes"] or form.cleaned_data["risk_acceptance"]
                or form.cleaned_data["finding_group_create"] or form.cleaned_data["finding_group_add"]
                or form.cleaned_data["finding_group_remove"] or form.cleaned_data["finding_group_by"]
                or form.cleaned_data["push_to_jira"]
                or form.cleaned_data["push_to_github"]
            ):
                messages.add_message(
                    request,
                    messages.SUCCESS,
                    f"Bulk update of {updated_find_count} findings was successful.",
                    extra_tags="alert-success",
                )
        else:
            messages.add_message(
                request,
                messages.ERROR,
                _("Unable to process bulk update. Required fields were not selected."),
                extra_tags="alert-danger",
            )

    if return_url:
        redirect(request, return_url)

    return redirect_to_return_url_or_else(request, None)


def find_available_notetypes(notes):
    single_note_types = Note_Type.objects.filter(
        is_single=True, is_active=True,
    ).values_list("id", flat=True)
    multiple_note_types = Note_Type.objects.filter(
        is_single=False, is_active=True,
    ).values_list("id", flat=True)
    available_note_types = []
    for note_type_id in multiple_note_types:
        available_note_types.append(note_type_id)
    for note_type_id in single_note_types:
        for note in notes:
            if note_type_id == note.note_type_id:
                break
        else:
            available_note_types.append(note_type_id)
    return Note_Type.objects.filter(id__in=available_note_types).order_by("-id")


def get_missing_mandatory_notetypes(finding):
    notes = finding.notes.all()
    mandatory_note_types = Note_Type.objects.filter(
        is_mandatory=True, is_active=True,
    ).values_list("id", flat=True)
    notes_to_be_added = []
    for note_type_id in mandatory_note_types:
        for note in notes:
            if note_type_id == note.note_type_id:
                break
        else:
            notes_to_be_added.append(note_type_id)
    return Note_Type.objects.filter(id__in=notes_to_be_added)


ENGAGEMENT_DEDUPLICATION_MISMATCH_MESSAGE = (
    "Marking finding as duplicate/original failed as they are not in the same engagement "
    "and deduplication_on_engagement is enabled for at least one of them"
)


def duplicate_onto_mitigated_message(duplicate, original):
    """The refusal shown when a manual duplicate mark would hide an open finding under a mitigated one."""
    return _(
        "Finding %(original)s is mitigated, so marking finding %(duplicate)s as its duplicate would hide "
        "a finding that is still open. Reopen finding %(original)s first, or mark it as a duplicate of "
        "finding %(duplicate)s instead.",
    ) % {"original": original.id, "duplicate": duplicate.id}


@require_POST
def mark_finding_duplicate(request, original_id, duplicate_id):

    original = get_object_or_404(Finding, id=original_id)
    duplicate = get_object_or_404(
        Finding.objects.filter(test__engagement__product=original.test.engagement.product),
        id=duplicate_id,
    )

    # The mark points the duplicate at the original's cluster root, so the engagement check compares against
    # that root, the finding the duplicate ends up under, not the original it was posted with.
    root = cluster_root(original)
    # The root is where the duplicate lands, so it must sit in the duplicate's product, as the original must.
    if root.test.engagement.product_id != duplicate.test.engagement.product_id:
        raise Http404

    if root.test.engagement != duplicate.test.engagement:
        if (root.test.engagement.deduplication_on_engagement
                or duplicate.test.engagement.deduplication_on_engagement):
            messages.add_message(
                request,
                messages.ERROR,
                ENGAGEMENT_DEDUPLICATION_MISMATCH_MESSAGE,
                extra_tags="alert-danger",
            )
            return redirect_to_return_url_or_else(
                request, reverse("view_finding", args=(duplicate.id,)),
            )

    # The duplicate must be neither the original nor its root, and the root must not itself be a duplicate
    # (an orphan whose original is gone heads a cluster with no active finding).
    refusal = None
    if duplicate.id == original.id:
        refusal = _("A finding cannot be marked as a duplicate of itself.")
    elif duplicate.id == root.id:
        refusal = _(
            "Finding %(page)s is a duplicate of finding %(original)s, so finding %(original)s cannot be "
            "marked as its duplicate.",
        ) % {"page": original.id, "original": duplicate.id}
    elif root.duplicate:
        refusal = _(
            "Finding %(root)s is itself a duplicate, so finding %(duplicate)s cannot be marked as its duplicate. "
            "Use Set as Original on finding %(duplicate)s instead, or uncheck Duplicate on finding %(root)s's Edit "
            "Finding page first.",
        ) % {"root": root.id, "duplicate": duplicate.id}
    if refusal:
        messages.add_message(request, messages.ERROR, refusal, extra_tags="alert-danger")
        return redirect_to_return_url_or_else(
            request, reverse("view_finding", args=(duplicate.id,)),
        )

    if manual_duplicate_hides_open_finding(duplicate, original):
        messages.add_message(
            request,
            messages.ERROR,
            duplicate_onto_mitigated_message(duplicate, root),
            extra_tags="alert-danger",
        )
        return redirect_to_return_url_or_else(
            request, reverse("view_finding", args=(duplicate.id,)),
        )

    # The duplicate's own duplicates move onto the root with it (below). The root stays out of that set even
    # if older data points it at the duplicate. Under a mitigated root, the same rule applies to each of
    # them: one that is still active would be hidden, so the mark is refused. Only queried in that case.
    members = Finding.objects.filter(duplicate_finding=duplicate).exclude(pk=root.pk)
    # A member outside the duplicate's product never moves under the root, as a root outside it is refused. The
    # engagement rule applies to each member as it does to the duplicate: one in another engagement than the root's
    # may not move there while either engagement has deduplication_on_engagement. One query, the members in another
    # product first.
    other_product = ~Q(test__engagement__product_id=duplicate.test.engagement.product_id)
    crossing = ~Q(test__engagement=root.test.engagement)
    if not root.test.engagement.deduplication_on_engagement:
        crossing &= Q(test__engagement__deduplication_on_engagement=True)
    blocking = (
        members.filter(other_product | crossing)
        .annotate(
            in_another_product=Case(When(other_product, then=Value(1)), default=Value(0), output_field=IntegerField()),
        )
        .order_by("-in_another_product", "id")
        .values_list("id", "in_another_product")
        .first()
    )
    if blocking is not None and blocking[1]:
        raise Http404
    crossing_member_id = blocking[0] if blocking is not None else None
    if crossing_member_id is not None:
        messages.add_message(
            request,
            messages.ERROR,
            _(
                "Finding %(member)s, a duplicate of finding %(duplicate)s, is not in the same engagement as finding "
                "%(original)s, and deduplication on engagement is enabled for at least one of them, so finding "
                "%(duplicate)s cannot be marked as its duplicate. Use Reset Duplicate Status on finding %(member)s "
                "first.",
            ) % {"original": root.id, "member": crossing_member_id, "duplicate": duplicate.id},
            extra_tags="alert-danger",
        )
        return redirect_to_return_url_or_else(
            request, reverse("view_finding", args=(duplicate.id,)),
        )
    if finding_mitigated(root) and finding_not_human_set_status(root):
        open_member_id = members.filter(active=True).values_list("id", flat=True).first()
        if open_member_id is not None:
            messages.add_message(
                request,
                messages.ERROR,
                _(
                    "Finding %(original)s is mitigated, and finding %(member)s, a duplicate of finding "
                    "%(duplicate)s, is still open. Marking finding %(duplicate)s as its duplicate would hide it. "
                    "Reopen finding %(original)s first, or close finding %(member)s.",
                ) % {"original": root.id, "member": open_member_id, "duplicate": duplicate.id},
                extra_tags="alert-danger",
            )
            return redirect_to_return_url_or_else(
                request, reverse("view_finding", args=(duplicate.id,)),
            )

    duplicate.duplicate = True
    duplicate.active = False
    duplicate.verified = False
    # The root resolved above, which is never itself a duplicate, so no chain or cycle forms.
    duplicate.duplicate_finding = root

    logger.debug("marking finding %i as duplicate of %i", duplicate.id, root.id)

    duplicate.last_reviewed = timezone.now()
    duplicate.last_reviewed_by = request.user
    with transaction.atomic():
        duplicate.save(dedupe_option=False)
        # The members move as set_duplicate moves them: they stay inactive duplicates, the cluster stays one
        # level deep, and their test types join the root's found_by. Read the types before the move.
        found_by = {duplicate.test.test_type, *Test_Type.objects.filter(test__finding__in=members).distinct()}
        members.update(duplicate_finding=root, duplicate=True, active=False, verified=False)
        root.found_by.add(*found_by)
        # Read the root's duplicate fields back first, so its save cannot write a stale copy over the move.
        root.refresh_from_db(fields=["duplicate", "duplicate_finding", "active", "verified"])
        root.save(dedupe_option=False)

    return redirect_to_return_url_or_else(
        request, reverse("view_finding", args=(duplicate.id,)),
    )


def reset_finding_duplicate_status_internal(user, duplicate_id):
    duplicate = get_object_or_404(Finding, id=duplicate_id)

    if not duplicate.duplicate:
        return None

    logger.debug("resetting duplicate status of %i", duplicate.id)
    duplicate.duplicate = False
    duplicate.active = True
    if duplicate.duplicate_finding:
        # duplicate.duplicate_finding.original_finding.remove(duplicate)  # shouldn't be needed
        duplicate.duplicate_finding = None
    duplicate.last_reviewed = timezone.now()
    duplicate.last_reviewed_by = user
    duplicate.save(dedupe_option=False)

    return duplicate.id


@require_POST
def reset_finding_duplicate_status(request, duplicate_id):
    checked_duplicate_id = reset_finding_duplicate_status_internal(
        request.user, duplicate_id,
    )
    if checked_duplicate_id is None:
        messages.add_message(
            request,
            messages.ERROR,
            _("Can't reset duplicate status of a finding that is not a duplicate"),
            extra_tags="alert-danger",
        )
        return redirect_to_return_url_or_else(
            request, reverse("view_finding", args=(duplicate_id,)),
        )

    return redirect_to_return_url_or_else(
        request, reverse("view_finding", args=(checked_duplicate_id,)),
    )


def _set_as_original_moves(finding):
    """
    The engagements of what Set as Original moves from ``finding``'s page besides ``finding`` itself.

    Returns ``(old_root, members)``: ``old_root`` is ``(id, engagement_id, deduplication_on_engagement)`` of the
    cluster root ``finding`` points at, or None when ``finding`` is the root; ``members`` holds one
    ``(engagement_id, deduplication_on_engagement, lowest finding id)`` per engagement of the cluster's other
    duplicates in ``finding``'s product. One grouped query, cached on ``finding`` so a page that checks every
    similar-finding row reads it once.
    """
    cached = getattr(finding, "_set_as_original_moves", None)
    if cached is not None:
        return cached
    old_root = None
    if finding.duplicate and finding.duplicate_finding is not None:
        root = finding.duplicate_finding
        old_root = (root.id, root.test.engagement_id, root.test.engagement.deduplication_on_engagement)
    members = list(
        finding.duplicate_finding_set()
        .filter(test__engagement__product=finding.test.engagement.product)
        .exclude(pk=finding.pk)
        .order_by()
        .values_list("test__engagement_id", "test__engagement__deduplication_on_engagement")
        .annotate(first_id=Min("id")),
    )
    finding._set_as_original_moves = (old_root, members)
    return finding._set_as_original_moves


def set_as_original_crossing(finding, new_original):
    """
    The first finding Set as Original would move across an engagement boundary under engagement deduplication.

    Setting ``new_original`` as the original from ``finding``'s page moves the whole cluster under it: ``finding``
    (the caller compares it), its old root and the cluster's other duplicates. None of them may land under an
    original in another engagement while either engagement has deduplication_on_engagement, the rule a manual Mark
    as Duplicate applies to the members it moves. Returns ``(finding id, True when it is the old root)``, the old
    root first and then the lowest crossing duplicate, or None. When ``new_original`` already is the old root
    nothing moves, so nothing is refused.
    """
    old_root, members = _set_as_original_moves(finding)
    if old_root is not None and old_root[0] == new_original.id:
        return None
    target = new_original.test.engagement
    target_dedupe = target.deduplication_on_engagement

    def crosses(engagement_id, dedupe):
        return engagement_id != target.id and (dedupe or target_dedupe)

    if old_root is not None and crosses(old_root[1], old_root[2]):
        return old_root[0], True
    # new_original's own row, when it is one of the duplicates, shares its engagement and so never crosses.
    first = min((first_id for engagement_id, dedupe, first_id in members if crosses(engagement_id, dedupe)), default=None)
    return (first, False) if first is not None else None


def set_finding_as_original_internal(user, finding_id, new_original_id):
    """Make ``new_original`` the original of ``finding``'s cluster. True on success, False when refused."""
    return set_finding_as_original_with_reason(user, finding_id, new_original_id) is None


# The open or closed status a duplicate promoted by Set as Original takes over from the head of its cluster.
SET_AS_ORIGINAL_INHERITED_FIELDS = ("active", "verified", "is_mitigated", "mitigated", "mitigated_by_id")


def set_finding_as_original_with_reason(user, finding_id, new_original_id):
    """
    Make ``new_original`` the original of ``finding``'s cluster.

    Returns None on success, or the message explaining why it was refused.
    """
    finding = get_object_or_404(Finding, id=finding_id)
    new_original = get_object_or_404(
        Finding.objects.filter(test__engagement__product=finding.test.engagement.product),
        id=new_original_id,
    )

    if finding.test.engagement != new_original.test.engagement:
        if (finding.test.engagement.deduplication_on_engagement
                or new_original.test.engagement.deduplication_on_engagement):
            return ENGAGEMENT_DEDUPLICATION_MISMATCH_MESSAGE

    # The finding itself, and the cluster root it currently points at, both end up under new_original.
    old_root = finding.duplicate_finding if finding.duplicate else None
    if old_root is not None and old_root.test.engagement.product_id != finding.test.engagement.product_id:
        return labels.ASSET_FINDING_ORIGINAL_ELSEWHERE_REFUSAL_MESSAGE % {"finding": finding.id}
    # The finding that heads the cluster until now: the old root, or the page finding when it is the root or in no
    # cluster yet.
    head = old_root or finding

    # A duplicate in another cluster would silently leave that cluster. The rows the Similar Findings menu offers are
    # accepted: a duplicate of the head, a duplicate of the page finding itself (a chain under a member), and an
    # orphan duplicate whose original is gone.
    if new_original.duplicate and new_original.duplicate_finding_id not in {None, head.id, finding.id}:
        return _(
            "Finding %(new_original)s is a duplicate of finding %(root)s, which is not in the cluster of finding "
            "%(finding)s, so it cannot become its original. Use Reset Duplicate Status on finding %(new_original)s "
            "first.",
        ) % {"new_original": new_original.id, "root": new_original.duplicate_finding_id, "finding": finding.id}
    for moved in (finding, old_root):
        if moved is not None and moved != new_original and manual_duplicate_hides_open_finding(moved, new_original):
            return duplicate_onto_mitigated_message(moved, new_original)

    crossing = set_as_original_crossing(finding, new_original)
    if crossing is not None and crossing[1]:
        return _(
            "Finding %(root)s, the original of finding %(finding)s, is not in the same engagement as finding "
            "%(new_original)s, and deduplication on engagement is enabled for at least one of them, so finding "
            "%(new_original)s cannot become its original. Use Reset Duplicate Status on finding %(finding)s first.",
        ) % {"root": crossing[0], "finding": finding.id, "new_original": new_original.id}
    if crossing is not None:
        return _(
            "Finding %(member)s, a duplicate of finding %(root)s, is not in the same engagement as finding "
            "%(new_original)s, and deduplication on engagement is enabled for at least one of them, so finding "
            "%(new_original)s cannot become its original. Use Reset Duplicate Status on finding %(member)s first.",
        ) % {"member": crossing[0], "root": (old_root or finding).id, "new_original": new_original.id}

    # Every duplicate is inactive. When one becomes the original it takes over the open or closed status of the
    # finding it replaces at the head of the cluster, read before that finding closes below, so a cluster that had an
    # open original still has one. A head closed by a person's call (false positive, out of scope, risk accepted)
    # carries a reason the status fields alone cannot hand over, so then the new original keeps its own status.
    inherited = None
    if (new_original.duplicate and not new_original.active
            and finding_not_human_set_status(head) and not head.risk_accepted):
        inherited = {field: getattr(head, field) for field in SET_AS_ORIGINAL_INHERITED_FIELDS}

    if finding.duplicate or finding.original_finding.all():
        # existing cluster, so update all cluster members

        if old_root is not None and old_root != new_original:
            logger.debug(
                "setting old original %i as duplicate of %i",
                old_root.id,
                new_original.id,
            )
            # The old root becomes a duplicate like every other member: inactive, so it no longer shows as open
            # beside its new original.
            old_root.duplicate_finding = new_original
            old_root.duplicate = True
            old_root.active = False
            old_root.verified = False
            old_root.save(dedupe_option=False)

        for cluster_member in finding.duplicate_finding_set().filter(test__engagement__product=finding.test.engagement.product):
            if cluster_member != new_original:
                logger.debug(
                    "setting new original for %i to %i",
                    cluster_member.id,
                    new_original.id,
                )
                cluster_member.duplicate_finding = new_original
                cluster_member.save(dedupe_option=False)

        logger.debug(
            "setting new original for old root %i to %i", finding.id, new_original.id,
        )
        # From the root's own page the finding is the old root, so it closes the same way.
        finding.duplicate = True
        finding.active = False
        finding.verified = False
        finding.duplicate_finding = new_original
        finding.save(dedupe_option=False)

    else:
        # creating a new cluster, so mark finding as duplicate
        logger.debug("marking %i as duplicate of %i", finding.id, new_original.id)
        finding.duplicate = True
        finding.active = False
        finding.verified = False
        finding.duplicate_finding = new_original
        finding.last_reviewed = timezone.now()
        finding.last_reviewed_by = user
        finding.save(dedupe_option=False)

    logger.debug("marking new original %i as not duplicate", new_original.id)
    new_original.duplicate = False
    new_original.duplicate_finding = None
    if inherited is not None:
        for field, value in inherited.items():
            setattr(new_original, field, value)
    new_original.save(dedupe_option=False)

    return None


@require_POST
def set_finding_as_original(request, finding_id, new_original_id):
    refusal = set_finding_as_original_with_reason(
        request.user, finding_id, new_original_id,
    )
    if refusal:
        messages.add_message(
            request,
            messages.ERROR,
            refusal,
            extra_tags="alert-danger",
        )

    return redirect_to_return_url_or_else(
        request, reverse("view_finding", args=(finding_id,)),
    )


@require_POST
def unlink_jira(request, fid):
    finding = get_object_or_404(Finding, id=fid)
    logger.info(
        "trying to unlink a linked jira issue from %d:%s", finding.id, finding.title,
    )
    if finding.has_jira_issue:
        try:
            jira_services.unlink_finding(request, finding)

            messages.add_message(
                request,
                messages.SUCCESS,
                _("Link to JIRA issue succesfully deleted"),
                extra_tags="alert-success",
            )

            return JsonResponse({"result": "OK"})
        except Exception:
            logger.exception("Link to JIRA could not be deleted")
            messages.add_message(
                request,
                messages.ERROR,
                _("Link to JIRA could not be deleted, see alerts for details"),
                extra_tags="alert-danger",
            )

            return HttpResponse(status=500)
    else:
        messages.add_message(
            request, messages.ERROR, _("Link to JIRA not found"), extra_tags="alert-danger",
        )
        return HttpResponse(status=400)


@require_POST
def push_to_jira(request, fid):
    finding = get_object_or_404(Finding, id=fid)
    try:
        logger.info(
            "trying to push %d:%s to JIRA to create or update JIRA issue",
            finding.id,
            finding.title,
        )
        logger.debug("pushing to jira from finding.push_to-jira()")

        # it may look like succes here, but the push_to_jira are swallowing exceptions
        # but cant't change too much now without having a test suite,
        # so leave as is for now with the addition warning message
        # to check alerts for background errors.
        if jira_services.push_succeeded(jira_services.push(finding)):
            messages.add_message(
                request,
                messages.SUCCESS,
                message="Action queued to create or update linked JIRA issue, check alerts for background errors.",
                extra_tags="alert-success",
            )
        else:
            messages.add_message(
                request,
                messages.SUCCESS,
                _("Push to JIRA failed, check alerts on the top right for errors"),
                extra_tags="alert-danger",
            )

        return JsonResponse({"result": "OK"})
    except Exception:
        logger.exception("Error pushing to JIRA")
        messages.add_message(
            request, messages.ERROR, _("Error pushing to JIRA"), extra_tags="alert-danger",
        )
        return HttpResponse(status=500)


# precalculate because we need related_actions to be set
def duplicate_cluster(request, finding):
    # Only the finding's own product: Set as Original moves only those members, and the rest are not its to show.
    duplicate_cluster = finding.duplicate_finding_set().filter(test__engagement__product=finding.test.engagement.product)
    if duplicate_cluster:
        duplicate_cluster = get_authorized_findings_for_queryset("view", duplicate_cluster)

    duplicate_cluster = prefetch_for_findings(duplicate_cluster)

    # populate actions for findings in duplicate cluster
    for duplicate_member in duplicate_cluster:
        duplicate_member.related_actions = (
            calculate_possible_related_actions_for_similar_finding(
                request, finding, duplicate_member,
            )
        )

    return duplicate_cluster


# django doesn't allow much logic or even method calls with parameters in templates.
# so we have to use a function in this view to calculate the possible actions on a similar (or duplicate) finding.
# and we assign this dictionary to the finding so it can be accessed in the template.
# these actions are always calculated in the context of the finding the user is viewing
# because this determines which actions are possible
def calculate_possible_related_actions_for_similar_finding(
    request, finding, similar_finding,
):
    engagement_mismatch = {
        "action": "None",
        "reason": ("This finding is in a different engagement, and deduplication on engagement is enabled "
                   "for one of them."),
    }
    # Each action is offered only where its route accepts it. Set as Original compares the similar finding with
    # the finding on the page, and with every finding it moves along (the old root and the cluster's other
    # duplicates, checked below once an action list offers it). Mark as Duplicate lands the similar finding under
    # the page finding's cluster root, so it compares with that root. Reset Duplicate Status compares no engagements.
    root = cluster_root(finding)
    page_separated = is_deduplication_on_engagement_mismatch(similar_finding, finding)
    root_separated = page_separated if root is finding else is_deduplication_on_engagement_mismatch(similar_finding, root)
    blocked = set()
    # The Set as Original routes refuse a page finding whose cluster root sits in another product.
    root_in_other_product = root is not finding and root.test.engagement.product_id != finding.test.engagement.product_id
    if root_in_other_product:
        # Both routes refuse it, so a row left with no action gives this reason, not the engagement one.
        engagement_mismatch = {
            "action": "None",
            "reason": str(labels.ASSET_FINDING_ORIGINAL_ELSEWHERE_MESSAGE),
        }
    if page_separated or root_in_other_product:
        blocked.add("set_finding_as_original")
    # The mark route also refuses a root that is itself a duplicate (a chain, or an orphan whose original is gone),
    # and one in another product.
    # It refuses an open row under a mitigated root too, as that would hide a finding that is still open. The row's
    # own duplicates, which the route also checks, never get the mark: a row with duplicates offers no linking action.
    if (root_separated or root.duplicate or root_in_other_product
            or manual_duplicate_hides_open_finding(similar_finding, finding)):
        blocked.add("mark_finding_duplicate")
    # A row left with no action names a duplicate root when it alone refuses the mark, as unchecking it then frees
    # the mark. Where the root's engagement refuses the mark too, the mark route gives the engagement reason first,
    # and so does the row: the engagement reason then covers both actions, as the product reason always does.
    duplicate_root = None
    if root.duplicate and not root_separated and not root_in_other_product:
        duplicate_root = _(
            "Finding %(root)s is itself a duplicate, so this finding cannot be marked as its duplicate. "
            "Uncheck Duplicate on finding %(root)s's Edit Finding page first.",
        ) % {"root": root.id}

    def no_action():
        if duplicate_root is None:
            return [engagement_mismatch]
        return [{"action": "None", "reason": f"{duplicate_root} {engagement_mismatch['reason']}"}]

    if len(blocked) == 2 and not similar_finding.duplicate_finding:
        # Without a duplicate_finding the row can only offer those two actions, so skip the per-row checks.
        return no_action()

    actions = []
    if finding.duplicate_finding == similar_finding:
        actions.append(
            {
                "action": "None",
                "reason": ("This finding is the root of the cluster, use an action on another row, "
                           "or the finding on top of the page to change the root of the cluser"),
            },
        )
    elif similar_finding.original_finding.all():
        actions.append(
            {
                "action": "None",
                "reason": ("This finding is similar, but is already an original in a different cluster. "
                           "Remove it from that cluster before you connect it to this cluster."),
            },
        )
    elif similar_finding.duplicate_finding:
        # reset duplicate status is always possible
        actions.append(
            {
                "action": "reset_finding_duplicate_status",
                "reason": ("This will remove the finding from the cluster, "
                           "effectively marking it no longer as duplicate. "
                           "Will not trigger deduplication logic after saving."),
            },
        )

        if similar_finding.duplicate_finding in {finding, finding.duplicate_finding}:
            # duplicate inside the same cluster
            actions.append(
                {
                    "action": "set_finding_as_original",
                    "reason": ("Sets this finding as the Original for the whole cluster. "
                               "The existing Original will be downgraded to become a member of the cluster and, "
                               "together with the other members, will be marked as duplicate of the new Original."),
                },
            )
        else:
            # duplicate inside different cluster
            actions.append(
                {
                    "action": "mark_finding_duplicate",
                    "reason": ("Will mark this finding as duplicate of the root finding in this cluster, "
                               "effectively adding it to the cluster and removing it from the other cluster."),
                },
            )
    # similar is not a duplicate yet
    elif finding.duplicate or finding.original_finding.all():
        actions.extend((
            {
                "action": "mark_finding_duplicate",
                "reason": "Will mark this finding as duplicate of the root finding in this cluster",
            }, {
                "action": "set_finding_as_original",
                "reason": (
                    "Sets this finding as the Original for the whole cluster. "
                    "The existing Original will be downgraded to become a member of the cluster and, "
                    "together with the other members, will be marked as duplicate of the new Original."
                ),
            },
        ))
    else:
        # similar_finding is not an original/root of a cluster as per earlier if clause
        actions.extend((
            {
                "action": "mark_finding_duplicate",
                "reason": "Will mark this finding as duplicate of the finding on this page.",
            }, {
                "action": "set_finding_as_original",
                "reason": (
                    "Sets this finding as the Original marking the finding "
                    "on this page as duplicate of this original."
                ),
            },
        ))

    offers_set_as_original = any(action["action"] == "set_finding_as_original" for action in actions)
    if "set_finding_as_original" not in blocked and offers_set_as_original:
        # The route refuses it when the page finding or its old root, both of which move under the row, is open and
        # the row's cluster root is mitigated.
        old_root = finding.duplicate_finding if finding.duplicate else None
        if any(
            moved is not None and moved != similar_finding and manual_duplicate_hides_open_finding(moved, similar_finding)
            for moved in (finding, old_root)
        ):
            blocked.add("set_finding_as_original")
    if "set_finding_as_original" not in blocked and offers_set_as_original:
        crossing = set_as_original_crossing(finding, similar_finding)
        if crossing is not None:
            blocked.add("set_finding_as_original")
            # The row itself may share the page's engagement: name the finding that would cross instead.
            engagement_mismatch = {
                "action": "None",
                "reason": _(
                    "Setting this finding as the original would move finding %(moved)s, which is in a different "
                    "engagement, and deduplication on engagement is enabled for one of them.",
                ) % {"moved": crossing[0]},
            }
    allowed = [action for action in actions if action["action"] not in blocked]
    return allowed or no_action()
