import collections
import csv
import decimal
import logging
from datetime import datetime, timedelta

import django_tagulous as tagulous
import six
from django.apps import apps
from django.db.models import Count, Exists, ForeignObjectRel, Min, OuterRef, Q
from django.utils.timezone import now, tzinfo
from django.utils.translation import gettext_lazy as _
from django_filters import (
    BooleanFilter,
    CharFilter,
    DateFilter,
    FilterSet,
    ModelMultipleChoiceFilter,
    MultipleChoiceFilter,
    NumberFilter,
    OrderingFilter,
    RangeFilter,
)
from django_filters import rest_framework as filters
from django_filters.constants import EMPTY_VALUES
from django_filters.filters import ChoiceFilter

# from tagulous.forms import TagWidget
# import tagulous
from dojo.engagement.queries import get_authorized_engagements
from dojo.finding.helper import (
    ACCEPTED_FINDINGS_QUERY,
    CLOSED_FINDINGS_QUERY,
    FALSE_POSITIVE_FINDINGS_QUERY,
    INACTIVE_FINDINGS_QUERY,
    NOT_ACCEPTED_FINDINGS_QUERY,
    OPEN_FINDINGS_QUERY,
    OUT_OF_SCOPE_FINDINGS_QUERY,
    UNDER_REVIEW_QUERY,
    VERIFIED_FINDINGS_QUERY,
    WAS_ACCEPTED_FINDINGS_QUERY,
)
from dojo.finding.queries import get_authorized_findings
from dojo.labels import get_labels
from dojo.location.feature import locations_enabled
from dojo.models import (
    SEVERITY_CHOICES,
    App_Analysis,
    Development_Environment,
    DojoMeta,
    Endpoint,
    Endpoint_Status,
    Engagement,
    Finding,
    Note_Type,
    Product,
    Product_Type,
    Test,
)
from dojo.product_type.queries import get_authorized_product_types
from dojo.tags.queries import limit_tag_choices
from dojo.utils import get_system_setting, is_finding_groups_enabled, truncate_timezone_aware
from dojo.vulnerability.queries import finding_ids_with_vulnerability_ids

logger = logging.getLogger(__name__)

labels = get_labels()

BOOLEAN_CHOICES = (("false", "No"), ("true", "Yes"))
EARLIEST_FINDING = None


def custom_filter(queryset, name, value):
    values = value.split(",")
    cust_filter = (f"{name}__in")
    return queryset.filter(Q(**{cust_filter: values}))


def quoted_list_filter(queryset, name, value):
    # custom_filter for values that may hold a comma (an Asset attribute option's value): such a
    # value travels in double quotes, CSV-style (``"beta, ga",production``). A list without quotes
    # splits on every comma exactly as custom_filter does.
    values = next(csv.reader([value]), [])
    return queryset.filter(Q(**{f"{name}__in": values}))


def custom_vulnerability_id_filter(queryset, name, value):
    values = value.split(",")
    return queryset.filter(id__in=finding_ids_with_vulnerability_ids(values, lookup="in"))


def vulnerability_id_filter(queryset, name, value):
    return queryset.filter(id__in=finding_ids_with_vulnerability_ids(value, lookup="exact"))


class NumberInFilter(filters.BaseInFilter, filters.NumberFilter):
    pass


class CharFieldInFilter(filters.BaseInFilter, filters.CharFilter):
    def __init__(self, *args, **kwargs):
        super(CharFilter, self).__init__(*args, **kwargs)


class CharFieldFilterANDExpression(CharFieldInFilter):
    def filter(self, queryset, value):
        # Catch the case where a value if not supplied
        if not value:
            return queryset
        # Do the filtering
        objects = set(value.split(","))
        return (
            queryset.filter(**{f"{self.field_name}__in": objects})
            .annotate(object_count=Count(self.field_name))
            .filter(object_count=len(objects))
        )


def tag_exists(model, field_name, lookup, value):
    """
    Exists() over a tags through table, for a filter on ``[<relation>__]tags__name``.

    A JOIN-based lookup on ``tags__name`` emits one row per matching tag, so the filter
    needed a query-wide DISTINCT over the whole wide finding row, and its exclude form
    became a NOT EXISTS that re-joined the base table to itself. This tests membership
    directly on ``<model>_tags`` instead: one indexed probe per outer row, and the
    outer row count never changes, so no DISTINCT is needed.

    For a related model's tags (``test__engagement__tags__name``) the subquery runs on
    that model's through table and correlates on the relation's id.

    The matching tags are resolved to their ids first (one indexed read of the tag table),
    and the subquery tests the through table against those ids. Matching the name through
    a join instead hides which tag the query is about: the planner then assumes the
    average number of rows per tag, so for a tag carried by most rows it expected hundreds
    where there were hundreds of thousands, and chose a plan that probed every one of them
    (20 s instead of 2.5 s for one COUNT over 400k tagged findings). A lookup that matches
    more than TAG_ID_LITERAL_LIMIT tags (a short ``icontains`` value) keeps the join.
    """
    path, tags_field = _tags_field(model, field_name)
    name_lookup = "name" if lookup == "exact" else f"name__{lookup}"
    tag_ids = list(tags_field.related_model.objects.filter(**{name_lookup: value}).values_list("pk", flat=True)[
        :TAG_ID_LITERAL_LIMIT + 1])
    if len(tag_ids) > TAG_ID_LITERAL_LIMIT:
        return _tags_exist(path, tags_field, {f"{tags_field.m2m_reverse_field_name()}__{name_lookup}": value})
    return _tags_exist(path, tags_field, {f"{tags_field.m2m_reverse_field_name()}__in": tag_ids})


# How many tag ids tag_exists writes into the query as literals before it matches by name instead.
TAG_ID_LITERAL_LIMIT = 1000


def _tags_field(model, field_name):
    """The relation path to the tagged model and its tags field, for a ``[<relation>__]tags__name`` field."""
    *path, tags_field_name, name = field_name.split("__")
    if name != "name":
        msg = f"tag_exists expects a <path>__tags__name field, got {field_name}"
        raise ValueError(msg)
    tagged_model = model
    for part in path:
        tagged_model = tagged_model._meta.get_field(part).related_model
    return path, tagged_model._meta.get_field(tags_field_name)


def _tags_exist(path, tags_field, tag_condition):
    outer = "__".join([*path, "pk"]) if path else "pk"
    return Exists(tags_field.remote_field.through.objects.filter(
        **{tags_field.m2m_field_name(): OuterRef(outer), **tag_condition},
    ))


class TagExistsFilterMixin:

    """
    Tag filter that matches through tag_exists() rather than a JOIN.

    Same matches as the JOIN form (``exclude`` still means "has no tag that matches"),
    but the base rows are never multiplied, so DojoFilter.filter_queryset skips its
    DISTINCT for these filters (``multiplies_rows``).
    """

    multiplies_rows = False

    def filter(self, qs, value):
        if value in EMPTY_VALUES:
            return qs
        condition = tag_exists(qs.model, self.field_name, self.lookup_expr, value)
        return qs.filter(~condition if self.exclude else condition)


class TagNameFilter(TagExistsFilterMixin, CharFilter):
    pass


class TagNameInFilter(TagExistsFilterMixin, CharFieldInFilter):
    pass


class TagNameANDFilter(CharFieldFilterANDExpression):

    """
    Every listed tag must be present: one Exists() per tag instead of GROUP BY ... HAVING COUNT.

    The listed names are resolved to tag ids in one read (see tag_exists for why the subqueries name
    ids). A name that is no tag cannot be present, so the whole filter matches nothing.
    """

    multiplies_rows = False

    def filter(self, queryset, value):
        if not value:
            return queryset
        names = set(value.split(","))
        path, tags_field = _tags_field(queryset.model, self.field_name)
        tag_ids = dict(tags_field.related_model.objects.filter(name__in=names).values_list("name", "pk"))
        if len(tag_ids) < len(names):
            return queryset.none()
        for tag_id in tag_ids.values():
            queryset = queryset.filter(
                _tags_exist(path, tags_field, {f"{tags_field.m2m_reverse_field_name()}__in": [tag_id]}))
        return queryset


class HasTagsFilter(BooleanFilter):

    """``has_tags=true|false`` as Exists() on the through table, not a self-joined ``tags IS NULL`` test."""

    multiplies_rows = False

    def __init__(self, *args, **kwargs):
        kwargs.setdefault("field_name", "tags")
        super().__init__(*args, **kwargs)

    def filter(self, qs, value):
        if value in EMPTY_VALUES:
            return qs
        tags_field = qs.model._meta.get_field(self.field_name)
        condition = Exists(tags_field.remote_field.through.objects.filter(
            **{tags_field.m2m_field_name(): OuterRef("pk")},
        ))
        return qs.filter(condition if value else ~condition)


class FindingStatusFilter(ChoiceFilter):
    def any(self, qs, name):
        return qs

    def open(self, qs, name):
        return qs.filter(OPEN_FINDINGS_QUERY)

    def verified(self, qs, name):
        return qs.filter(VERIFIED_FINDINGS_QUERY)

    def out_of_scope(self, qs, name):
        return qs.filter(OUT_OF_SCOPE_FINDINGS_QUERY)

    def false_positive(self, qs, name):
        return qs.filter(FALSE_POSITIVE_FINDINGS_QUERY)

    def inactive(self, qs, name):
        return qs.filter(INACTIVE_FINDINGS_QUERY)

    def risk_accepted(self, qs, name):
        return qs.filter(ACCEPTED_FINDINGS_QUERY)

    def closed(self, qs, name):
        return qs.filter(CLOSED_FINDINGS_QUERY)

    def under_review(self, qs, name):
        return qs.filter(UNDER_REVIEW_QUERY)

    options = {
        None: (_("Any"), any),
        0: (_("Open"), open),
        1: (_("Verified"), verified),
        2: (_("Out Of Scope"), out_of_scope),
        3: (_("False Positive"), false_positive),
        4: (_("Inactive"), inactive),
        5: (_("Risk Accepted"), risk_accepted),
        6: (_("Closed"), closed),
        7: (_("Under Review"), under_review),
    }

    def __init__(self, *args, **kwargs):
        kwargs["choices"] = [
            (key, value[0]) for key, value in six.iteritems(self.options)]
        super().__init__(*args, **kwargs)

    def filter(self, qs, value):
        earliest_finding = get_earliest_finding(qs)
        if earliest_finding is not None:
            start_date = datetime.combine(
                earliest_finding.date, datetime.min.time()).replace(tzinfo=tzinfo())
            self.start_date = truncate_timezone_aware(start_date - timedelta(days=1))
            self.end_date = truncate_timezone_aware(now() + timedelta(days=1))
        try:
            value = int(value)
        except (ValueError, TypeError):
            value = None
        return self.options[value][1](self, qs, self.field_name)


class FindingSLAFilter(ChoiceFilter):
    def any(self, qs, name):
        return qs

    def sla_satisfied(self, qs, name):
        # return findings that have an sla expiration date after today or no sla expiration date
        return qs.filter(Q(sla_expiration_date__isnull=True) | Q(sla_expiration_date__gt=now().date()))

    def sla_violated(self, qs, name):
        # return active findings that have an sla expiration date before today
        return qs.filter(
            Q(
                active=True,
                false_p=False,
                duplicate=False,
                out_of_scope=False,
                risk_accepted=False,
                is_mitigated=False,
                mitigated=None,
            ) & Q(sla_expiration_date__lt=now().date()),
        )

    options = {
        None: (_("Any"), any),
        0: (_("False"), sla_satisfied),
        1: (_("True"), sla_violated),
    }

    def __init__(self, *args, **kwargs):
        kwargs["choices"] = [
            (key, value[0]) for key, value in six.iteritems(self.options)]
        super().__init__(*args, **kwargs)

    def filter(self, qs, value):
        try:
            value = int(value)
        except (ValueError, TypeError):
            value = None
        return self.options[value][1](self, qs, self.field_name)


class FindingHasJIRAFilter(ChoiceFilter):
    def no_jira(self, qs, name):
        return qs.filter(Q(jira_issue=None) & Q(finding_group__jira_issue=None))

    def any_jira(self, qs, name):
        return qs.filter(~Q(jira_issue=None) | ~Q(finding_group__jira_issue=None))

    def all_items(self, qs, name):
        return qs

    options = {
        0: (_("Yes"), any_jira),
        1: (_("No"), no_jira),
    }

    def __init__(self, *args, **kwargs):
        kwargs["choices"] = [
            (key, value[0]) for key, value in six.iteritems(self.options)]
        super().__init__(*args, **kwargs)

    def filter(self, qs, value):
        try:
            value = int(value)
        except (ValueError, TypeError):
            return self.all_items(qs, self.field_name)

        return self.options[value][1](self, qs, self.field_name)


class ProductSLAFilter(ChoiceFilter):
    def any(self, qs, name):
        return qs

    @staticmethod
    def _has_overdue_finding():
        # Match Product.violates_sla() without loading every product before pagination.
        return Exists(Finding.objects.filter(
            test__engagement__product_id=OuterRef("pk"),
            active=True,
            sla_expiration_date__lt=now().date(),
        ))

    def sla_satisfied(self, qs, name):
        return qs.filter(~self._has_overdue_finding())

    def sla_violated(self, qs, name):
        return qs.filter(self._has_overdue_finding())

    options = {
        None: (_("Any"), any),
        0: (_("False"), sla_satisfied),
        1: (_("True"), sla_violated),
    }

    def __init__(self, *args, **kwargs):
        kwargs["choices"] = [
            (key, value[0]) for key, value in six.iteritems(self.options)]
        super().__init__(*args, **kwargs)

    def filter(self, qs, value):
        try:
            value = int(value)
        except (ValueError, TypeError):
            value = None
        return self.options[value][1](self, qs, self.field_name)


def get_earliest_finding(queryset=None):
    if queryset is None:  # don't to 'if not queryset' which will trigger the query
        queryset = Finding.objects.all()

    try:
        EARLIEST_FINDING = queryset.earliest("date")
    except (Finding.DoesNotExist, Endpoint_Status.DoesNotExist):
        EARLIEST_FINDING = None
    return EARLIEST_FINDING


def cwe_options(queryset):
    cwe = {}
    cwe = dict([cwe, cwe]
                for cwe in queryset.order_by().values_list("cwe", flat=True).distinct()
                if isinstance(cwe, int) and cwe is not None and cwe > 0)
    cwe = collections.OrderedDict(sorted(cwe.items()))
    return list(cwe.items())


def query_has_multivalued_join(query):
    """
    Whether the outer query joins a to-many relation, so one base row can come back several times.

    A reverse foreign key or a many-to-many hop is a Join whose ``join_field`` is the reverse
    side of a non-unique field (Django's PathInfo marks the same hop ``m2m``). Subqueries such as
    Exists() keep their joins in their own query, and a GROUP BY already returns one row per group.
    """
    if query.distinct or query.group_by is not None:
        return False
    for alias, join in query.alias_map.items():
        join_field = getattr(join, "join_field", None)
        if not query.alias_refcount.get(alias) or not isinstance(join_field, ForeignObjectRel):
            continue
        if not join_field.field.unique:
            return True
    return False


def order_with_pk_tiebreak(queryset):
    """
    End a list queryset's ordering on the primary key (ascending) unless a term already is the pk.

    LIMIT/OFFSET over a sort key that repeats (title, severity, date, an aggregated reviewer) leaves the
    order of tied rows to Postgres. A plain ``ORDER BY ... LIMIT`` is a top-N sort, and two pages of it
    can disagree on where the ties fall, so a row can appear on both or on neither; with no ORDER BY at
    all (``o=`` clears the ordering) every page is a separate unordered scan. The pk makes every page
    boundary stable, so an empty ordering becomes pk order.

    Apply this where a list is paginated, not inside a filterset: filtersets also feed ``.values()``
    aggregations, and an explicit ORDER BY column joins their GROUP BY.
    """
    query = queryset.query
    ordering = list(query.order_by) or (list(queryset.model._meta.ordering or ()) if query.default_ordering else [])
    pk_names = {"pk", queryset.model._meta.pk.name, queryset.model._meta.pk.attname}
    for term in ordering:
        name = term.lstrip("-") if isinstance(term, str) else getattr(getattr(term, "expression", term), "name", None)
        if name in pk_names:
            return queryset
    return queryset.order_by(*ordering, "pk")


class DojoFilter(FilterSet):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)

        for field in ["tags", "test__tags", "test__engagement__tags", "test__engagement__product__tags",
                        "not_tags", "not_test__tags", "not_test__engagement__tags", "not_test__engagement__product__tags"]:
            if field in self.form.fields:
                tags_filter = self.filters["tags"]
                model = tags_filter.model

                self.form.fields[field] = model._meta.get_field("tags").formfield()
                # we defer applying the select2 autocomplete because there can be multiple forms on the same page
                # and form.js would then apply select2 multiple times, resulting in duplicated fields
                # the initialization now happens in filter_js_snippet.html
                self.form.fields[field].widget.tag_options += tagulous.models.options.TagOptions(autocomplete_settings={"width": "200px", "defer": True})
                tagged_model, exclude = get_tags_model_from_field_name(field)
                if tagged_model:  # only if not the normal tags field
                    self.form.fields[field].label = get_tags_label_from_model(tagged_model)
                    self.form.fields[field].autocomplete_tags = tagged_model.tags.tag_model.objects.all().order_by("name")

                if exclude:
                    self.form.fields[field].label = "Not " + self.form.fields[field].label

        limit_tag_choices(self.form)

    def filter_queryset(self, queryset):
        qs = super().filter_queryset(queryset)
        if hasattr(self, "form") and hasattr(self.form, "cleaned_data"):
            for name, f in self.filters.items():
                if not getattr(f, "multiplies_rows", True):
                    # Exists()-based tag filters (TagExistsFilterMixin) never duplicate base rows
                    # themselves. They used to bring a DISTINCT along with them, though, and that
                    # DISTINCT also covered any other to-many join in the query, so keep it in
                    # exactly that case.
                    if self.form.cleaned_data.get(name) not in EMPTY_VALUES and query_has_multivalued_join(qs.query):
                        return qs.distinct()
                    continue
                field_name = getattr(f, "field_name", "") or ""
                # Only apply distinct for tag lookups that can duplicate base rows
                if "tags__name" in field_name:
                    value = self.form.cleaned_data.get(name, None)
                    if value not in (None, "", [], (), {}):
                        lookup_expr = getattr(f, "lookup_expr", None)
                        is_exclude = getattr(f, "exclude", False)
                        needs_distinct = (
                            is_exclude
                            or lookup_expr in {
                                "in",
                                "contains",
                                "icontains",
                                "startswith",
                                "istartswith",
                                "endswith",
                                "iendswith",
                            }
                        )
                        # exact/iexact typically won't duplicate rows
                        if needs_distinct:
                            return qs.distinct()
        return qs


def get_tags_model_from_field_name(field):
    exclude = False
    if field.startswith("not_"):
        field = field.replace("not_", "")
        exclude = True
    try:
        parts = field.split("__")
        model_name = parts[-2]
        return apps.get_model(f"dojo.{model_name}", require_ready=True), exclude
    except Exception:
        return None, exclude


def get_tags_label_from_model(model):
    if model:
        if model is Product_Type:
            return labels.ORG_FILTERS_TAGS_LABEL
        if model is Product:
            return labels.ASSET_FILTERS_TAGS_LABEL
        return f"Tags ({model.__name__.title()})"
    return "Tags (Unknown)"


# The finding filters a system setting switches on. A filterset class declares them whatever the settings
# say, and each instance drops the ones its settings have off (``drop_disabled_finding_filters``): a class
# body runs once per process, so a setting read there would be whatever the first database to answer said.
FINDING_JIRA_FILTERS = ("has_jira_issue", "jira_creation", "jira_change", "jira_issue__jira_key", "has_any_jira_issue")
FINDING_GROUP_FILTERS = ("has_finding_group", "finding_group", "finding_group__name", "finding_group__name_contains")
FINDING_GROUP_JIRA_FILTERS = ("has_jira_group_issue",)


def drop_disabled_finding_filters(filterset):
    """
    Remove the finding filters whose system setting is off from ``filterset.filters`` and from its form.

    Both are the instance's own copies. The filters and form fields left, and their order, are what declaring
    the filters only while the setting is on produced.
    """
    jira = get_system_setting("enable_jira")
    groups = is_finding_groups_enabled()
    disabled = []
    if not jira:
        disabled.extend(FINDING_JIRA_FILTERS)
    if not groups:
        disabled.extend(FINDING_GROUP_FILTERS)
    if not (jira and groups):
        disabled.extend(FINDING_GROUP_JIRA_FILTERS)
    to_end = []
    if jira and not groups:
        # Meta.fields lists has_any_jira_issue only when finding groups are on too. Without them it is a
        # declared filter outside Meta.fields, and those follow the Meta.fields ones in declaration order.
        in_meta = set(type(filterset).get_fields()) - {"has_any_jira_issue"}
        to_end = [name for name in filterset.declared_filters if name not in in_meta]
    # DojoFilter.__init__ has built the form from the filters already, so it needs the same treatment.
    for names in (filterset.filters, filterset.form.fields):
        for name in disabled:
            names.pop(name, None)
        for name in to_end:
            if name in names:
                names[name] = names.pop(name)


def get_finding_filterset_fields(*, metrics=False, similar=False, filter_string_matching=False, all_features=False):
    """
    The ``Meta.fields`` of the finding filtersets.

    ``all_features`` lists every setting-gated field without reading a setting, for a class body; the instance
    then drops what its settings turn off (``drop_disabled_finding_filters``).
    """
    jira = all_features or get_system_setting("enable_jira")
    groups = all_features or is_finding_groups_enabled()
    fields = []

    if similar:
        fields.extend([
            "id",
            "hash_code",
        ])

    fields.extend(["title", "component_name", "component_version"])

    if metrics:
        fields.extend([
            "start_date",
            "end_date",
        ])

    fields.extend([
        "date",
        "cwe",
        "severity",
        "last_reviewed",
        "last_status_update",
        "mitigated",
        "reporter",
        "reviewers",
    ])

    if filter_string_matching:
        fields.extend([
            "reporter",
            "reviewers",
            "test__engagement__product__prod_type__name",
            "test__engagement__product__name",
            "test__engagement__name",
            "test__title",
        ])
    else:
        fields.extend([
            "reporter",
            "reviewers",
            "test__engagement__product__prod_type",
            "test__engagement__product",
            "test__engagement",
            "test",
        ])

    fields.extend([
        "test__test_type",
        "test__engagement__version",
        "test__version",
        "endpoints",
        "status",
        "active",
        "verified",
        "duplicate",
        "is_mitigated",
        "out_of_scope",
        "false_p",
        "has_component",
        "has_notes",
        "file_path",
        "unique_id_from_tool",
        "vuln_id_from_tool",
        "service",
        "epss_score",
        "epss_score_range",
        "epss_percentile",
        "epss_percentile_range",
        "known_exploited",
        "ransomware_used",
        "kev_date",
        "kev_before",
        "kev_after",
        "fix_available",
    ])

    if similar:
        fields.extend([
            "id",
        ])

    fields.extend([
        "param",
        "payload",
        "risk_acceptance",
    ])

    if jira:
        fields.extend([
            "has_jira_issue",
            "jira_creation",
            "jira_change",
            "jira_issue__jira_key",
        ])

    if groups:
        if filter_string_matching:
            fields.extend([
                "has_finding_group",
                "finding_group__name",
            ])
        else:
            fields.extend([
                "has_finding_group",
                "finding_group",
            ])

        if jira:
            fields.extend([
                "has_jira_group_issue",
                "has_any_jira_issue",
            ])

    return fields


def filter_endpoints_base(queryset, name, value, statuses=None, host=None):
    """
    Apply `endpoints` filter, and if location_status or host
    are present, combine them on the same row.
    """
    filters_kwargs = {"locations__location": value}
    if statuses:
        filters_kwargs["locations__status__in"] = statuses
    if host:
        filters_kwargs["locations__location__url__host__icontains"] = host

    return queryset.filter(**filters_kwargs)


def filter_location_os_base(queryset, name, value, statuses=None, host=None, endpoint_id=None):
    """
    Apply `location_os` filter (the host OS a scanner reported for a finding's location), and if location_status,
    host or endpoints are present, combine them on the same row. Uses Exists() so a finding with several matching
    hosts is returned once.
    """
    filters_kwargs = {"locations__relationship_data__os__icontains": value}
    if endpoint_id:
        filters_kwargs["locations__location"] = endpoint_id
    if statuses:
        filters_kwargs["locations__status__in"] = statuses
    if host:
        filters_kwargs["locations__location__url__host__icontains"] = host

    return queryset.filter(Exists(queryset.model.objects.filter(pk=OuterRef("pk"), **filters_kwargs)))


def filter_endpoints_host_base(queryset, name, value, statuses=None, endpoint_id=None):
    """
    Apply `endpoints__host` filter, and if endpoints or location_status
    are present, combine them on the same row.
    """
    filters_kwargs = {"locations__location__url__host__icontains": value}
    if endpoint_id:
        filters_kwargs["locations__location"] = endpoint_id
    if statuses:
        filters_kwargs["locations__status__in"] = statuses

    return queryset.filter(**filters_kwargs)


class FindingTagFilter(DojoFilter):
    tag = CharFilter(
        field_name="tags__name",
        lookup_expr="icontains",
        label="Tag name contains",
        help_text="Search for tags on a Finding that contain a given pattern")
    tags = ModelMultipleChoiceFilter(
        field_name="tags__name",
        to_field_name="name",
        queryset=Finding.tags.tag_model.objects.all().order_by("name"),
        help_text="Filter Findings by the selected tags (OR logic)",
    )

    tags_and = ModelMultipleChoiceFilter(
        field_name="tags__name",
        to_field_name="name",
        queryset=Finding.tags.tag_model.objects.all().order_by("name"),
        help_text="Filter Findings by the selected tags (AND logic)",
        label="Tags (AND)",
        conjoined=True,
    )

    test__tags = ModelMultipleChoiceFilter(
        field_name="test__tags__name",
        to_field_name="name",
        queryset=Test.tags.tag_model.objects.all().order_by("name"),
        help_text="Filter Findings by the selected Test tags (OR logic)",
        label="Test Tags",
    )

    test__tags_and = ModelMultipleChoiceFilter(
        field_name="test__tags__name",
        to_field_name="name",
        queryset=Test.tags.tag_model.objects.all().order_by("name"),
        help_text="Filter Findings by the selected Test tags (AND logic)",
        label="Test Tags (AND)",
        conjoined=True,
    )

    test__engagement__tags = ModelMultipleChoiceFilter(
        field_name="test__engagement__tags__name",
        to_field_name="name",
        queryset=Engagement.tags.tag_model.objects.all().order_by("name"),
        help_text="Filter Findings by the selected Engagement tags (OR logic)",
        label="Engagement Tags",
    )

    test__engagement__tags_and = ModelMultipleChoiceFilter(
        field_name="test__engagement__tags__name",
        to_field_name="name",
        queryset=Engagement.tags.tag_model.objects.all().order_by("name"),
        help_text="Filter Findings by the selected Engagement tags (AND logic)",
        label="Engagement Tags (AND)",
        conjoined=True,
    )

    test__engagement__product__tags = ModelMultipleChoiceFilter(
        field_name="test__engagement__product__tags__name",
        to_field_name="name",
        queryset=Product.tags.tag_model.objects.all().order_by("name"),
        help_text="Filter Findings by the selected Product tags (OR logic)",
        label="Product Tags",
    )

    test__engagement__product__tags_and = ModelMultipleChoiceFilter(
        field_name="test__engagement__product__tags__name",
        to_field_name="name",
        queryset=Product.tags.tag_model.objects.all().order_by("name"),
        help_text=labels.ASSET_FILTERS_TAGS_ASSET_AND_HELP,
        label=labels.ASSET_FILTERS_TAGS_ASSET_AND_LABEL,
        conjoined=True,
    )

    not_tags = ModelMultipleChoiceFilter(
        field_name="tags__name",
        to_field_name="name",
        queryset=Finding.tags.tag_model.objects.all().order_by("name"),
        help_text="Search for tags on a Finding that contain a given pattern, and exclude them",
        exclude=True)
    not_test__tags = ModelMultipleChoiceFilter(
        field_name="test__tags__name",
        to_field_name="name",
        label="Test without tags",
        queryset=Test.tags.tag_model.objects.all().order_by("name"),
        help_text="Search for tags on a Test that contain a given pattern, and exclude them",
        exclude=True)
    not_test__engagement__tags = ModelMultipleChoiceFilter(
        field_name="test__engagement__tags__name",
        to_field_name="name",
        label="Engagement without tags",
        queryset=Engagement.tags.tag_model.objects.all().order_by("name"),
        help_text="Search for tags on a Engagement that contain a given pattern, and exclude them",
        exclude=True)
    not_test__engagement__product__tags = ModelMultipleChoiceFilter(
        field_name="test__engagement__product__tags__name",
        to_field_name="name",
        label=labels.ASSET_FILTERS_ASSETS_WITHOUT_TAGS_LABEL,
        queryset=Product.tags.tag_model.objects.all().order_by("name"),
        help_text=labels.ASSET_FILTERS_ASSETS_WITHOUT_TAGS_HELP,
        exclude=True)

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)


class FindingTagStringFilter(FilterSet):
    tags_contains = CharFilter(
        label="Finding Tag Contains",
        field_name="tags__name",
        lookup_expr="icontains",
        help_text="Search for tags on a Finding that contain a given pattern")
    tags = CharFilter(
        label="Finding Tag",
        field_name="tags__name",
        lookup_expr="iexact",
        help_text="Search for tags on a Finding that are an exact match")
    test__tags_contains = CharFilter(
        label="Test Tag Contains",
        field_name="test__tags__name",
        lookup_expr="icontains",
        help_text="Search for tags on a Finding that contain a given pattern")
    test__tags = CharFilter(
        label="Test Tag",
        field_name="test__tags__name",
        lookup_expr="iexact",
        help_text="Search for tags on a Finding that are an exact match")
    test__engagement__tags_contains = CharFilter(
        label="Engagement Tag Contains",
        field_name="test__engagement__tags__name",
        lookup_expr="icontains",
        help_text="Search for tags on a Finding that contain a given pattern")
    test__engagement__tags = CharFilter(
        label="Engagement Tag",
        field_name="test__engagement__tags__name",
        lookup_expr="iexact",
        help_text="Search for tags on a Finding that are an exact match")
    test__engagement__product__tags_contains = CharFilter(
        label=labels.ASSET_FILTERS_TAG_ASSET_CONTAINS_LABEL,
        field_name="test__engagement__product__tags__name",
        lookup_expr="icontains",
        help_text=labels.ASSET_FILTERS_TAG_ASSET_CONTAINS_HELP)
    test__engagement__product__tags = CharFilter(
        label=labels.ASSET_FILTERS_TAG_ASSET_LABEL,
        field_name="test__engagement__product__tags__name",
        lookup_expr="iexact",
        help_text=labels.ASSET_FILTERS_TAG_ASSET_HELP)

    not_tags_contains = CharFilter(
        label="Finding Tag Does Not Contain",
        field_name="tags__name",
        lookup_expr="icontains",
        help_text="Search for tags on a Finding that contain a given pattern, and exclude them",
        exclude=True)
    not_tags = CharFilter(
        label="Not Finding Tag",
        field_name="tags__name",
        lookup_expr="iexact",
        help_text="Search for tags on a Finding that are an exact match, and exclude them",
        exclude=True)
    not_test__tags_contains = CharFilter(
        label="Test Tag Does Not Contain",
        field_name="test__tags__name",
        lookup_expr="icontains",
        help_text="Search for tags on a Test that contain a given pattern, and exclude them",
        exclude=True)
    not_test__tags = CharFilter(
        label="Not Test Tag",
        field_name="test__tags__name",
        lookup_expr="iexact",
        help_text="Search for tags on a Test that are an exact match, and exclude them",
        exclude=True)
    not_test__engagement__tags_contains = CharFilter(
        label="Engagement Tag Does Not Contain",
        field_name="test__engagement__tags__name",
        lookup_expr="icontains",
        help_text="Search for tags on a Engagement that contain a given pattern, and exclude them",
        exclude=True)
    not_test__engagement__tags = CharFilter(
        label="Not Engagement Tag",
        field_name="test__engagement__tags__name",
        lookup_expr="iexact",
        help_text="Search for tags on a Engagement that are an exact match, and exclude them",
        exclude=True)
    not_test__engagement__product__tags_contains = CharFilter(
        label=labels.ASSET_FILTERS_TAG_NOT_CONTAIN_LABEL,
        field_name="test__engagement__product__tags__name",
        lookup_expr="icontains",
        help_text=labels.ASSET_FILTERS_TAG_NOT_CONTAIN_HELP,
        exclude=True)
    not_test__engagement__product__tags = CharFilter(
        label=labels.ASSET_FILTERS_TAG_NOT_LABEL,
        field_name="test__engagement__product__tags__name",
        lookup_expr="iexact",
        help_text=labels.ASSET_FILTERS_TAG_NOT_HELP,
        exclude=True)

    def delete_tags_from_form(self, tag_list: list):
        for tag in tag_list:
            self.form.fields.pop(tag, None)

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)


class DateRangeFilter(ChoiceFilter):
    options = {
        None: (_("Any date"), lambda qs, _: qs.all()),
        1: (_("Today"), lambda qs, name: qs.filter(**{
            f"{name}__year": now().year,
            f"{name}__month": now().month,
            f"{name}__day": now().day,
        })),
        2: (_("Past 7 days"), lambda qs, name: qs.filter(**{
            f"{name}__gte": truncate_timezone_aware(now() - timedelta(days=7)),
            f"{name}__lt": truncate_timezone_aware(now() + timedelta(days=1)),
        })),
        3: (_("Past 30 days"), lambda qs, name: qs.filter(**{
            f"{name}__gte": truncate_timezone_aware(now() - timedelta(days=30)),
            f"{name}__lt": truncate_timezone_aware(now() + timedelta(days=1)),
        })),
        4: (_("Past 90 days"), lambda qs, name: qs.filter(**{
            f"{name}__gte": truncate_timezone_aware(now() - timedelta(days=90)),
            f"{name}__lt": truncate_timezone_aware(now() + timedelta(days=1)),
        })),
        5: (_("Current month"), lambda qs, name: qs.filter(**{
            f"{name}__year": now().year,
            f"{name}__month": now().month,
        })),
        6: (_("Current year"), lambda qs, name: qs.filter(**{
            f"{name}__year": now().year,
        })),
        7: (_("Past year"), lambda qs, name: qs.filter(**{
            f"{name}__gte": truncate_timezone_aware(now() - timedelta(days=365)),
            f"{name}__lt": truncate_timezone_aware(now() + timedelta(days=1)),
        })),
    }

    def __init__(self, *args, **kwargs):
        kwargs["choices"] = [
            (key, value[0]) for key, value in six.iteritems(self.options)]
        super().__init__(*args, **kwargs)

    def filter(self, qs, value):
        try:
            value = int(value)
        except (ValueError, TypeError):
            value = None
        return self.options[value][1](qs, self.field_name)


class DateRangeOmniFilter(ChoiceFilter):
    options = {
        None: (_("Any date"), lambda qs, _: qs.all()),
        1: (_("Today"), lambda qs, name: qs.filter(**{
            f"{name}__year": now().year,
            f"{name}__month": now().month,
            f"{name}__day": now().day,
        })),
        2: (_("Next 7 days"), lambda qs, name: qs.filter(**{
            f"{name}__gte": truncate_timezone_aware(now() + timedelta(days=1)),
            f"{name}__lt": truncate_timezone_aware(now() + timedelta(days=7)),
        })),
        3: (_("Next 30 days"), lambda qs, name: qs.filter(**{
            f"{name}__gte": truncate_timezone_aware(now() + timedelta(days=1)),
            f"{name}__lt": truncate_timezone_aware(now() + timedelta(days=30)),
        })),
        4: (_("Next 90 days"), lambda qs, name: qs.filter(**{
            f"{name}__gte": truncate_timezone_aware(now() + timedelta(days=1)),
            f"{name}__lt": truncate_timezone_aware(now() + timedelta(days=90)),
        })),
        5: (_("Past 7 days"), lambda qs, name: qs.filter(**{
            f"{name}__gte": truncate_timezone_aware(now() - timedelta(days=7)),
            f"{name}__lt": truncate_timezone_aware(now() + timedelta(days=1)),
        })),
        6: (_("Past 30 days"), lambda qs, name: qs.filter(**{
            f"{name}__gte": truncate_timezone_aware(now() - timedelta(days=30)),
            f"{name}__lt": truncate_timezone_aware(now() + timedelta(days=1)),
        })),
        7: (_("Past 90 days"), lambda qs, name: qs.filter(**{
            f"{name}__gte": truncate_timezone_aware(now() - timedelta(days=90)),
            f"{name}__lt": truncate_timezone_aware(now() + timedelta(days=1)),
        })),
        8: (_("Current month"), lambda qs, name: qs.filter(**{
            f"{name}__year": now().year,
            f"{name}__month": now().month,
        })),
        9: (_("Past year"), lambda qs, name: qs.filter(**{
            f"{name}__gte": truncate_timezone_aware(now() - timedelta(days=365)),
            f"{name}__lt": truncate_timezone_aware(now() + timedelta(days=1)),
        })),
        10: (_("Current year"), lambda qs, name: qs.filter(**{
            f"{name}__year": now().year,
        })),
        11: (_("Next year"), lambda qs, name: qs.filter(**{
            f"{name}__gte": truncate_timezone_aware(now() + timedelta(days=1)),
            f"{name}__lt": truncate_timezone_aware(now() + timedelta(days=365)),
        })),
    }

    def __init__(self, *args, **kwargs):
        kwargs["choices"] = [
            (key, value[0]) for key, value in six.iteritems(self.options)]
        super().__init__(*args, **kwargs)

    def filter(self, qs, value):
        try:
            value = int(value)
        except (ValueError, TypeError):
            value = None
        return self.options[value][1](qs, self.field_name)


class ReportBooleanFilter(ChoiceFilter):
    options = {
        None: (_("Either"), lambda qs, _: qs.all()),
        1: (_("Yes"), lambda qs, name: qs.filter(**{
            f"{name}": True,
        })),
        2: (_("No"), lambda qs, name: qs.filter(**{
            f"{name}": False,
        })),
    }

    def __init__(self, *args, **kwargs):
        kwargs["choices"] = [
            (key, value[0]) for key, value in six.iteritems(self.options)]
        super().__init__(*args, **kwargs)

    def filter(self, qs, value):
        try:
            value = int(value)
        except (ValueError, TypeError):
            value = None
        return self.options[value][1](qs, self.field_name)


class ReportRiskAcceptanceFilter(ChoiceFilter):

    def any(self, qs, name):
        return qs.all()

    def accepted(self, qs, name):
        # return qs.filter(risk_acceptance__isnull=False)
        return qs.filter(ACCEPTED_FINDINGS_QUERY)

    def not_accepted(self, qs, name):
        return qs.filter(NOT_ACCEPTED_FINDINGS_QUERY)

    def was_accepted(self, qs, name):
        return qs.filter(WAS_ACCEPTED_FINDINGS_QUERY)

    options = {
        None: (_("Either"), any),
        1: (_("Yes"), accepted),
        2: (_("No"), not_accepted),
        3: (_("Expired"), was_accepted),
    }

    def __init__(self, *args, **kwargs):
        kwargs["choices"] = [
            (key, value[0]) for key, value in six.iteritems(self.options)]
        super().__init__(*args, **kwargs)

    def filter(self, qs, value):
        try:
            value = int(value)
        except (ValueError, TypeError):
            value = None
        return self.options[value][1](self, qs, self.field_name)


class ExistsRiskAcceptanceFilter(ReportRiskAcceptanceFilter):

    """
    ReportRiskAcceptanceFilter whose "Expired" (WAS_ACCEPTED) branch uses Exists() instead of a
    row-multiplying join over the risk_acceptance m2m, so a finding queryset filtered by it does not
    need a query-wide DISTINCT. The Yes/No branches already filter the scalar ``risk_accepted`` field
    via ACCEPTED/NOT_ACCEPTED queries and never multiply, so they are left to the parent.
    """

    def was_accepted(self, qs, name):
        return qs.filter(
            Exists(Finding.objects.filter(WAS_ACCEPTED_FINDINGS_QUERY, pk=OuterRef("pk"))),
        )

    def filter(self, qs, value):
        # ReportRiskAcceptanceFilter.options captured the *parent's* was_accepted function object at
        # class-definition time, so overriding the method alone is bypassed -- options[3] still points
        # at the parent's row-multiplying join. Dispatch the "Expired" (3) choice to our Exists()
        # override explicitly; the other choices (Either/Yes/No) are non-multiplying, so defer to super.
        try:
            choice = int(value)
        except (ValueError, TypeError):
            choice = None
        if choice == 3:
            return self.was_accepted(qs, self.field_name)
        return super().filter(qs, value)


class MultivaluedOrderingFilter(OrderingFilter):

    """
    OrderingFilter that orders by an aggregate for to-many fields.

    Ordering by a reverse-FK / M2M field (e.g. ``found_by``, ``reviewers``) joins the relation and
    emits one row per related object, duplicating the base row. ``ApiFindingFilter`` no longer applies
    a blanket ``.distinct()`` (the multiplying value filters were rewritten as Exists()), so to keep
    ordering by those fields from re-introducing duplicates we order by ``Min(field)`` instead, which
    collapses to a single representative value per base row (adds a GROUP BY on the pk). Only paid for
    when the user actually sorts by one of ``multivalued_fields``.
    """

    def __init__(self, *args, **kwargs):
        self.multivalued_fields = set(kwargs.pop("multivalued_fields", ()))
        super().__init__(*args, **kwargs)

    def filter(self, qs, value):
        if not value:
            return qs

        ordering = []
        for param in value:
            ordering_param = self.get_ordering_value(param).strip()
            raw_field = ordering_param.lstrip("-")
            descending = ordering_param.startswith("-")

            order_field = raw_field
            if raw_field in self.multivalued_fields:
                order_field = f"_ord_{raw_field.replace('__', '_')}"
                if order_field not in qs.query.annotations:
                    qs = qs.annotate(**{order_field: Min(raw_field)})

            ordering.append(f"-{order_field}" if descending else order_field)

        return qs.order_by(*ordering)


class MetricsDateRangeFilter(ChoiceFilter):
    def any(self, qs, name):
        earliest_finding = get_earliest_finding(qs)
        if earliest_finding is not None:
            start_date = datetime.combine(
                earliest_finding.date, datetime.min.time()).replace(tzinfo=tzinfo())
            self.start_date = truncate_timezone_aware(start_date - timedelta(days=1))
            self.end_date = truncate_timezone_aware(now() + timedelta(days=1))
            return qs.all()
        return None

    def current_month(self, qs, name):
        self.start_date = datetime(now().year, now().month, 1, 0, 0, 0).replace(tzinfo=tzinfo())
        self.end_date = now()
        return qs.filter(**{
            f"{name}__year": self.start_date.year,
            f"{name}__month": self.start_date.month,
        })

    def current_year(self, qs, name):
        self.start_date = datetime(now().year, 1, 1, 0, 0, 0).replace(tzinfo=tzinfo())
        self.end_date = now()
        return qs.filter(**{
            f"{name}__year": now().year,
        })

    def past_x_days(self, qs, name, days):
        self.start_date = truncate_timezone_aware(now() - timedelta(days=days))
        self.end_date = truncate_timezone_aware(now() + timedelta(days=1))
        return qs.filter(**{
            f"{name}__gte": self.start_date,
            f"{name}__lt": self.end_date,
        })

    def past_seven_days(self, qs, name):
        return self.past_x_days(qs, name, 7)

    def past_thirty_days(self, qs, name):
        return self.past_x_days(qs, name, 30)

    def past_ninety_days(self, qs, name):
        return self.past_x_days(qs, name, 90)

    def past_six_months(self, qs, name):
        return self.past_x_days(qs, name, 183)

    def past_year(self, qs, name):
        return self.past_x_days(qs, name, 365)

    options = {
        None: (_("Past 30 days"), past_thirty_days),
        1: (_("Past 7 days"), past_seven_days),
        2: (_("Past 90 days"), past_ninety_days),
        3: (_("Current month"), current_month),
        4: (_("Current year"), current_year),
        5: (_("Past 6 Months"), past_six_months),
        6: (_("Past year"), past_year),
        7: (_("Any date"), any),
    }

    def __init__(self, *args, **kwargs):
        kwargs["choices"] = [
            (key, value[0]) for key, value in six.iteritems(self.options)]
        super().__init__(*args, **kwargs)

    def filter(self, qs, value):
        if value == 8:
            return qs
        earliest_finding = get_earliest_finding(qs)
        if earliest_finding is not None:
            start_date = datetime.combine(
                earliest_finding.date, datetime.min.time()).replace(tzinfo=tzinfo())
            self.start_date = truncate_timezone_aware(start_date - timedelta(days=1))
            self.end_date = truncate_timezone_aware(now() + timedelta(days=1))
        try:
            value = int(value)
        except (ValueError, TypeError):
            value = None
        return self.options[value][1](self, qs, self.field_name)


class ApiDojoMetaFilter(DojoFilter):
    name_case_insensitive = CharFilter(field_name="name", lookup_expr="iexact")
    value_case_insensitive = CharFilter(field_name="value", lookup_expr="iexact")
    endpoint = NumberFilter(field_name="location__products__id", lookup_expr="exact")

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        # TODO: Delete this after the move to Locations
        if not locations_enabled():
            self.filters["endpoint"] = NumberFilter(field_name="endpoint", lookup_expr="exact")

    class Meta:
        model = DojoMeta
        fields = [
            "id",
            "product",
            "endpoint",
            "location",
            "finding",
            "name",
            "value",
        ]


class PercentageRangeFilter(RangeFilter):
    def filter(self, qs, value):
        if value is not None:
            start = value.start / decimal.Decimal("100.0") if value.start else None
            stop = value.stop / decimal.Decimal("100.0") if value.stop else None
            value = slice(start, stop)
        return super().filter(qs, value)


class PercentageFilter(NumberFilter):
    def __init__(self, *args, **kwargs):
        kwargs["method"] = self.filter_percentage
        super().__init__(*args, **kwargs)

    def filter_percentage(self, queryset, name, value):
        value /= decimal.Decimal("100.0")
        # Provide some wiggle room for filtering since the UI rounds to two places (and because floats):
        # a user may enter 0.15, but we'll return everything in [0.0015, 0.0016).
        # To do this, add to our value 1^(whatever the exponent for our least significant digit place is), but ensure
        # that the exponent is at MOST the ten thousandths place so we don't show a range of e.g. [0.2, 0.3).
        exponent = min(value.normalize().as_tuple().exponent, -4)
        max_val = value + decimal.Decimal(f"1E{exponent}")
        lookup_kwargs = {
            f"{name}__gte": value,
            f"{name}__lt": max_val}
        return queryset.filter(**lookup_kwargs)


class MetricsEndpointFilterHelper(FilterSet):
    start_date = DateFilter(field_name="date", label="Start Date", lookup_expr=("gt"))
    end_date = DateFilter(field_name="date", label="End Date", lookup_expr=("lt"))
    date = MetricsDateRangeFilter()
    finding__test__engagement__version = CharFilter(lookup_expr="icontains", label="Engagement Version")
    finding__severity = MultipleChoiceFilter(choices=SEVERITY_CHOICES, label="Severity")
    endpoint__host = CharFilter(lookup_expr="icontains", label="Endpoint Host")
    finding_title = CharFilter(lookup_expr="icontains", label="Finding Title")
    tag = CharFilter(field_name="tags__name", lookup_expr="icontains", label="Tag name contains")
    not_tag = CharFilter(field_name="tags__name", lookup_expr="icontains", label="Not tag name contains", exclude=True)


class MetricsEndpointFilter(MetricsEndpointFilterHelper):
    finding__test__engagement__product__prod_type = ModelMultipleChoiceFilter(
        queryset=Product_Type.objects.none(),
        label=labels.ORG_FILTERS_LABEL)
    finding__test__engagement = ModelMultipleChoiceFilter(
        queryset=Engagement.objects.none(),
        label="Engagement")
    endpoint__tags = ModelMultipleChoiceFilter(
        field_name="endpoint__tags__name",
        to_field_name="name",
        label="Endpoint tags",
        queryset=Endpoint.tags.tag_model.objects.all().order_by("name"))
    finding__tags = ModelMultipleChoiceFilter(
        field_name="finding__tags__name",
        to_field_name="name",
        label="Finding tags",
        queryset=Finding.tags.tag_model.objects.all().order_by("name"))
    finding__test__tags = ModelMultipleChoiceFilter(
        field_name="finding__test__tags__name",
        to_field_name="name",
        label="Test tags",
        queryset=Test.tags.tag_model.objects.all().order_by("name"))
    finding__test__engagement__tags = ModelMultipleChoiceFilter(
        field_name="finding__test__engagement__tags__name",
        to_field_name="name",
        label="Engagement tags",
        queryset=Engagement.tags.tag_model.objects.all().order_by("name"))
    finding__test__engagement__product__tags = ModelMultipleChoiceFilter(
        field_name="finding__test__engagement__product__tags__name",
        to_field_name="name",
        label=labels.ASSET_FILTERS_TAGS_ASSET_LABEL,
        queryset=Product.tags.tag_model.objects.all().order_by("name"))
    not_endpoint__tags = ModelMultipleChoiceFilter(
        field_name="endpoint__tags__name",
        to_field_name="name",
        exclude=True,
        label="Endpoint without tags",
        queryset=Endpoint.tags.tag_model.objects.all().order_by("name"))
    not_finding__tags = ModelMultipleChoiceFilter(
        field_name="finding__tags__name",
        to_field_name="name",
        exclude=True,
        label="Finding without tags",
        queryset=Finding.tags.tag_model.objects.all().order_by("name"))
    not_finding__test__tags = ModelMultipleChoiceFilter(
        field_name="finding__test__tags__name",
        to_field_name="name",
        exclude=True,
        label="Test without tags",
        queryset=Test.tags.tag_model.objects.all().order_by("name"))
    not_finding__test__engagement__tags = ModelMultipleChoiceFilter(
        field_name="finding__test__engagement__tags__name",
        to_field_name="name",
        exclude=True,
        label="Engagement without tags",
        queryset=Engagement.tags.tag_model.objects.all().order_by("name"))
    not_finding__test__engagement__product__tags = ModelMultipleChoiceFilter(
        field_name="finding__test__engagement__product__tags__name",
        to_field_name="name",
        exclude=True,
        label=labels.ASSET_FILTERS_WITHOUT_TAGS_LABEL,
        queryset=Product.tags.tag_model.objects.all().order_by("name"))

    def __init__(self, *args, **kwargs):
        if args[0]:
            if args[0].get("start_date", "") or args[0].get("end_date", ""):
                args[0]._mutable = True
                args[0]["date"] = 8
                args[0]._mutable = False

        self.pid = None
        if "pid" in kwargs:
            self.pid = kwargs.pop("pid")

        super().__init__(*args, **kwargs)
        limit_tag_choices(self.form)
        if self.pid:
            del self.form.fields["finding__test__engagement__product__prod_type"]
            self.form.fields["finding__test__engagement"].queryset = Engagement.objects.filter(
                product_id=self.pid,
            ).all()
        else:
            self.form.fields["finding__test__engagement"].queryset = get_authorized_engagements("view").order_by("name")

        if "finding__test__engagement__product__prod_type" in self.form.fields:
            self.form.fields[
                "finding__test__engagement__product__prod_type"].queryset = get_authorized_product_types("view")

    class Meta:
        model = Endpoint_Status
        exclude = ["last_modified", "endpoint", "finding"]


class MetricsEndpointFilterWithoutObjectLookups(MetricsEndpointFilterHelper, FindingTagStringFilter):
    finding__test__engagement__product__prod_type = CharFilter(
        field_name="finding__test__engagement__product__prod_type",
        lookup_expr="iexact",
        label=labels.ORG_FILTERS_NAME_LABEL,
        help_text=labels.ORG_FILTERS_NAME_HELP)
    finding__test__engagement__product__prod_type_contains = CharFilter(
        field_name="finding__test__engagement__product__prod_type",
        lookup_expr="icontains",
        label=labels.ORG_FILTERS_NAME_CONTAINS_LABEL,
        help_text=labels.ORG_FILTERS_NAME_CONTAINS_HELP)
    finding__test__engagement = CharFilter(
        field_name="finding__test__engagement",
        lookup_expr="iexact",
        label="Engagement Name",
        help_text="Search for Engagement names that are an exact match")
    finding__test__engagement_contains = CharFilter(
        field_name="finding__test__engagement",
        lookup_expr="icontains",
        label="Engagement Name Contains",
        help_text="Search for Engagement names that contain a given pattern")
    endpoint__tags_contains = CharFilter(
        label="Endpoint Tag Contains",
        field_name="endpoint__tags__name",
        lookup_expr="icontains",
        help_text="Search for tags on a Endpoint that contain a given pattern")
    endpoint__tags = CharFilter(
        label="Endpoint Tag",
        field_name="endpoint__tags__name",
        lookup_expr="iexact",
        help_text="Search for tags on a Endpoint that are an exact match")
    finding__tags_contains = CharFilter(
        label="Finding Tag Contains",
        field_name="finding__tags__name",
        lookup_expr="icontains",
        help_text="Search for tags on a Finding that contain a given pattern")
    finding__tags = CharFilter(
        label="Finding Tag",
        field_name="finding__tags__name",
        lookup_expr="iexact",
        help_text="Search for tags on a Finding that are an exact match")
    finding__test__tags_contains = CharFilter(
        label="Test Tag Contains",
        field_name="finding__test__tags__name",
        lookup_expr="icontains",
        help_text="Search for tags on a Finding that contain a given pattern")
    finding__test__tags = CharFilter(
        label="Test Tag",
        field_name="finding__test__tags__name",
        lookup_expr="iexact",
        help_text="Search for tags on a Finding that are an exact match")
    finding__test__engagement__tags_contains = CharFilter(
        label="Engagement Tag Contains",
        field_name="finding__test__engagement__tags__name",
        lookup_expr="icontains",
        help_text="Search for tags on a Finding that contain a given pattern")
    finding__test__engagement__tags = CharFilter(
        label="Engagement Tag",
        field_name="finding__test__engagement__tags__name",
        lookup_expr="iexact",
        help_text="Search for tags on a Finding that are an exact match")
    finding__test__engagement__product__tags_contains = CharFilter(
        label=labels.ASSET_FILTERS_TAG_ASSET_CONTAINS_LABEL,
        field_name="finding__test__engagement__product__tags__name",
        lookup_expr="icontains",
        help_text=labels.ASSET_FILTERS_TAG_ASSET_CONTAINS_HELP)
    finding__test__engagement__product__tags = CharFilter(
        label=labels.ASSET_FILTERS_TAG_ASSET_LABEL,
        field_name="finding__test__engagement__product__tags__name",
        lookup_expr="iexact",
        help_text=labels.ASSET_FILTERS_TAG_ASSET_HELP)

    not_endpoint__tags_contains = CharFilter(
        label="Endpoint Tag Does Not Contain",
        field_name="endpoint__tags__name",
        lookup_expr="icontains",
        help_text="Search for tags on a Endpoint that contain a given pattern, and exclude them",
        exclude=True)
    not_endpoint__tags = CharFilter(
        label="Not Endpoint Tag",
        field_name="endpoint__tags__name",
        lookup_expr="iexact",
        help_text="Search for tags on a Endpoint that are an exact match, and exclude them",
        exclude=True)
    not_finding__tags_contains = CharFilter(
        label="Finding Tag Does Not Contain",
        field_name="finding__tags__name",
        lookup_expr="icontains",
        help_text="Search for tags on a Finding that contain a given pattern, and exclude them",
        exclude=True)
    not_finding__tags = CharFilter(
        label="Not Finding Tag",
        field_name="finding__tags__name",
        lookup_expr="iexact",
        help_text="Search for tags on a Finding that are an exact match, and exclude them",
        exclude=True)
    not_finding__test__tags_contains = CharFilter(
        label="Test Tag Does Not Contain",
        field_name="finding__test__tags__name",
        lookup_expr="icontains",
        help_text="Search for tags on a Test that contain a given pattern, and exclude them",
        exclude=True)
    not_finding__test__tags = CharFilter(
        label="Not Test Tag",
        field_name="finding__test__tags__name",
        lookup_expr="iexact",
        help_text="Search for tags on a Test that are an exact match, and exclude them",
        exclude=True)
    not_finding__test__engagement__tags_contains = CharFilter(
        label="Engagement Tag Does Not Contain",
        field_name="finding__test__engagement__tags__name",
        lookup_expr="icontains",
        help_text="Search for tags on a Engagement that contain a given pattern, and exclude them",
        exclude=True)
    not_finding__test__engagement__tags = CharFilter(
        label="Not Engagement Tag",
        field_name="finding__test__engagement__tags__name",
        lookup_expr="iexact",
        help_text="Search for tags on a Engagement that are an exact match, and exclude them",
        exclude=True)
    not_finding__test__engagement__product__tags_contains = CharFilter(
        label=labels.ASSET_FILTERS_TAG_NOT_CONTAIN_LABEL,
        field_name="finding__test__engagement__product__tags__name",
        lookup_expr="icontains",
        help_text=labels.ASSET_FILTERS_TAG_NOT_CONTAIN_HELP,
        exclude=True)
    not_finding__test__engagement__product__tags = CharFilter(
        label=labels.ASSET_FILTERS_TAG_NOT_LABEL,
        field_name="finding__test__engagement__product__tags__name",
        lookup_expr="iexact",
        help_text=labels.ASSET_FILTERS_TAG_NOT_HELP,
        exclude=True)

    def __init__(self, *args, **kwargs):
        if args[0]:
            if args[0].get("start_date", "") or args[0].get("end_date", ""):
                args[0]._mutable = True
                args[0]["date"] = 8
                args[0]._mutable = False
        self.pid = None
        if "pid" in kwargs:
            self.pid = kwargs.pop("pid")
        super().__init__(*args, **kwargs)
        if self.pid:
            del self.form.fields["finding__test__engagement__product__prod_type"]

    class Meta:
        model = Endpoint_Status
        exclude = ["last_modified", "endpoint", "finding"]


class ApiAppAnalysisFilter(DojoFilter):
    tag = CharFilter(field_name="tags__name", lookup_expr="icontains", help_text="Tag name contains")
    tags = CharFieldInFilter(
        field_name="tags__name",
        lookup_expr="in",
        help_text="Comma separated list of exact tags (uses OR for multiple values)")
    tags__and = CharFieldFilterANDExpression(
        field_name="tags__name",
        help_text="Comma separated list of exact tags to match with an AND expression")
    not_tag = CharFilter(field_name="tags__name", lookup_expr="icontains", help_text="Not Tag name contains", exclude="True")
    not_tags = CharFieldInFilter(field_name="tags__name", lookup_expr="in",
                                 help_text="Comma separated list of exact tags not present on model", exclude="True")

    class Meta:
        model = App_Analysis
        fields = ["product", "name", "user", "version"]


class EndpointReportFilter(DojoFilter):
    protocol = CharFilter(lookup_expr="icontains")
    userinfo = CharFilter(lookup_expr="icontains")
    host = CharFilter(lookup_expr="icontains")
    port = NumberFilter()
    path = CharFilter(lookup_expr="icontains")
    query = CharFilter(lookup_expr="icontains")
    fragment = CharFilter(lookup_expr="icontains")
    finding__severity = MultipleChoiceFilter(choices=SEVERITY_CHOICES, label="Severity")
    finding__mitigated = ReportBooleanFilter(label="Finding Mitigated")

    tags = ModelMultipleChoiceFilter(
        field_name="tags__name",
        to_field_name="name",
        queryset=Endpoint.tags.tag_model.objects.all().order_by("name"),
        # label='tags', # doesn't work with tagulous, need to set in __init__ below
    )

    tag = CharFilter(field_name="tags__name", lookup_expr="icontains", label="Tag name contains")

    not_tags = ModelMultipleChoiceFilter(
        field_name="tags__name",
        to_field_name="name",
        exclude=True,
        queryset=Endpoint.tags.tag_model.objects.all().order_by("name"),
        # label='tags', # doesn't work with tagulous, need to set in __init__ below
    )

    not_tag = CharFilter(field_name="tags__name", lookup_expr="icontains", label="Not tag name contains", exclude=True)

    def __init__(self, *args, **kwargs):
        # The product endpoint report covers one product, so only that product's
        # findings are useful choices. Filtering on the product id keeps the
        # option query to one product instead of every finding the user can view.
        self.product = kwargs.pop("product", None)
        super().__init__(*args, **kwargs)
        findings = get_authorized_findings("view")
        if self.product is not None:
            findings = findings.filter(test__engagement__product=self.product)
        self.form.fields["findings"].queryset = findings

    class Meta:
        model = Endpoint
        exclude = ["product"]


# UserFilter lives in dojo/user/ui/filters.py — import from there directly.
# TestImportFilter and TestImportFindingActionFilter live in dojo/test/ui/filters.py and are
# re-exported at the bottom of this module for backward compatibility.


# LogEntryFilter and PgHistoryFilter live in dojo/auditlog/filters.py and are
# re-exported at the bottom of this module for backward compatibility.
# TestTypeFilter lives in dojo/test/ui/filters.py and is re-exported below.


class DevelopmentEnvironmentFilter(DojoFilter):
    name = CharFilter(lookup_expr="icontains")

    o = OrderingFilter(
        # tuple-mapping retains order
        fields=(
            ("name", "name"),
        ),
    )

    class Meta:
        model = Development_Environment
        exclude = []
        include = ("name",)


class NoteTypesFilter(DojoFilter):
    name = CharFilter(lookup_expr="icontains")

    o = OrderingFilter(
        # tuple-mapping retains order
        fields=(
            ("name", "name"),
            ("description", "description"),
            ("is_single", "is_single"),
            ("is_mandatory", "is_mandatory"),
        ),
    )

    class Meta:
        model = Note_Type
        exclude = []
        include = ("name", "is_single", "description")

# ApiUserFilter lives in dojo/user/api/filters.py — import from there directly.
# QuestionnaireFilter, QuestionTypeFilter, QuestionFilter live in dojo/survey/ui/filters.py


import importlib  # noqa: E402

# Backward-compat re-exports for external consumers (e.g. dojo-pro) that still
# import filters from dojo.filters. The filter classes themselves moved into the
# per-module ui/api filter packages. Those modules import dojo.filters base
# classes (DojoFilter, ...) at import time, so eagerly importing them back here
# creates circular imports. Instead expose them lazily via PEP 562 __getattr__,
# which only resolves the target module when the name is actually accessed.
from dojo.auditlog.filters import LogEntryFilter, PgHistoryFilter  # noqa: E402, F401 -- backward compat

_LAZY_FILTER_EXPORTS = {
    "ApiEndpointFilter":                        "dojo.endpoint.api.filters",
    "EndpointFilter":                           "dojo.endpoint.ui.filters",
    "EndpointFilterWithoutObjectLookups":       "dojo.endpoint.ui.filters",
    "ApiEngagementFilter":                      "dojo.engagement.api.filters",
    "EngagementDirectFilter":                   "dojo.engagement.ui.filters",
    "EngagementTestFilter":                     "dojo.engagement.ui.filters",
    "EngagementTestFilterWithoutObjectLookups": "dojo.engagement.ui.filters",
    "ApiFindingFilter":                         "dojo.finding.api.filters",
    "AcceptedFindingFilter":                    "dojo.finding.ui.filters",
    "AcceptedFindingFilterWithoutObjectLookups": "dojo.finding.ui.filters",
    "FindingFilter":                            "dojo.finding.ui.filters",
    "FindingFilterWithoutObjectLookups":        "dojo.finding.ui.filters",
    "ReportFindingFilter":                      "dojo.finding.ui.filters",
    "ReportFindingFilterWithoutObjectLookups":  "dojo.finding.ui.filters",
    "ApiProductFilter":                         "dojo.product.api.filters",
    "ProductFilter":                            "dojo.product.ui.filters",
    "ApiTestFilter":                            "dojo.test.api.filters",
    "UserFilter":                               "dojo.user.ui.filters",
}


def __getattr__(name):
    module_path = _LAZY_FILTER_EXPORTS.get(name)
    if module_path is None:
        msg = f"module 'dojo.filters' has no attribute {name!r}"
        raise AttributeError(msg)
    return getattr(importlib.import_module(module_path), name)
