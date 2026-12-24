"""Template tags for grouping filter form fields by category and showing the active ones."""
import re
from collections import OrderedDict

from django import forms, template
from django.utils.translation import gettext as translate

register = template.Library()

# Field-to-category mappings for the Finding filter forms.
# Fields not listed here fall into an "Other" catch-all group.
FINDING_FIELD_GROUPS = OrderedDict([
    ("Search", [
        "title", "component_name", "component_version",
        "vulnerability_id",
        "file_path", "unique_id_from_tool", "vuln_id_from_tool",
        "endpoints__host",
    ]),
    ("Severity & Risk", [
        "severity", "cwe", "epss_score", "epss_score_range",
        "epss_percentile", "epss_percentile_range",
        "outside_of_sla", "kev_date", "kev_before", "kev_after",
        "known_exploited", "ransomware_used",
    ]),
    ("Status", [
        "status", "active", "verified", "duplicate", "is_mitigated",
        "out_of_scope", "false_p",
        "fix_available", "risk_acceptance", "effort_for_fixing",
        "has_component", "has_notes", "has_finding_group", "has_tags",
        "location_status",
    ]),
    ("Dates", [
        "date", "on", "before", "after",
        "last_reviewed", "last_status_update",
        "mitigated", "mitigated_on", "mitigated_before", "mitigated_after",
        "planned_remediation_date", "planned_remediation_version",
    ]),
    ("Context", [
        "test__engagement__product__prod_type", "test__engagement__product",
        "test__engagement", "test", "test__test_type",
        "test__engagement__version", "test__version",
        "test__engagement__product__lifecycle",
        "reporter", "reviewers", "finding_group",
        "service", "param", "payload", "o",
    ]),
    ("Tags", [
        "tag", "tags", "tags_and",
        "test__tags", "test__tags_and",
        "test__engagement__tags", "test__engagement__tags_and",
        "test__engagement__product__tags", "test__engagement__product__tags_and",
        "not_tags", "not_test__tags",
        "not_test__engagement__tags", "not_test__engagement__product__tags",
    ]),
    ("Integrations", [
        "has_jira_issue", "jira_creation", "jira_change",
        "jira_issue__jira_key", "has_jira_group_issue",
        "has_any_jira_issue", "test_import_finding_action__test_import",
    ]),
])

# Categories that should be expanded by default
DEFAULT_OPEN_GROUPS = {"Search", "Severity & Risk", "Status"}

# Query param that django_filters' OrderingFilter uses for column sorting.
# Sorting is not filtering, so it must not auto-expand the filter panel.
ORDERING_PARAM = "o"


@register.filter
def has_active_filters(form):
    """
    Return True only if a real *filter* is applied to a bound filter form.

    Like Django's ``form.has_changed()`` but ignores the ordering field (``o``).
    Column-header sort links write ``?o=...`` into the same filter form, so
    plain ``has_changed`` treats sorting as filtering and auto-opens the filter
    panel even though the user only sorted a column. Ignoring ``o`` keeps the
    panel closed unless an actual filter value changed.
    """
    if form is None:
        return False
    return bool(set(form.changed_data) - {ORDERING_PARAM})


def _is_finding_filter(form):
    """Check if a form is a Finding-related filter."""
    class_name = type(form).__name__.lower()
    return "finding" in class_name


@register.simple_tag
def get_filter_groups(form):
    """
    Group a filter form's visible fields by category.

    Returns a list of dicts: [{"name": str, "fields": list, "open": bool}, ...]
    For non-Finding filters, returns all fields in a single "Filters" group.

    Usage:
        {% load filter_tags %}
        {% get_filter_groups form as filter_groups %}
        {% for group in filter_groups %}
            {{ group.name }} — {{ group.fields }}
        {% endfor %}

    Pages that render a filter panel without having a filter form -- the search page
    does that for an ``id:`` query -- resolve ``form`` to the empty string, so return
    no groups rather than raising. The classic templates looped over
    ``form.visible_fields`` directly, which failed silently the same way.
    """
    if not hasattr(form, "visible_fields"):
        return []

    visible_fields = list(form.visible_fields())

    if not _is_finding_filter(form):
        return [{"name": "Filters", "fields": visible_fields, "open": True}]

    groups = FINDING_FIELD_GROUPS
    result = []
    assigned = set()

    for group_name, field_names in groups.items():
        group_fields = []
        for field in visible_fields:
            if field.name in field_names:
                group_fields.append(field)
                assigned.add(field.name)
        if group_fields:
            result.append({
                "name": group_name,
                "fields": group_fields,
                "open": group_name in DEFAULT_OPEN_GROUPS,
            })

    # Any remaining fields go to "Other"
    other_fields = [f for f in visible_fields if f.name not in assigned]
    if other_fields:
        result.append({
            "name": "Other",
            "fields": other_fields,
            "open": True,
        })

    return result


# Query params a list page reads that are not filters: paging, page size and sorting.
NOT_A_FILTER = {"page", "page_size", "ordering", ORDERING_PARAM}
# Suffixes django-filter's range and multi widgets add to a field's name in the query string.
_PART_SUFFIX = re.compile(r"_(\d+|min|max|after|before)$")
_START_SUFFIXES = ("_0", "_min", "_after")
_CHIP_VALUE_LENGTH = 40
_NULL_BOOLEAN = {"true": True, "2": True, "True": True, "false": False, "3": False, "False": False}


def _choice_labels(field):
    labels = {}
    for value, label in field.choices:
        if isinstance(label, list | tuple):  # an option group
            labels.update({str(v): str(lbl) for v, lbl in label})
        else:
            labels[str(value)] = str(label)
    return labels


def _display_values(field, values):
    """What a person reads for the values a filter field was given."""
    if isinstance(field, forms.NullBooleanField):
        flags = [_NULL_BOOLEAN[value] for value in values if value in _NULL_BOOLEAN]
        return [translate("Yes") if flag else translate("No") for flag in flags]
    if isinstance(field, forms.BooleanField):
        return [translate("Yes")]
    if isinstance(field, forms.ModelChoiceField):
        key = field.to_field_name or "pk"
        try:
            found = {str(getattr(obj, key)): str(obj) for obj in field.queryset.filter(**{f"{key}__in": values})}
        except (ValueError, TypeError, forms.ValidationError):
            found = {}
        return [found.get(value, value) for value in values]
    if isinstance(field, forms.ChoiceField):
        labels = _choice_labels(field)
        return [labels.get(value, value) for value in values]
    return list(values)


def _shorten(text):
    return text if len(text) <= _CHIP_VALUE_LENGTH else text[: _CHIP_VALUE_LENGTH - 1].rstrip() + "\u2026"


def _url(request, params):
    query = params.urlencode()
    return f"{request.path}?{query}" if query else request.path


@register.simple_tag
def active_filters(request, form, scope=""):
    """
    The filters applied to a list page, as chips a person can remove one at a time.

    Returns ``{"chips": [...], "clear_url": str}``. Each chip has ``label`` (the field's
    label), ``value`` (what it was set to, as the person picked it) and ``remove_url``
    (this page without that filter, back on page one). Paging, page size and sorting are
    not filters, and a field left empty, or a yes/no field left on "unknown", adds no
    chip. ``clear_url`` drops every filter and keeps the page size.

    ``scope`` names, comma separated, the parameters that say whose list this is (an
    asset's endpoints are ``?product=<id>``): they get no chip and Clear filters keeps them.
    """
    scoped = {name.strip() for name in scope.split(",") if name.strip()}
    if not hasattr(form, "fields") or request is None:
        return {"chips": [], "clear_url": ""}
    params = request.GET
    chips = []
    for name, field in form.fields.items():
        if name in NOT_A_FILTER or name in scoped:
            continue
        keys = [key for key in params if key == name or (key.startswith(name) and _PART_SUFFIX.fullmatch(key[len(name):]))]
        given = {key: [value for value in params.getlist(key) if value not in {"", "unknown"}] for key in keys}
        given = {key: values for key, values in given.items() if values}
        if not given:
            continue
        if len(given) == 1 and name in given:
            shown = _display_values(field, given[name])
            if not shown:
                continue
            value = ", ".join(shown)
        else:
            parts = {key: ", ".join(values) for key, values in given.items()}
            starts = [value for key, value in parts.items() if key.endswith(_START_SUFFIXES)]
            ends = [value for key, value in parts.items() if not key.endswith(_START_SUFFIXES)]
            if starts and ends:
                value = translate("%(start)s to %(end)s") % {"start": starts[0], "end": ends[0]}
            elif starts:
                value = translate("from %(value)s") % {"value": starts[0]}
            else:
                value = translate("up to %(value)s") % {"value": ends[0]}
        remaining = params.copy()
        for key in [*keys, "page"]:
            remaining.pop(key, None)
        chips.append({
            "label": str(field.label or name.replace("_", " ").capitalize()),
            "value": _shorten(value),
            "remove_url": _url(request, remaining),
        })
    kept = params.copy()
    for key in list(kept):
        if key != "page_size" and key not in scoped:
            kept.pop(key)
    return {"chips": chips, "clear_url": _url(request, kept)}


@register.simple_tag
def metrics_period(request, form):
    """
    A metrics page's period choices as links, for the period picker in its title bar.

    Returns ``None`` when the form has no ``date`` choice field, otherwise
    ``{"label": <the current period's name, or None>, "options": [{label, url, active}]}``.
    Each link keeps the page's other filters and starts again at page one. The field's
    "---------" placeholder is left out: an empty value means the filter's default period.
    """
    field = getattr(form, "fields", {}).get("date") if request is not None else None
    if field is None or not hasattr(field, "choices"):
        return None
    current = request.GET.get("date", "") or ""
    options = []
    for choice, label in field.choices:
        value = "" if choice is None else str(choice)
        if not value and not str(label).strip("- "):
            continue
        params = request.GET.copy()
        params.pop("page", None)
        if value:
            params["date"] = value
        else:
            params.pop("date", None)
        options.append({"label": str(label), "url": _url(request, params), "active": value == current})
    return {"label": next((option["label"] for option in options if option["active"]), None), "options": options}
