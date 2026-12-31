import base64
import contextlib
import datetime
import logging
import mimetypes
import re
from ast import literal_eval
from itertools import chain
from pathlib import Path

import bleach
import dateutil.relativedelta
import markdown
from bleach.css_sanitizer import CSSSanitizer
from django import template
from django.conf import settings
from django.contrib.auth.models import User
from django.contrib.contenttypes.models import ContentType
from django.contrib.staticfiles import finders
from django.db.models import Case, IntegerField, Sum, Value, When
from django.template.defaultfilters import stringfilter
from django.urls import reverse
from django.utils import formats, timezone
from django.utils.dateparse import parse_date, parse_datetime
from django.utils.html import escape, format_html, format_html_join
from django.utils.safestring import mark_safe
from django.utils.translation import gettext as _

import dojo.utils
from dojo import __docs__, __version__
from dojo.jira import services as jira_services
from dojo.location.feature import locations_enabled
from dojo.models import Benchmark_Product, Check_List, Dojo_User, FileAccessToken, Finding, Product, System_Settings
from dojo.system_settings.behaviour import SETTING_FIELDS
from dojo.system_settings.behaviour import get_setting as get_behaviour_setting
from dojo.utils import get_file_images, get_full_url, get_system_setting, prepare_for_view, schedule_product_grade

logger = logging.getLogger(__name__)

register = template.Library()

# Tags suitable for rendering markdown
markdown_tags = {
    "h1", "h2", "h3", "h4", "h5", "h6",
    "b", "i", "strong", "em", "tt",
    "table", "thead", "th", "tbody", "tr", "td",  # enables markdown.extensions.tables
    "p", "br",
    "pre", "div",  # used for code highlighting
    "span", "blockquote", "code", "hr",
    "ul", "ol", "li", "dd", "dt",
    "img",
    "a",
    "sub", "sup",
    "center",
}

markdown_attrs = {
    "*": ["id"],
    "img": ["src", "alt", "title", "width", "height", "style"],
    "a": ["href", "alt", "target", "title"],
    "span": ["class"],  # used for code highlighting
    "pre": ["class"],  # used for code highlighting
    "div": ["class"],  # used for code highlighting
}

markdown_styles = [
    "background-color",
]

finding_related_action_classes_dict = {
    "reset_finding_duplicate_status": "fa-solid fa-eraser",
    "set_finding_as_original": "fa-brands fa-superpowers",
    "mark_finding_duplicate": "fa-solid fa-copy",
}

finding_related_action_title_dict = {
    "reset_finding_duplicate_status": "Reset duplicate status",
    "set_finding_as_original": "Set as original",
    "mark_finding_duplicate": "Mark as duplicate",
}

supported_thumbnail_file_formats = [
    "apng", "avif", "gif", "jpg",
    "jpeg", "jfif", "pjpeg", "pjp",
    "png", "svg", "webp",
]


@register.filter
def markdown_render(value):
    if value:
        markdown_text = markdown.markdown(value,
                                          extensions=["markdown.extensions.nl2br",
                                                      "markdown.extensions.sane_lists",
                                                      "markdown.extensions.codehilite",
                                                      "markdown.extensions.fenced_code",
                                                      "markdown.extensions.toc",
                                                      "markdown.extensions.tables"])
        return mark_safe(bleach.clean(markdown_text, tags=markdown_tags, attributes=markdown_attrs, css_sanitizer=CSSSanitizer(allowed_css_properties=markdown_styles)))
    return None


@register.filter
def bleach_with_a_tags(message):
    # Create a copy of ALLOWED_ATTRIBUTES to avoid mutating the global
    allowed_attributes = {
        **bleach.ALLOWED_ATTRIBUTES,
        "a": [*bleach.ALLOWED_ATTRIBUTES.get("a", []), "style", "target"],
    }
    return mark_safe(bleach.clean(
        message,
        attributes=allowed_attributes,
        css_sanitizer=CSSSanitizer(allowed_css_properties=["color", "font-weight"])))


def text_shortener(value, length):
    return_value = str(value)
    if len(return_value) > length:
        return_value = return_value[:length] + "..."
    return return_value


@register.filter(name="url_shortener")
def url_shortener(value):
    return text_shortener(value, 80)


@register.filter(name="breadcrumb_shortener")
def breadcrumb_shortener(value):
    return text_shortener(value, 15)


@register.filter(name="get_pwd")
def get_pwd(value):
    return prepare_for_view(value)


@register.filter(name="checklist_status")
def checklist_status(value):
    return Check_List.get_status(value)


@register.simple_tag
def dojo_version():
    version = __version__
    if settings.FOOTER_VERSION:
        version = settings.FOOTER_VERSION
    return f"Version {version}"


@register.simple_tag
def static_v(static_path):
    """
    Cache-busting query value for a static asset.

    Returns the integer mtime of the file under STATIC_ROOT (or
    STATICFILES_DIRS) so any local edit forces a fresh fetch. Falls
    back to the dojo version string when the file isn't found, which
    is enough granularity for release deploys.
    """
    with contextlib.suppress(Exception):
        path = finders.find(static_path)
        if path:
            return str(int(Path(path).stat().st_mtime))
    return __version__.replace(".", "")


@register.simple_tag
def dojo_current_hash():
    """
    Display git commit hash in footer if .git directory exists.

    This uses direct file reading (no GitPython, no subprocesses) for
    negligible performance cost (~0.1ms, 57x faster than GitPython).
    Production images exclude .git via .dockerignore, so they show "release mode".
    See: https://github.com/DefectDojo/django-DefectDojo/issues/13899
    """
    try:
        # Find .git directory (walk up from current file)
        current_dir = Path(__file__).resolve().parent
        git_dir = None
        for parent in [current_dir, *current_dir.parents]:
            candidate = parent / ".git"
            if candidate.exists():
                git_dir = candidate
                break

        if not git_dir:
            return "release mode"

        # Read .git/HEAD to get current commit
        head_file = git_dir / "HEAD"
        if not head_file.exists():
            return "release mode"

        head_content = head_file.read_text().strip()

        if head_content.startswith("ref: "):
            # It's a branch reference like "ref: refs/heads/main"
            ref_path = head_content[5:]  # Remove "ref: " prefix
            ref_file = git_dir / ref_path

            # Try reading from loose ref file first
            if ref_file.exists():
                return ref_file.read_text().strip()[:8]

            # Fallback: check packed-refs (after git gc, refs are packed)
            packed_refs = git_dir / "packed-refs"
            if packed_refs.exists():
                for line in packed_refs.read_text().splitlines():
                    if line.startswith("#") or not line.strip():
                        continue
                    parts = line.split()
                    if len(parts) >= 2 and parts[1] == ref_path:
                        return parts[0][:8]

            return "release mode"
        # It's a direct SHA (detached HEAD)
        return head_content[:8]
    except Exception:
        return "release mode"


@register.simple_tag
def display_date():
    return timezone.localtime(timezone.now()).strftime("%b %d, %Y")


@register.filter
def display_date_with_secs(obj):
    return obj.strftime("%c")


@register.simple_tag
def dojo_docs_url():
    return mark_safe(__docs__)


@register.filter
def content_type(obj):
    if not obj:
        return False
    return ContentType.objects.get_for_model(obj).id


@register.filter
def content_type_str(obj):
    if not obj:
        return False
    return ContentType.objects.get_for_model(obj)


@register.filter(name="remove_string")
def remove_string(string, value):
    return string.replace(value, "")


@register.filter
def percentage(fraction, value):
    return_value = ""
    if int(value) > 0:
        with contextlib.suppress(ValueError):
            return_value = "%.1f%%" % ((float(fraction) / float(value)) * 100)
    return return_value


@register.filter
def format_epss(value):
    if value is None:
        return "N.A."

    try:
        return f"{value:.2%}"
    except (ValueError, TypeError):
        return "error"


def asvs_calc_level(benchmark_score):
    total = 0
    total_pass = 0
    total_fail = 0
    total_wait = 0
    total_viewed = 0

    if benchmark_score:
        benchmarks = Benchmark_Product.objects.filter(product_id=benchmark_score.product_id, enabled=True,
                                                      control__category__type=benchmark_score.benchmark_type)
        if benchmark_score.desired_level == "Level 1":
            benchmarks = benchmarks.filter(control__level_1=True)
        elif benchmark_score.desired_level == "Level 2":
            benchmarks = benchmarks.filter(control__level_2=True)
        elif benchmark_score.desired_level == "Level 3":
            benchmarks = benchmarks.filter(control__level_3=True)

        noted_benchmarks = benchmarks.filter(notes__isnull=False).order_by("id").distinct()
        noted_benchmarks_ids = [b.id for b in noted_benchmarks]

        total = len(benchmarks)
        total_pass = len([bench for bench in benchmarks if bench.pass_fail])
        total_fail = len([bench for bench in benchmarks if not bench.pass_fail and bench.id in noted_benchmarks_ids])
        total_wait = len(
            [bench for bench in benchmarks if not bench.pass_fail and bench.id not in noted_benchmarks_ids])
        total_viewed = total_pass + total_fail

    return benchmark_score.desired_level, total, total_pass, total_wait, total_fail, total_viewed


@register.filter
def asvs_level(benchmark_score):
    benchmark_score.desired_level, total, _total_pass, _total_wait, _total_fail, total_viewed = asvs_calc_level(benchmark_score)

    level = percentage(total_viewed, total)

    return _("Checklist is %(level)s full (pass: %(total_viewed)s, total: %(total)s)") % {
        "level": level,
        "total_viewed": total_viewed,
        "total": total,
    }


@register.filter(name="version_num")
def version_num(value):
    version = ""
    if value:
        version = "v." + value

    return version


@register.filter(name="group_sla")
def group_sla(group):
    if not get_system_setting("enable_finding_sla"):
        return ""

    if not group.findings.all():
        return ""

    # if there is at least 1 finding, there will be date, severity etc to calculate sla
    # Get the first finding with the highests severity
    finding = group.findings.all().order_by("severity").first()
    return finding_sla(finding)


@register.filter(name="finding_sla")
def finding_sla(finding):
    if not get_system_setting("enable_finding_sla"):
        return ""

    sla_period, enforce_sla = finding.get_sla_period()
    if not enforce_sla:
        return ""

    title = ""
    severity = finding.severity
    days_remaining = finding.sla_days_remaining()
    if finding.mitigated:
        status = "blue"
        status_text = "Remediated within SLA for " + severity.lower() + " findings (" + str(sla_period) + " days since " + finding.get_sla_start_date().strftime("%b %d, %Y") + ")"
        if days_remaining and days_remaining < 0:
            status = "orange"
            days_remaining = abs(days_remaining)
            status_text = "Out of SLA: Remediated " + str(
                days_remaining) + " days past SLA for " + severity.lower() + " findings (" + str(sla_period) + " days since " + finding.get_sla_start_date().strftime("%b %d, %Y") + ")"
    else:
        status = "green"
        status_text = "Remediation for " + severity.lower() + " findings in " + str(sla_period) + " days or less since " + finding.get_sla_start_date().strftime("%b %d, %Y")
        if days_remaining and days_remaining < 0:
            status = "red"
            status_text = "Overdue: Remediation for " + severity.lower() + " findings in " + str(
                sla_period) + " days or less since " + finding.get_sla_start_date().strftime("%b %d, %Y")

    if days_remaining is not None:
        # The badge says how far over or under the SLA the finding is in words, since a
        # bare "-2089" reads as a typo. The signed number stays in data-days for sorting.
        signed_days = finding.sla_days_remaining()
        if finding.mitigated:
            if signed_days is not None and signed_days < 0:
                label = _("%(days)s d late") % {"days": abs(signed_days)}
            else:
                label = _("%(days)s d early") % {"days": days_remaining}
        elif signed_days is not None and signed_days < 0:
            label = _("%(days)s d overdue") % {"days": abs(signed_days)}
        else:
            label = _("%(days)s d left") % {"days": days_remaining}
        title = (
            f'<a class="has-popover" data-toggle="tooltip" data-placement="bottom" title="" href="#" data-content="{status_text}">'
            f'<span class="label severity age-{status}" data-days="{signed_days}">{label}</span></a>'
        )

    return mark_safe(title)


@register.filter(name="product_grade")
def product_grade(product):
    grade = ""
    system_settings = System_Settings.objects.get()
    if system_settings.enable_product_grade and product:
        prod_numeric_grade = product.prod_numeric_grade
        if not prod_numeric_grade or prod_numeric_grade is None:
            schedule_product_grade(product.id)
        if prod_numeric_grade:
            if prod_numeric_grade >= system_settings.product_grade_a:
                grade = "A"
            elif prod_numeric_grade < system_settings.product_grade_a and prod_numeric_grade >= system_settings.product_grade_b:
                grade = "B"
            elif prod_numeric_grade < system_settings.product_grade_b and prod_numeric_grade >= system_settings.product_grade_c:
                grade = "C"
            elif prod_numeric_grade < system_settings.product_grade_c and prod_numeric_grade >= system_settings.product_grade_d:
                grade = "D"
            elif prod_numeric_grade <= system_settings.product_grade_f:
                grade = "F"

    return grade


@register.filter
def display_index(data, index):
    return data[index]


@register.filter(is_safe=True, needs_autoescape=False)
@stringfilter
def action_log_entry(value, autoescape=None):
    history = literal_eval(value)
    text = ""
    for k in history:
        if isinstance(history[k], dict):
            text += k.capitalize() + " operation: " + history[k].get("operation", "unknown") + ": " + str(history[k].get("objects", "unknown"))
        else:
            text += k.capitalize() + ' changed from "' + \
                history[k][0] + '" to "' + history[k][1] + '"\n'
    return text


_ISO_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}([T ]\d{2}:\d{2}(:\d{2}(\.\d+)?)?([+-]\d{2}:?\d{2}|Z)?)?$")


@register.filter
def history_value(value):
    """Show a timestamp from a change record in the date format the rest of the UI uses; leave anything else as is."""
    if not isinstance(value, str) or not _ISO_DATE.match(value.strip()):
        return value
    text = value.strip()
    with contextlib.suppress(ValueError):
        # A bare date would parse as a datetime at midnight, so try it as a date first.
        if len(text) == 10 and (day := parse_date(text)) is not None:
            return formats.date_format(day, "DATE_FORMAT")
        if (moment := parse_datetime(text)) is not None:
            if timezone.is_aware(moment):
                moment = timezone.localtime(moment)
            return formats.date_format(moment, "DATETIME_FORMAT")
    return value


@register.simple_tag(takes_context=True)
def dojo_body_class(context):
    if "request" not in context:
        return ""

    request = context["request"]
    return request.COOKIES.get("dojo-sidebar", "min")


@register.filter(name="datediff_time")
def datediff_time(date1, date2):
    date_str = ""
    diff = dateutil.relativedelta.relativedelta(date2, date1)
    attrs = ["years", "months", "days"]
    human_date = [f"{getattr(diff, attr)} {(getattr(diff, attr) > 1 and attr) or attr[:-1]}"
                                    for attr in attrs if getattr(diff, attr)]
    for date_part in human_date:
        date_str = date_str + date_part + " "

    # Date is for one day
    if not date_str:
        date_str = "1 day"

    return date_str


@register.filter(name="overdue")
def overdue(date1):
    date_str = ""
    if date1 < datetime.datetime.now().date():
        date_str = datediff_time(date1, datetime.datetime.now().date())

    return date_str


@register.filter(name="notspecified")
def notspecified(text):
    if text:
        return text
    return format_html('<em class="text-muted dd-unset">{}</em>', _("Not set"))


@register.tag
def colgroup(parser, token):
    """
    Usage:: {% colgroup items into 3 cols as grouped_items %}

    <table border="0">
        {% for row in grouped_items %}
        <tr>
            {% for item in row %}
            <td>{% if item %}{{ forloop.parentloop.counter }}. {{ item }}{% endif %}</td>
            {% endfor %}
        </tr>
        {% endfor %}
    </table>

    Outputs::
    ============================================
    | 1. One   | 1. Eleven   | 1. Twenty One   |
    | 2. Two   | 2. Twelve   | 2. Twenty Two   |
    | 3. Three | 3. Thirteen | 3. Twenty Three |
    | 4. Four  | 4. Fourteen |                 |
    ============================================
    """

    class Node(template.Node):
        def __init__(self, iterable, num_cols, varname):
            self.iterable = iterable
            self.num_cols = num_cols
            self.varname = varname

        def render(self, context):
            iterable = template.Variable(self.iterable).resolve(context)
            num_cols = self.num_cols
            context[self.varname] = zip(
                *[chain(iterable, [None] * (num_cols - 1))] * num_cols, strict=False)
            return ""

    try:
        _, iterable, _, num_cols, _, _, varname = token.split_contents()
        num_cols = int(num_cols)
    except ValueError:
        msg = f"Invalid arguments passed to {token.contents.split()[0]!r}."
        raise template.TemplateSyntaxError(msg)
    return Node(iterable, num_cols, varname)


@register.simple_tag(takes_context=True)
def pic_token(context, image, size):
    user_id = context["user_id"]
    user = User.objects.get(id=user_id)
    token = FileAccessToken(user=user, file=image, size=size)
    token.save()
    return reverse("download_finding_pic", args=[token.token])


@register.filter
def inline_image(image_file):
    # TODO: This code might need better exception handling or data processing
    if img_types := mimetypes.guess_type(image_file.file.name):
        img_type = img_types[0]
        if img_type and img_type.startswith("image/"):
            img_data = base64.b64encode(image_file.file.read())
            return f"data:{img_type};base64, {img_data.decode('utf-8')}"
    return ""


@register.filter
def file_images(obj):
    return get_file_images(obj, return_objects=True)


@register.simple_tag
def severity_number_value(value):
    return Finding.get_number_severity(value)


@register.filter
def tracked_object_value(current_object):
    value = ""

    if current_object.path is not None:
        value = current_object.path
    elif current_object.folder is not None:
        value = current_object.folder
    elif current_object.artifact is not None:
        value = current_object.artifact

    return value


@register.filter
def tracked_object_type(current_object):
    value = ""

    if current_object.path is not None:
        value = "File"
    elif current_object.folder is not None:
        value = "Folder"
    elif current_object.artifact is not None:
        value = "Artifact"

    return value


def icon(name, tooltip):
    return format_html('<i class="fa-solid fa-{} has-popover" data-trigger="hover" data-placement="bottom" data-content="{}"></i>', name, tooltip)


def not_specified_icon(tooltip):
    return '<i class="fa-solid fa-question fa-fw text-danger has-popover" aria-hidden="true" data-trigger="hover" data-placement="bottom" data-content="' + tooltip + '"></i>'


def stars(filled, total, tooltip):
    code = '<i class="has-popover" data-placement="bottom" data-content="' + tooltip + '">'
    for i in range(total):
        if i < filled:
            code += '<i class="fa-solid fa-star has-popover" aria-hidden="true"></span>'
        else:
            code += '<i class="fa-regular fa-star text-muted has-popover" aria-hidden="true"></span>'
    code += "</i>"
    return code


@register.filter
def business_criticality_icon(value):
    if value == Product.VERY_HIGH_CRITICALITY:
        return mark_safe(stars(5, 5, "Very High"))
    if value == Product.HIGH_CRITICALITY:
        return mark_safe(stars(4, 5, "High"))
    if value == Product.MEDIUM_CRITICALITY:
        return mark_safe(stars(3, 5, "Medium"))
    if value == Product.LOW_CRITICALITY:
        return mark_safe(stars(2, 5, "Low"))
    if value == Product.VERY_LOW_CRITICALITY:
        return mark_safe(stars(1, 5, "Very Low"))
    if value == Product.NONE_CRITICALITY:
        return mark_safe(stars(0, 5, "None"))
    return ""  # mark_safe(not_specified_icon('Business Criticality Not Specified'))


@register.filter
def last_value(value):
    if "/" in value:
        return value.rsplit("/")[-1:][0]
    return value


def _option_icon(option):
    # option is a Product_Platform / Product_Lifecycle / Product_Origin instance (or None).
    # The icon and label now live on the editable option row; fall back to the label text
    # for custom options that have no icon configured.
    if not option:
        return ""
    if option.icon:
        return icon(option.icon, option.name)
    return option.name


@register.filter
def platform_icon(value):
    return _option_icon(value)


@register.filter
def lifecycle_icon(value):
    return _option_icon(value)


@register.filter
def origin_icon(value):
    return _option_icon(value)


@register.filter
def external_audience_icon(value):
    if value:
        return mark_safe(icon("users", "External Audience"))
    return ""


@register.filter
def internet_accessible_icon(value):
    if value:
        return mark_safe(icon("cloud", "Internet Accessible"))
    return ""


@register.filter
def get_severity_count(elem_id, table_type):
    if table_type == "test":
        counts = Finding.objects.filter(test=elem_id). \
            prefetch_related("test__engagement__product").aggregate(
            total=Sum(
                Case(When(severity__in=("Critical", "High", "Medium", "Low"),
                          then=Value(1)),
                     output_field=IntegerField())),
            critical=Sum(
                Case(When(severity="Critical",
                          then=Value(1)),
                     output_field=IntegerField())),
            high=Sum(
                Case(When(severity="High",
                          then=Value(1)),
                     output_field=IntegerField())),
            medium=Sum(
                Case(When(severity="Medium",
                          then=Value(1)),
                     output_field=IntegerField())),
            low=Sum(
                Case(When(severity="Low",
                          then=Value(1)),
                     output_field=IntegerField())),
            info=Sum(
                Case(When(severity="Info",
                          then=Value(1)),
                     output_field=IntegerField())),
        )
    elif table_type == "engagement":
        counts = Finding.objects.filter(test__engagement=elem_id, active=True, duplicate=False). \
            prefetch_related("test__engagement__product").aggregate(
            total=Sum(
                Case(When(severity__in=("Critical", "High", "Medium", "Low"),
                          then=Value(1)),
                     output_field=IntegerField())),
            critical=Sum(
                Case(When(severity="Critical",
                          then=Value(1)),
                     output_field=IntegerField())),
            high=Sum(
                Case(When(severity="High",
                          then=Value(1)),
                     output_field=IntegerField())),
            medium=Sum(
                Case(When(severity="Medium",
                          then=Value(1)),
                     output_field=IntegerField())),
            low=Sum(
                Case(When(severity="Low",
                          then=Value(1)),
                     output_field=IntegerField())),
            info=Sum(
                Case(When(severity="Info",
                          then=Value(1)),
                     output_field=IntegerField())),
        )
    elif table_type == "product":
        counts = Finding.objects.filter(test__engagement__product=elem_id). \
            prefetch_related("test__engagement__product").aggregate(
            total=Sum(
                Case(When(severity__in=("Critical", "High", "Medium", "Low"),
                          then=Value(1)),
                     output_field=IntegerField())),
            critical=Sum(
                Case(When(severity="Critical",
                          then=Value(1)),
                     output_field=IntegerField())),
            high=Sum(
                Case(When(severity="High",
                          then=Value(1)),
                     output_field=IntegerField())),
            medium=Sum(
                Case(When(severity="Medium",
                          then=Value(1)),
                     output_field=IntegerField())),
            low=Sum(
                Case(When(severity="Low",
                          then=Value(1)),
                     output_field=IntegerField())),
            info=Sum(
                Case(When(severity="Info",
                          then=Value(1)),
                     output_field=IntegerField())),
        )
    critical = 0
    high = 0
    medium = 0
    low = 0
    info = 0
    if counts["info"]:
        info = counts["info"]

    if counts["low"]:
        low = counts["low"]

    if counts["medium"]:
        medium = counts["medium"]

    if counts["high"]:
        high = counts["high"]

    if counts["critical"]:
        critical = counts["critical"]

    total = critical + high + medium + low + info
    # One chip per severity, in the severity colours; a zero count is muted so
    # the counts that matter stand out.
    chips = format_html_join(
        "",
        '<span class="sev-chip severity-{}{}">{} <b>{}</b></span>',
        (
            (key, " is-zero" if count == 0 else "", label, count)
            for key, label, count in (
                ("Critical", _("Critical"), critical),
                ("High", _("High"), high),
                ("Medium", _("Medium"), medium),
                ("Low", _("Low"), low),
                ("Info", _("Info"), info),
            )
        ),
    )
    if table_type == "test":
        total_text = _("Findings: %(count)s") % {"count": total}
    else:
        total_text = _("Active findings: %(count)s") % {"count": total}
    return format_html('<span class="sev-chips">{}<span class="sev-chip-total">{}</span></span>', chips, total_text)


@register.filter
def full_url(url):
    return get_full_url(url)


# check if setting is enabled in django settings.py
# use 'DISABLE_FINDING_MERGE'|setting_enabled
@register.filter
def setting_enabled(name):
    if name in SETTING_FIELDS:
        return get_behaviour_setting(name)
    return getattr(settings, name, False)


# this filter checks value directly against of function in utils
@register.filter
def system_setting_enabled(name):
    return getattr(dojo.utils, name)()


@register.filter
def finding_display_status(finding):
    # add urls for some statuses
    # outputs html, so make sure to escape user provided fields
    display_status = finding.status()
    if "Risk Accepted" in display_status:
        ra = finding.risk_acceptance
        if ra:
            url = reverse("view_risk_acceptance", args=(finding.test.engagement.id, ra.id))
            info = ra.name_and_expiration_info
            link = '<a href="' + url + '" class="has-popover" data-trigger="hover" data-placement="right" data-content="' + escape(info) + '" data-container="body" data-original-title="Risk Acceptance">Risk Accepted</a>'
            display_status = display_status.replace("Risk Accepted", link)

    if finding.under_review:
        url = reverse("defect_finding_review", args=(finding.id, ))
        link = '<a href="' + url + '">Under Review</a>'
        display_status = display_status.replace("Under Review", link)

    if finding.duplicate:
        url = "#"
        name = "unknown"
        original = finding.duplicate_finding_in_product
        if original:
            url = reverse("view_finding", args=(original.id,))
            name = original.title + ", " + original.created.strftime("%b %d, %Y, %H:%M:%S")

        link = '<a href="' + url + '" data-toggle="tooltip" data-placement="top" title="' + escape(
            name) + '">Duplicate</a>'
        display_status = display_status.replace("Duplicate", link)

    return display_status


@register.filter
def cwe_url(cwe):
    if not cwe:
        return ""
    return "https://cwe.mitre.org/data/definitions/" + str(cwe) + ".html"


@register.filter
def has_vulnerability_url(vulnerability_id):
    if not vulnerability_id:
        return False

    return any(vulnerability_id.upper().startswith(key) for key in settings.VULNERABILITY_URLS)


@register.filter
def vulnerability_url(vulnerability_id):
    if not vulnerability_id:
        return False

    for key in settings.VULNERABILITY_URLS:
        if vulnerability_id.upper().startswith(key):
            if key == "ALINUX2-SA-":
                return settings.VULNERABILITY_URLS[key] + str(vulnerability_id.replace(":", "").lower()) + ".xml"
            if key == "ALINUX3-SA-":
                return settings.VULNERABILITY_URLS[key] + str(vulnerability_id.replace(":", "").lower()) + ".xml"
            if key == "GLSA":
                return settings.VULNERABILITY_URLS[key] + str(vulnerability_id.replace("GLSA-", "glsa/"))
            if key == "SSA:":
                return settings.VULNERABILITY_URLS[key] + str(vulnerability_id.replace("SSA:", "SSA-"))
            if key == "SSA-" and not re.findall(r"SSA-\d{4}-", vulnerability_id):
                return "https://cert-portal.siemens.com/productcert/html/" + str(vulnerability_id.lower()) + ".html"
            if key == "SSB-":
                return settings.VULNERABILITY_URLS[key] + str(vulnerability_id.lower()) + ".html"
            if key in {"AVD", "KHV", "C-", "ELA-", "MFSA"}:
                return settings.VULNERABILITY_URLS[key] + str(vulnerability_id.lower())
            if key == "SUSE-SU-":
                return settings.VULNERABILITY_URLS[key] + str(vulnerability_id.lower().removeprefix("suse-su-")[:4]) + "/" + vulnerability_id.replace(":", "")
            if key == "JVNDB-":
                return settings.VULNERABILITY_URLS[key] + str(vulnerability_id.split("-")[1]) + "/" + str(vulnerability_id) + ".html"
            if "&&" in settings.VULNERABILITY_URLS[key]:
                # Process specific keys specially if need
                if key in {"CAPEC", "CWE"}:
                    vuln_id = str(vulnerability_id).replace(f"{key}-", "")
                else:
                    vuln_id = str(vulnerability_id)
                return f'{settings.VULNERABILITY_URLS[key].split("&&")[0]}{vuln_id}{settings.VULNERABILITY_URLS[key].split("&&")[1]}'
            return settings.VULNERABILITY_URLS[key] + str(vulnerability_id)
    return ""


@register.filter
def first_vulnerability_id(finding):
    vulnerability_ids = finding.vulnerability_ids
    if vulnerability_ids:
        return vulnerability_ids[0]
    return None


@register.filter
def additional_vulnerability_ids(finding):
    vulnerability_ids = finding.vulnerability_ids
    if vulnerability_ids and len(vulnerability_ids) > 1:
        references = []
        for vulnerability_id in vulnerability_ids[1:]:
            references.append(vulnerability_id)
        return references
    return None


@register.filter
def jiraencode(value):
    if not value:
        return value
    # jira can't handle some characters inside [] tag for urls https://jira.atlassian.com/browse/CONFSERVER-4009
    return value.replace("|", "").replace("@", "")


@register.filter
def jiraencode_component(value):
    if not value:
        return value
    # component names can be long and won't wrap causing everything to look messy
    # add some spaces around semicolon
    return value.replace("|", "").replace(":", " : ").replace("@", " @ ").replace("?", " ? ").replace("#", " # ")


@register.filter
def jira_project(obj, *, use_inheritance=True):
    return jira_services.get_project(obj, use_inheritance=use_inheritance)


@register.filter
def jira_issue_url(obj):
    return jira_services.get_url(obj)


@register.filter
def jira_project_url(obj):
    return jira_services.get_project_url(obj)


@register.filter
def jira_key(obj):
    return jira_services.get_key(obj)


@register.filter
def jira_creation(obj):
    return jira_services.get_creation(obj)


@register.filter
def jira_change(obj):
    return jira_services.get_change(obj)


@register.filter
def jira_qualified_findings(finding_group):
    return jira_services.get_qualified_findings(finding_group)


@register.filter
def jira_non_qualified_findings(finding_group):
    return jira_services.get_non_qualified_findings(finding_group)


@register.filter
def jira_sla_deadline(obj):
    return jira_services.get_sla_deadline(obj)


@register.filter
def jira_severity(findings):
    return jira_services.get_severity(findings)


@register.filter
def get_thumbnail(file):
    file_format = Path(file.file.url).suffix[1:]
    return file_format in supported_thumbnail_file_formats


@register.filter
def finding_extended_title(finding):
    if not finding:
        return ""
    result = finding.title

    vulnerability_ids = finding.vulnerability_ids
    if vulnerability_ids:
        result += " (" + vulnerability_ids[0] + ")"

    if finding.cwe:
        result += " (CWE-" + str(finding.cwe) + ")"

    return result


@register.filter
def finding_duplicate_cluster_size(finding):
    # The cluster panel shows only the finding's own product (an original or duplicates elsewhere are not listed), so
    # it counts only those.
    members = finding.duplicate_finding_set().filter(test__engagement__product=finding.test.engagement.product)
    return len(members) + (1 if finding.duplicate_finding_in_product else 0)


@register.filter
def finding_related_action_classes(related_action):
    return finding_related_action_classes_dict.get(related_action, "")


@register.filter
def finding_related_action_title(related_action):
    return finding_related_action_title_dict.get(related_action, "")


@register.filter
def product_findings(product, findings):
    return findings.filter(test__engagement__product=product).order_by("numerical_severity")


@register.filter
def class_name(value):
    return value.__class__.__name__


def escape_popover_value(value):
    """Escape a value for a popover attribute, which the popover parses as HTML again."""
    # escape() and not conditional_escape(): the latter is a no-op on its own output.
    return escape(escape(value))


@register.filter(needs_autoescape=True)
def jira_project_tag(product_or_engagement, *, autoescape=True):
    if autoescape:
        esc = escape_popover_value
    else:
        def esc(x):
            return x

    jira_project = jira_services.get_project(product_or_engagement)

    if not jira_project:
        return ""

    html = """
    <i class="fa %s has-popover %s"
        title="<i class='fa %s'></i> <b>JIRA Project Configuration%s</b>" data-trigger="hover" data-container="body" data-html="true" data-placement="bottom"
        data-content="<b>Jira:</b> %s<br/>
        <b>Project Key:</b> %s<br/>
        <b>Component:</b> %s<br/>
        <b>Push All Issues:</b> %s<br/>
        <b>Engagement Epic Mapping:</b> %s<br/>
        <b>Push Notes:</b> %s">
    </i>
    """
    jira_project_no_inheritance = jira_services.get_project(product_or_engagement, use_inheritance=False)
    inherited = bool(not jira_project_no_inheritance)

    icon = "fa-bug"
    color = ""
    inherited_text = ""

    if inherited:
        color = "lightgrey"
        inherited_text = " (inherited)"

    if not jira_project.jira_instance:
        color = "red"
        icon = "fa-exclamation-triangle"

    return mark_safe(html % (icon, color, icon, inherited_text,  # indicator if jira_instance is missing
                                esc(jira_project.jira_instance),
                                esc(jira_project.project_key),
                                esc(jira_project.component),
                                esc(jira_project.push_all_issues),
                                esc(jira_project.enable_engagement_epic_mapping),
                                esc(jira_project.push_notes)))


@register.filter
def full_name(user):
    # not in all templates we have access to a Dojo_User instance, so we use a filter
    # see https://github.com/DefectDojo/django-DefectDojo/pull/3278
    return Dojo_User.generate_full_name(user)


@register.filter(needs_autoescape=True)
def import_settings_tag(test_import, *, autoescape=True):
    if not test_import or not test_import.import_settings:
        return ""

    if autoescape:
        esc = escape_popover_value
    else:
        def esc(x):
            return x

    html = """

    <i class="fa %s has-popover %s"
        title="<i class='fa %s'></i> <b>Import Settings</b>" data-trigger="hover" data-container="body" data-html="true" data-placement="bottom"
        data-content="
            <b>ID:</b> %s<br/>
            <b>Active:</b> %s<br/>
            <b>Verified:</b> %s<br/>
            <b>Minimum Severity:</b> %s<br/>
            <b>Close Old Findings:</b> %s<br/>
            <b>Push to jira:</b> %s<br/>
            <b>Tags:</b> %s<br/>
            <b>Endpoints:</b> %s<br/>
            <b>Service:</b> %s<br/>
            <b>Close Old Findings (Product Scope):</b> %s<br/>
            <b>Do Not Reactivate:</b> %s<br/>
            <b>Apply Tags to Findings:</b> %s<br/>
            <b>Apply Tags to Endpoints:</b> %s<br/>
            <b>Group By:</b> %s<br/>
            <b>Create Finding Groups for All Findings:</b> %s<br/>
        "
    </i>
    """

    icon = "fa-info-circle"
    color = ""

    s = test_import.import_settings
    common_fields = (
        esc(test_import.id),
        esc(s.get("active", None)),
        esc(s.get("verified", None)),
        esc(s.get("minimum_severity", None)),
        esc(s.get("close_old_findings", None)),
        esc(s.get("push_to_jira", None)),
        esc(s.get("tags", None)),
    )
    extra_fields = (
        esc(s.get("service", None)),
        esc(s.get("close_old_findings_product_scope", None)),
        esc(s.get("do_not_reactivate", None)),
        esc(s.get("apply_tags_to_findings", None)),
        esc(s.get("apply_tags_to_endpoints", None)),
        esc(s.get("group_by", None)),
        esc(s.get("create_finding_groups_for_all_findings", None)),
    )

    if not locations_enabled():
        # TODO: Delete this after the move to Locations
        endpoints = esc(s.get("endpoints", s.get("endpoint", None)))
        return mark_safe(html % (icon, color, icon, *common_fields, endpoints, *extra_fields))
    return mark_safe(html % (icon, color, icon, *common_fields, esc(s.get("locations", None)), *extra_fields))


@register.filter(needs_autoescape=True)
def import_history(finding, *, autoescape=True):
    if not finding or not get_behaviour_setting("TRACK_IMPORT_HISTORY"):
        return ""

    # prefetched, so no filtering here
    status_changes = finding.test_import_finding_action_set.all()

    if not status_changes or len(status_changes) < 2:
        # assumption is that the first status_change is the initial import
        return ""

    html = """

    <i class="fa-solid fa-clock-rotate-left has-popover"
        title="<i class='fa-solid fa-clock-rotate-left'></i> <b>Import History</b>" data-trigger="hover" data-container="body" data-html="true" data-placement="right"
        data-content="%s<br/>Currently only showing status changes made by import/reimport."
    </i>
    """

    list_of_status_changes = ""
    for status_change in status_changes:
        list_of_status_changes += "<b>" + status_change.created.strftime("%b %d, %Y, %H:%M:%S") + "</b>: " + status_change.get_action_display() + "<br/>"

    return mark_safe(html % (list_of_status_changes))


@register.filter
def has_required_field(form):
    """Returns True if the form has at least one required field"""
    if not form:
        return False
    return any(field.field.required for field in form)
