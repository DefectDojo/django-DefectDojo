from collections import defaultdict
from datetime import datetime, timedelta

from dateutil.relativedelta import relativedelta
from django.db.models import Count, Q
from django.http import HttpRequest, HttpResponse, HttpResponseRedirect
from django.shortcuts import render
from django.urls import reverse
from django.utils import timezone

from dojo.authorization.authorization import user_has_configuration_permission
from dojo.engagement.queries import get_authorized_engagements
from dojo.finding.queries import get_authorized_findings
from dojo.models import Answered_Survey
from dojo.product.queries import get_authorized_products
from dojo.utils import add_breadcrumb, get_punchcard_data


def home(request: HttpRequest) -> HttpResponse:
    return HttpResponseRedirect(reverse("dashboard"))


def dashboard(request: HttpRequest) -> HttpResponse:
    engagements = get_authorized_engagements("view").distinct()
    findings = get_authorized_findings("view").distinct()

    findings = findings.filter(duplicate=False)

    engagement_count = engagements.filter(active=True).count()

    today = timezone.now().date()
    tz = timezone.get_current_timezone()

    date_range = [today - timedelta(days=7), today]  # 7 days plus today, identical to last 7 days filter in other places
    date_range_start = timezone.make_aware(datetime.combine(date_range[0], datetime.min.time()), tz)
    date_range_end = timezone.make_aware(datetime.combine(date_range[1] + timedelta(days=1), datetime.min.time()), tz)
    finding_count = findings\
        .filter(date__range=date_range)\
        .count()
    mitigated_count = findings\
        .filter(mitigated__gte=date_range_start, mitigated__lt=date_range_end)\
        .count()
    accepted_count = findings\
        .filter(risk_acceptance__created__gte=date_range_start, risk_acceptance__created__lt=date_range_end)\
        .count()

    severity_count_all = get_severities_all(findings)
    severity_count_by_month = get_severities_by_month(findings, today)
    punchcard, ticks = get_punchcard_data(findings, today - relativedelta(weeks=26), 26)

    if user_has_configuration_permission(request.user, "dojo.view_engagement_survey"):
        unassigned_surveys = Answered_Survey.objects.filter(assignee_id__isnull=True, completed__gt=0) \
            .filter(Q(engagement__isnull=True) | Q(engagement__in=engagements))
    else:
        unassigned_surveys = None

    # Until the first scan lands, the dashboard leads with a short getting-started card.
    first_run = None
    if not findings.exists():
        first_asset = get_authorized_products("view").order_by("id").only("id").first()
        first_run = {"first_asset_id": first_asset.id if first_asset else None}

    add_breadcrumb(request=request, clear=True)
    return render(request, "dojo/dashboard.html", {
        "first_run": first_run,
        "engagement_count": engagement_count,
        "finding_count": finding_count,
        "mitigated_count": mitigated_count,
        "accepted_count": accepted_count,
        "critical": severity_count_all["Critical"],
        "high": severity_count_all["High"],
        "medium": severity_count_all["Medium"],
        "low": severity_count_all["Low"],
        "info": severity_count_all["Info"],
        "by_month": severity_count_by_month,
        "punchcard": punchcard,
        "ticks": ticks,
        "surveys": unassigned_surveys,
    })


def support(request: HttpRequest) -> HttpResponse:
    add_breadcrumb(title="Support", top_level=not len(request.GET), request=request)
    return render(request, "dojo/support.html", {})


def get_severities_all(findings) -> dict[str, int]:
    severities_all = findings.values("severity").annotate(count=Count("severity")).order_by()
    return defaultdict(lambda: 0, {s["severity"]: s["count"] for s in severities_all})


def get_severities_by_month(findings, today):
    tz = timezone.get_current_timezone()
    start = timezone.make_aware(datetime.combine(today - relativedelta(months=6), datetime.min.time()), tz)
    severities_by_month = findings\
        .filter(created__gte=start)\
        .values("created__year", "created__month", "severity")\
        .annotate(count=Count("severity"))\
        .order_by()

    # The chart expects a, b, c, d, e instead of Critical, High, ...
    SEVERITY_MAP = {
        "Critical": "a",
        "High":     "b",
        "Medium":   "c",
        "Low":      "d",
        "Info":     "e",
    }

    results = {}
    for ms in severities_by_month:
        key = f"{ms['created__year']}-{ms['created__month']:02}"
        month_stats = results.setdefault(key, {"y": key, "a": 0, "b": 0, "c": 0, "d": 0, "e": 0, None: 0})
        month_stats[SEVERITY_MAP.get(ms["severity"])] += ms["count"]

    return [v for k, v in sorted(results.items())]
