import binascii
import calendar as tcalendar
import hashlib
import importlib
import json
import logging
import mimetypes
import operator
import os
import pathlib
import re
from calendar import monthrange
from collections.abc import Callable
from contextlib import suppress
from datetime import date, datetime, timedelta
from functools import cached_property
from math import pi, sqrt
from pathlib import Path
from urllib.parse import urlparse

import crum
import cvss
import vobject
from amqp.exceptions import ChannelError
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# OFB powers the legacy "AES.1" decryption path only. It has been moved to the
# "decrepit" module and is being removed from primitives.ciphers.modes; import
# it from its new home when available, falling back for older cryptography.
try:
    from cryptography.hazmat.decrepit.ciphers.modes import OFB
except ImportError:  # cryptography that predates the decrepit modes module
    from cryptography.hazmat.primitives.ciphers.modes import OFB
from cvss import CVSS2, CVSS3, CVSS4
from dateutil.parser import parse
from dateutil.relativedelta import MO, SU, relativedelta
from django.conf import settings
from django.contrib import messages
from django.contrib.auth.signals import user_logged_in, user_logged_out, user_login_failed
from django.core.cache import cache
from django.core.paginator import Paginator
from django.db import IntegrityError, OperationalError, transaction
from django.db.models import Case, Count, F, IntegerField, Q, Sum, Value, When
from django.db.models.query import QuerySet
from django.db.models.signals import post_save
from django.dispatch import receiver
from django.http import FileResponse, Http404, HttpResponseRedirect
from django.shortcuts import redirect as django_redirect
from django.urls import get_resolver, reverse
from django.utils import timezone
from django.utils.html import escape, format_html
from django.utils.http import url_has_allowed_host_and_scheme
from django.utils.translation import gettext as _
from django.utils.translation import ngettext

from dojo.celery import app
from dojo.db_utils import is_foreign_key_conflict, is_transient_db_conflict
from dojo.finding.queries import get_authorized_findings
from dojo.github.services import (
    add_external_issue_github,
    close_external_issue_github,
    reopen_external_issue_github,
    update_external_issue_github,
)
from dojo.labels import get_labels
from dojo.location.feature import locations_enabled
from dojo.location.models import Location
from dojo.location.status import ProductLocationStatus
from dojo.models import (
    NOTIFICATION_CHOICES,
    Benchmark_Type,
    Dojo_User,
    Endpoint,
    Engagement,
    FileUpload,
    Finding,
    Finding_Group,
    Finding_Template,
    Language_Type,
    Languages,
    Product,
    Product_Type,
    System_Settings,
    Test,
    Test_Type,
    User,
)
from dojo.site_url import absolute_url, site_url

logger = logging.getLogger(__name__)
deduplicationLogger = logging.getLogger("dojo.specific-loggers.deduplication")
WEEKDAY_FRIDAY = 4  # date.weekday() starts with 0
MAX_JSON_NESTING_DEPTH = 10000

labels = get_labels()

"""
Helper functions for DefectDojo
"""


def parse_json_string(value):
    if value.count("[") + value.count("{") > MAX_JSON_NESTING_DEPTH:
        depth = 0
        in_string = escaped = False
        for pos, char in enumerate(value):
            if in_string:
                if escaped:
                    escaped = False
                elif char == "\\":
                    escaped = True
                elif char == '"':
                    in_string = False
            elif char == '"':
                in_string = True
            elif char in "[{":
                depth += 1
                if depth > MAX_JSON_NESTING_DEPTH:
                    msg = f"Nesting deeper than {MAX_JSON_NESTING_DEPTH} levels"
                    raise json.JSONDecodeError(msg, value, pos)
            elif char in "]}":
                depth -= 1
    try:
        return json.loads(value)
    except RecursionError as e:
        msg = "Nesting too deep"
        raise json.JSONDecodeError(msg, value, 0) from e


def get_visible_scan_types():
    """Returns a QuerySet of active Test_Type objects."""
    return Test_Type.objects.filter(active=True)


def count_findings(findings: QuerySet) -> tuple[dict["Product", list[int]], dict[str, int]]:
    agg = (
        findings.values(prod_id=F("test__engagement__product_id"))
        .annotate(
            crit=Count("id", filter=Q(severity="Critical")),
            high=Count("id", filter=Q(severity="High")),
            med=Count("id", filter=Q(severity="Medium")),
            low=Count("id", filter=Q(severity="Low")),
            total=Count("id"),
        )
    )
    rows = list(agg)

    products = Product.objects.in_bulk([r["prod_id"] for r in rows])
    product_count = {
        products[r["prod_id"]]: [r["crit"], r["high"], r["med"], r["low"], r["total"]] for r in rows
    }
    finding_count = {
        "low": sum(r["low"] for r in rows),
        "med": sum(r["med"] for r in rows),
        "high": sum(r["high"] for r in rows),
        "crit": sum(r["crit"] for r in rows),
    }
    return product_count, finding_count


def findings_this_period(findings, period_type, stuff, o_stuff, a_stuff):
    # periodType: 0 - weeks
    # 1 - months
    now = timezone.now()
    for i in range(6):
        counts = []
        # Weeks start on Monday
        if period_type == 0:
            curr = now - relativedelta(weeks=i)
            start_of_period = curr - relativedelta(
                weeks=1, weekday=0, hour=0, minute=0, second=0)
            end_of_period = curr + relativedelta(
                weeks=0, weekday=0, hour=0, minute=0, second=0)
        else:
            curr = now - relativedelta(months=i)
            start_of_period = curr - relativedelta(
                day=1, hour=0, minute=0, second=0)
            end_of_period = curr + relativedelta(
                day=31, hour=23, minute=59, second=59)

        o_count = {
            "closed": 0,
            "zero": 0,
            "one": 0,
            "two": 0,
            "three": 0,
            "total": 0,
        }
        a_count = {
            "closed": 0,
            "zero": 0,
            "one": 0,
            "two": 0,
            "three": 0,
            "total": 0,
        }
        for f in findings:
            if f.mitigated is not None and end_of_period >= f.mitigated >= start_of_period:
                o_count["closed"] += 1
            elif f.mitigated is not None and f.mitigated > end_of_period and f.date <= end_of_period.date():
                if f.severity == "Critical":
                    o_count["zero"] += 1
                elif f.severity == "High":
                    o_count["one"] += 1
                elif f.severity == "Medium":
                    o_count["two"] += 1
                elif f.severity == "Low":
                    o_count["three"] += 1
            elif f.mitigated is None and f.date <= end_of_period.date():
                if f.severity == "Critical":
                    o_count["zero"] += 1
                    a_count["zero"] += 1
                elif f.severity == "High":
                    o_count["one"] += 1
                    a_count["one"] += 1
                elif f.severity == "Medium":
                    o_count["two"] += 1
                    a_count["two"] += 1
                elif f.severity == "Low":
                    o_count["three"] += 1
                    a_count["three"] += 1

        total = sum(o_count.values()) - o_count["closed"]
        if period_type == 0:
            counts.append(
                start_of_period.strftime("%b %d") + " - "
                + end_of_period.strftime("%b %d"))
        else:
            counts.append(start_of_period.strftime("%b %Y"))
        counts.extend((
            o_count["zero"],
            o_count["one"],
            o_count["two"],
            o_count["three"],
            total,
            o_count["closed"],
        ))

        stuff.append(counts)
        o_stuff.append(counts[:-1])

        a_counts = []
        a_total = sum(a_count.values())
        if period_type == 0:
            a_counts.append(
                start_of_period.strftime("%b %d") + " - "
                + end_of_period.strftime("%b %d"))
        else:
            a_counts.append(start_of_period.strftime("%b %Y"))
        a_counts.extend((
            a_count["zero"],
            a_count["one"],
            a_count["two"],
            a_count["three"],
            a_total,
        ))
        a_stuff.append(a_counts)


def _restricted_kinds(restricted):
    return ", ".join(sorted({str(obj._meta.verbose_name) for obj in restricted}))


def restricted_delete_message(err):
    """
    A sentence saying why a delete was blocked by dependent rows, for a person to read.

    str() of a RestrictedError is a tuple repr that names every referencing row, so this counts them and names
    only their kinds (what to reassign).
    """
    restricted = list(err.restricted_objects or ())
    if not restricted:
        return _("It cannot be deleted while other records still refer to it.")
    message = ngettext(
        "It cannot be deleted while %(count)s other record still refers to it.",
        "It cannot be deleted while %(count)s other records still refer to it.",
        len(restricted),
    ) % {"count": len(restricted)}
    return message + " " + _("Records that refer to it: %(kinds)s.") % {"kinds": _restricted_kinds(restricted)}


def restricted_delete_reason(err):
    """
    The reason alone, for a warning that already says what cannot be deleted ("User cannot be deleted: ...").

    Counts the referencing rows and names their kinds, as :func:`restricted_delete_message` does.
    """
    restricted = list(err.restricted_objects or ())
    if not restricted:
        return _("other records still refer to it.")
    reason = ngettext(
        "%(count)s other record still refers to it.",
        "%(count)s other records still refer to it.",
        len(restricted),
    ) % {"count": len(restricted)}
    return reason + " " + _("Records that refer to it: %(kinds)s.") % {"kinds": _restricted_kinds(restricted)}


def add_breadcrumb(parent=None,
                   title=None,
                   *,
                   top_level=True,
                   url=None,
                   request=None,
                   clear=False):
    if clear:
        request.session["dojo_breadcrumbs"] = None
        return
    crumbs = request.session.get("dojo_breadcrumbs", None)

    if top_level or crumbs is None:
        crumbs = [
            {
                "title": _("Home"),
                "url": reverse("home"),
            },
        ]
        if parent is not None and getattr(parent, "get_breadcrumbs", None):
            crumbs += parent.get_breadcrumbs()
        else:
            crumbs += [{
                "title": title,
                "url": request.get_full_path() if url is None else url,
            }]
    else:
        resolver = get_resolver(None).resolve
        if parent is not None and getattr(parent, "get_breadcrumbs", None):
            obj_crumbs = parent.get_breadcrumbs()
            if title is not None:
                obj_crumbs += [{
                    "title": title,
                    "url": request.get_full_path() if url is None else url,
                }]
        else:
            obj_crumbs = [{
                "title": title,
                "url": request.get_full_path() if url is None else url,
            }]

        for crumb in crumbs:
            crumb_to_resolve = crumb["url"] if "?" not in crumb[
                "url"] else crumb["url"][:crumb["url"].index("?")]
            crumb_view = resolver(crumb_to_resolve)
            for obj_crumb in obj_crumbs:
                obj_crumb_to_resolve = obj_crumb[
                    "url"] if "?" not in obj_crumb["url"] else obj_crumb[
                        "url"][:obj_crumb["url"].index("?")]
                obj_crumb_view = resolver(obj_crumb_to_resolve)

                if crumb_view.view_name == obj_crumb_view.view_name:
                    if crumb_view.kwargs == obj_crumb_view.kwargs:
                        if len(obj_crumbs) == 1 and crumb in crumbs:
                            crumbs = crumbs[:crumbs.index(crumb)]
                        else:
                            obj_crumbs.remove(obj_crumb)
                    elif crumb in crumbs:
                        crumbs = crumbs[:crumbs.index(crumb)]

        crumbs += obj_crumbs

    request.session["dojo_breadcrumbs"] = crumbs


def is_title_in_breadcrumbs(title):
    request = crum.get_current_request()
    if request is None:
        return False

    breadcrumbs = request.session.get("dojo_breadcrumbs")
    if breadcrumbs is None:
        return False

    return any(breadcrumb.get("title") == title for breadcrumb in breadcrumbs)


def get_punchcard_data(objs, start_date, weeks, view="Finding"):
    # use try catch to make sure any teething bugs in the bunchcard don't break the dashboard
    try:
        # gather findings over past half year, make sure to start on a sunday
        first_sunday = start_date - relativedelta(weekday=SU(-1))
        last_sunday = start_date + relativedelta(weeks=weeks)

        # reminder: The first week of a year is the one that contains the year's first Thursday
        # so we could have for 29/12/2019: week=1 and year=2019 :-D. So using week number from db is not practical
        if view == "Finding":
            tz = timezone.get_current_timezone()
            first_sunday_start = timezone.make_aware(datetime.combine(first_sunday, datetime.min.time()), tz)
            last_sunday_start = timezone.make_aware(datetime.combine(last_sunday, datetime.min.time()), tz)
            severities_by_day = objs.filter(created__gte=first_sunday_start).filter(created__lt=last_sunday_start) \
                                        .values("created__date") \
                                        .annotate(count=Count("id")) \
                                        .order_by("created__date")
        elif view == "Endpoint":
            severities_by_day = objs.filter(date__gte=first_sunday).filter(date__lt=last_sunday) \
                                        .values("date") \
                                        .annotate(count=Count("id")) \
                                        .order_by("date")
        # materialize once: count() followed by iteration executes the aggregate query twice
        rows = list(severities_by_day)
        if not rows:
            return None, None

        # day of the week numbers:
        # javascript  database python
        # sun 6         1       6
        # mon 5         2       0
        # tue 4         3       1
        # wed 3         4       2
        # thu 2         5       3
        # fri 1         6       4
        # sat 0         7       5

        # map from python to javascript, do not use week numbers or day numbers from database.
        day_offset = {0: 5, 1: 4, 2: 3, 3: 2, 4: 1, 5: 0, 6: 6}

        punchcard = []
        ticks = []
        highest_day_count = 0
        tick = 0
        day_counts = [0, 0, 0, 0, 0, 0, 0]

        start_of_week = timezone.make_aware(datetime.combine(first_sunday, datetime.min.time()))
        start_of_next_week = start_of_week + relativedelta(weeks=1)

        for day in rows:
            if view == "Finding":
                created = day["created__date"]
            elif view == "Endpoint":
                created = day["date"]
            day_count = day["count"]

            created = timezone.make_aware(datetime.combine(created, datetime.min.time()))

            if created < start_of_week:
                raise ValueError("date found outside supported range: " + str(created))
            if created >= start_of_week and created < start_of_next_week:
                # add day count to current week data
                day_counts[day_offset[created.weekday()]] = day_count
                highest_day_count = max(highest_day_count, day_count)
            else:
                # created >= start_of_next_week, so store current week, prepare for next
                while created >= start_of_next_week:
                    week_data, label = get_week_data(start_of_week, tick, day_counts)
                    punchcard.extend(week_data)
                    ticks.append(label)
                    tick += 1

                    # new week, new values!
                    day_counts = [0, 0, 0, 0, 0, 0, 0]
                    start_of_week = start_of_next_week
                    start_of_next_week += relativedelta(weeks=1)

                # finally a day that falls into the week bracket
                day_counts[day_offset[created.weekday()]] = day_count
                highest_day_count = max(highest_day_count, day_count)

        # add week in progress + empty weeks on the end if needed
        while tick < weeks + 1:
            week_data, label = get_week_data(start_of_week, tick, day_counts)
            punchcard.extend(week_data)
            ticks.append(label)
            tick += 1

            day_counts = [0, 0, 0, 0, 0, 0, 0]
            start_of_week = start_of_next_week
            start_of_next_week += relativedelta(weeks=1)

        # adjust the size or circles
        ratio = (sqrt(highest_day_count / pi))
        for punch in punchcard:
            # front-end needs both the count for the label and the ratios of the radii of the circles
            punch.append(punch[2])
            punch[2] = (sqrt(punch[2] / pi)) / ratio

    except Exception:
        logger.exception("Not showing punchcard graph due to exception gathering data")
        return None, None

    return punchcard, ticks


def get_week_data(week_start_date, tick, day_counts):
    data = [[tick, i, day_counts[i]] for i in range(len(day_counts))]
    label = [tick, week_start_date.strftime("<span class='small'>%m/%d<br/>%Y</span>")]
    return data, label


# 5 params
def get_period_counts_legacy(findings,
                             findings_closed,
                             accepted_findings,
                             period_interval,
                             start_date,
                             relative_delta="months"):
    opened_in_period = []
    accepted_in_period = []
    opened_in_period.append(
        ["Timestamp", "Date", "S0", "S1", "S2", "S3", "Total", "Closed"])
    accepted_in_period.append(
        ["Timestamp", "Date", "S0", "S1", "S2", "S3", "Total", "Closed"])

    for x in range(-1, period_interval):
        if relative_delta == "months":
            # make interval the first through last of month
            end_date = (start_date + relativedelta(months=x)) + relativedelta(
                day=1, months=+1, days=-1)
            new_date = (
                start_date + relativedelta(months=x)) + relativedelta(day=1)
        else:
            # week starts the monday before
            new_date = start_date + relativedelta(weeks=x, weekday=MO(1))
            end_date = new_date + relativedelta(weeks=1, weekday=MO(1))

        closed_in_range_count = findings_closed.filter(
            mitigated__date__range=[new_date, end_date]).count()

        if accepted_findings:
            risks_a = accepted_findings.filter(
                risk_acceptance__created__date__range=[
                    datetime(
                        new_date.year,
                        new_date.month,
                        1,
                        tzinfo=timezone.get_current_timezone()),
                    datetime(
                        new_date.year,
                        new_date.month,
                        monthrange(new_date.year, new_date.month)[1],
                        tzinfo=timezone.get_current_timezone()),
                ])
        else:
            risks_a = None

        crit_count, high_count, med_count, low_count, _ = [
            0, 0, 0, 0, 0,
        ]
        for finding in findings:
            if new_date <= datetime.combine(finding.date, datetime.min.time(
            )).replace(tzinfo=timezone.get_current_timezone()) <= end_date:
                if finding.severity == "Critical":
                    crit_count += 1
                elif finding.severity == "High":
                    high_count += 1
                elif finding.severity == "Medium":
                    med_count += 1
                elif finding.severity == "Low":
                    low_count += 1

        total = crit_count + high_count + med_count + low_count
        opened_in_period.append(
            [(tcalendar.timegm(new_date.timetuple()) * 1000), new_date,
             crit_count, high_count, med_count, low_count, total,
             closed_in_range_count])
        crit_count, high_count, med_count, low_count, _ = [
            0, 0, 0, 0, 0,
        ]
        if risks_a is not None:
            for finding in risks_a:
                if finding.severity == "Critical":
                    crit_count += 1
                elif finding.severity == "High":
                    high_count += 1
                elif finding.severity == "Medium":
                    med_count += 1
                elif finding.severity == "Low":
                    low_count += 1

        total = crit_count + high_count + med_count + low_count
        accepted_in_period.append(
            [(tcalendar.timegm(new_date.timetuple()) * 1000), new_date,
             crit_count, high_count, med_count, low_count, total])

    return {
        "opened_per_period": opened_in_period,
        "accepted_per_period": accepted_in_period,
    }


def get_period_counts(findings,
                      findings_closed,
                      accepted_findings,
                      period_interval,
                      start_date,
                      relative_delta="months"):

    tz = timezone.get_current_timezone()

    start_date = datetime(start_date.year, start_date.month, start_date.day, tzinfo=tz)

    opened_in_period = []
    active_in_period = []
    accepted_in_period = []
    opened_in_period.append(
        ["Timestamp", "Date", "S0", "S1", "S2", "S3", "Total", "Closed"])
    active_in_period.append(
        ["Timestamp", "Date", "S0", "S1", "S2", "S3", "Total", "Closed"])
    accepted_in_period.append(
        ["Timestamp", "Date", "S0", "S1", "S2", "S3", "Total", "Closed"])

    for x in range(-1, period_interval):
        if relative_delta == "months":
            # make interval the first through last of month
            end_date = (start_date + relativedelta(months=x)) + relativedelta(
                day=1, months=+1, days=-1)
            new_date = (
                start_date + relativedelta(months=x)) + relativedelta(day=1)
        else:
            # week starts the monday before
            new_date = start_date + relativedelta(weeks=x, weekday=MO(1))
            end_date = new_date + relativedelta(weeks=1, weekday=MO(1))

        try:
            closed_in_range_count = findings_closed.filter(
                mitigated__date__range=[new_date, end_date]).count()
        except Exception:
            closed_in_range_count = findings_closed.filter(
                mitigated_time__range=[new_date, end_date]).count()

        if accepted_findings:
            date_range = [
                datetime(new_date.year, new_date.month, new_date.day, tzinfo=tz),
                datetime(end_date.year, end_date.month, end_date.day, tzinfo=tz),
            ]
            try:
                risks_a = accepted_findings.filter(risk_acceptance__created__date__range=date_range)
            except Exception:
                risks_a = accepted_findings.filter(date__range=date_range)
        else:
            risks_a = None

        f_crit_count, f_high_count, f_med_count, f_low_count, _ = [
            0, 0, 0, 0, 0,
        ]
        ra_crit_count, ra_high_count, ra_med_count, ra_low_count, _ = [
            0, 0, 0, 0, 0,
        ]
        active_crit_count, active_high_count, active_med_count, active_low_count, _ = [
            0, 0, 0, 0, 0,
        ]

        for finding in findings:
            try:
                severity = finding.severity
                active = finding.active
#                risk_accepted = finding.risk_accepted TODO: in future release
            except Exception:
                severity = finding.finding.severity
                active = finding.finding.active
#                risk_accepted = finding.finding.risk_accepted

            try:
                f_time = datetime.combine(finding.date, datetime.min.time()).replace(tzinfo=tz)
            except Exception:
                f_time = finding.date

            if f_time <= end_date:
                if severity == "Critical":
                    if new_date <= f_time:
                        f_crit_count += 1
                    if active:
                        active_crit_count += 1
                elif severity == "High":
                    if new_date <= f_time:
                        f_high_count += 1
                    if active:
                        active_high_count += 1
                elif severity == "Medium":
                    if new_date <= f_time:
                        f_med_count += 1
                    if active:
                        active_med_count += 1
                elif severity == "Low":
                    if new_date <= f_time:
                        f_low_count += 1
                    if active:
                        active_low_count += 1

        if risks_a is not None:
            for finding in risks_a:
                try:
                    severity = finding.severity
                except Exception:
                    severity = finding.finding.severity
                if severity == "Critical":
                    ra_crit_count += 1
                elif severity == "High":
                    ra_high_count += 1
                elif severity == "Medium":
                    ra_med_count += 1
                elif severity == "Low":
                    ra_low_count += 1

        total = f_crit_count + f_high_count + f_med_count + f_low_count
        opened_in_period.append(
            [(tcalendar.timegm(new_date.timetuple()) * 1000), new_date,
             f_crit_count, f_high_count, f_med_count, f_low_count, total,
             closed_in_range_count])

        total = ra_crit_count + ra_high_count + ra_med_count + ra_low_count
        accepted_in_period.append(
            [(tcalendar.timegm(new_date.timetuple()) * 1000), new_date,
             ra_crit_count, ra_high_count, ra_med_count, ra_low_count, total])

        total = active_crit_count + active_high_count + active_med_count + active_low_count
        active_in_period.append(
            [(tcalendar.timegm(new_date.timetuple()) * 1000), new_date,
             active_crit_count, active_high_count, active_med_count, active_low_count, total])

    return {
        "opened_per_period": opened_in_period,
        "accepted_per_period": accepted_in_period,
        "active_per_period": active_in_period,
    }


def opened_in_period(start_date, end_date, **kwargs):
    start_date = datetime(
        start_date.year,
        start_date.month,
        start_date.day,
        tzinfo=timezone.get_current_timezone())
    end_date = datetime(
        end_date.year,
        end_date.month,
        end_date.day,
        tzinfo=timezone.get_current_timezone())
    if get_system_setting("enforce_verified_status", True) or get_system_setting("enforce_verified_status_metrics", True):
        opened_in_period = Finding.objects.filter(
            date__range=[start_date, end_date],
            **kwargs,
            verified=True,
            false_p=False,
            duplicate=False,
            out_of_scope=False,
            mitigated__isnull=True,
            severity__in=(
                "Critical", "High", "Medium",
                "Low")).values("numerical_severity").annotate(
                    Count("numerical_severity")).order_by("numerical_severity")
        total_opened_in_period = Finding.objects.filter(
            date__range=[start_date, end_date],
            **kwargs,
            verified=True,
            false_p=False,
            duplicate=False,
            out_of_scope=False,
            mitigated__isnull=True,
            severity__in=("Critical", "High", "Medium", "Low")).aggregate(
                total=Sum(
                    Case(
                        When(
                            severity__in=("Critical", "High", "Medium", "Low"),
                            then=Value(1)),
                        output_field=IntegerField())))["total"]

        oip = {
            "S0":
            0,
            "S1":
            0,
            "S2":
            0,
            "S3":
            0,
            "Total":
            total_opened_in_period,
            "start_date":
            start_date,
            "end_date":
            end_date,
            "closed":
            Finding.objects.filter(
                mitigated__date__range=[start_date, end_date],
                **kwargs,
                severity__in=("Critical", "High", "Medium", "Low")).aggregate(
                    total=Sum(
                        Case(
                            When(
                                severity__in=("Critical", "High", "Medium", "Low"),
                                then=Value(1)),
                            output_field=IntegerField())))["total"],
            "to_date_total":
            Finding.objects.filter(
                date__lte=end_date.date(),
                verified=True,
                false_p=False,
                duplicate=False,
                out_of_scope=False,
                mitigated__isnull=True,
                **kwargs,
                severity__in=("Critical", "High", "Medium", "Low")).count(),
        }
    else:
        opened_in_period = Finding.objects.filter(
            date__range=[start_date, end_date],
            **kwargs,
            false_p=False,
            duplicate=False,
            out_of_scope=False,
            mitigated__isnull=True,
            severity__in=(
                "Critical", "High", "Medium",
                "Low")).values("numerical_severity").annotate(
                    Count("numerical_severity")).order_by("numerical_severity")
        total_opened_in_period = Finding.objects.filter(
            date__range=[start_date, end_date],
            **kwargs,
            false_p=False,
            duplicate=False,
            out_of_scope=False,
            mitigated__isnull=True,
            severity__in=("Critical", "High", "Medium", "Low")).aggregate(
                total=Sum(
                    Case(
                        When(
                            severity__in=("Critical", "High", "Medium", "Low"),
                            then=Value(1)),
                        output_field=IntegerField())))["total"]

        oip = {
            "S0":
            0,
            "S1":
            0,
            "S2":
            0,
            "S3":
            0,
            "Total":
            total_opened_in_period,
            "start_date":
            start_date,
            "end_date":
            end_date,
            "closed":
            Finding.objects.filter(
                mitigated__date__range=[start_date, end_date],
                **kwargs,
                severity__in=("Critical", "High", "Medium", "Low")).aggregate(
                    total=Sum(
                        Case(
                            When(
                                severity__in=("Critical", "High", "Medium", "Low"),
                                then=Value(1)),
                            output_field=IntegerField())))["total"],
            "to_date_total":
            Finding.objects.filter(
                date__lte=end_date.date(),
                false_p=False,
                duplicate=False,
                out_of_scope=False,
                mitigated__isnull=True,
                **kwargs,
                severity__in=("Critical", "High", "Medium", "Low")).count(),
        }

    for o in opened_in_period:
        oip[o["numerical_severity"]] = o["numerical_severity__count"]

    return oip


class FileIterWrapper:
    def __init__(self, flo, chunk_size=1024**2):
        self.flo = flo
        self.chunk_size = chunk_size

    def __next__(self):
        data = self.flo.read(self.chunk_size)
        if data:
            return data
        raise StopIteration

    def __iter__(self):
        return self


def get_cal_event(start_date, end_date, summary, description, uid):
    cal = vobject.iCalendar()
    cal.add("vevent")
    cal.vevent.add("summary").value = summary
    cal.vevent.add("description").value = description
    start = cal.vevent.add("dtstart")
    start.value = start_date
    end = cal.vevent.add("dtend")
    end.value = end_date
    cal.vevent.add("uid").value = uid
    return cal


def named_month(month_number):
    """Return the name of the month, given the number."""
    return date(1900, month_number, 1).strftime("%B")


def normalize_query(query_string,
                    findterms=re.compile(r'"([^"]+)"|(\S+)').findall,
                    normspace=re.compile(r"\s{2,}").sub):
    return [
        normspace(" ", (t[0] or t[1]).strip()) for t in findterms(query_string)
    ]


def build_query(query_string, search_fields):
    """
    Returns a query, that is a combination of Q objects. That combination
    aims to search keywords within a model by testing the given search fields.

    """
    query = None  # Query to search for every search term
    terms = normalize_query(query_string)
    for term in terms:
        or_query = None  # Query to search for a given term in each field
        for field_name in search_fields:
            q = Q(**{f"{field_name}__icontains": term})

            or_query = or_query | q if or_query else q

        query = query & or_query if query else or_query
    return query


def template_search_helper(fields=None, query_string=None):
    if not fields:
        fields = [
            "title",
            "description",
        ]
    findings = Finding_Template.objects.all()

    if not query_string:
        return findings

    entry_query = build_query(query_string, fields)
    return findings.filter(entry_query)


def status_tab(request, label, url, count, *, active):
    """
    One entry of a list page's status switch (Open, Closed, All...).

    The link keeps the page's filters, page size and sorting, so switching status keeps the
    same view of the data, and starts again at page one.
    """
    params = request.GET.copy()
    params.pop("page", None)
    query = params.urlencode()
    return {"label": label, "url": f"{url}?{query}" if query else url, "count": count, "active": active}


def endpoint_list_tabs(request, *, host_view, vulnerable):
    """
    The two switches on an endpoint list: Endpoints or Hosts, and All or Vulnerable.

    The four combinations are separate views (and the asset tab's four are the same views
    with ?product=), so each entry links to the view that combination needs, keeping the
    asset and the filters. Returns (view tabs, status tabs), with no counts.
    """
    names = {
        (False, False): "endpoint",
        (True, False): "endpoint_host",
        (False, True): "vulnerable_endpoints",
        (True, True): "vulnerable_endpoint_hosts",
    }
    views = [
        status_tab(request, _("Endpoints"), reverse(names[False, vulnerable]), None, active=not host_view),
        status_tab(request, _("Hosts"), reverse(names[True, vulnerable]), None, active=host_view),
    ]
    statuses = [
        status_tab(request, _("All"), reverse(names[host_view, False]), None, active=not vulnerable),
        status_tab(request, _("Vulnerable"), reverse(names[host_view, True]), None, active=vulnerable),
    ]
    return views, statuses


def get_page_items(request, items, page_size, prefix=""):
    return get_page_items_and_count(request, items, page_size, prefix=prefix, do_count=False)


def get_page_items_and_count(request, items, page_size, prefix="", *, do_count=True):
    page_param = prefix + "page"
    page_size_param = prefix + "page_size"

    page = request.GET.get(page_param, 1)
    size = request.GET.get(page_size_param, page_size)
    paginator = Paginator(items, size)

    # new get_page method will handle invalid page value, out of bounds pages, etc
    page = paginator.get_page(page)

    # we add the total_count here which is usually before prefetching
    # which is goog in this case because for counting we don't want to join too many tables
    if do_count:
        page.total_count = paginator.count

    return page


def handle_uploaded_threat(f, eng):
    path = Path(f.name)
    extension = path.suffix
    # Check if threat folder exist.
    threat_dir = Path(settings.MEDIA_ROOT) / "threat"
    if not threat_dir.is_dir():
        # Create the folder
        threat_dir.mkdir()
    eng_path = threat_dir / f"{eng.id}{extension}"
    with eng_path.open("wb+") as destination:
        destination.writelines(chunk for chunk in f.chunks())
    eng.tmodel_path = str(eng_path)
    eng.save()


def handle_uploaded_selenium(f, cred):
    path = Path(f.name)
    extension = path.suffix
    sel_path = Path(settings.MEDIA_ROOT) / "selenium" / f"{cred.id}{extension}"
    with sel_path.open("wb+") as destination:
        destination.writelines(chunk for chunk in f.chunks())
    cred.selenium_script = str(sel_path)
    cred.save()


@app.task
def add_external_issue(finding_id, external_issue_provider, **kwargs):
    finding = get_object_or_none(Finding, id=finding_id)
    if not finding:
        logger.warning("Finding with id %s does not exist, skipping add_external_issue", finding_id)
        return

    eng = Engagement.objects.get(test=finding.test)
    prod = Product.objects.get(engagement=eng)
    logger.debug("adding external issue with provider: " + external_issue_provider)

    if external_issue_provider == "github":
        add_external_issue_github(finding, prod, eng)


@app.task
def update_external_issue(finding_id, old_status, external_issue_provider, **kwargs):
    finding = get_object_or_none(Finding, id=finding_id)
    if not finding:
        logger.warning("Finding with id %s does not exist, skipping update_external_issue", finding_id)
        return

    prod = Product.objects.get(engagement=Engagement.objects.get(test=finding.test))
    eng = Engagement.objects.get(test=finding.test)

    if external_issue_provider == "github":
        update_external_issue_github(finding, prod, eng)


@app.task
def close_external_issue(finding_id, note, external_issue_provider, **kwargs):
    finding = get_object_or_none(Finding, id=finding_id)
    if not finding:
        logger.warning("Finding with id %s does not exist, skipping close_external_issue", finding_id)
        return

    prod = Product.objects.get(engagement=Engagement.objects.get(test=finding.test))
    eng = Engagement.objects.get(test=finding.test)

    if external_issue_provider == "github":
        close_external_issue_github(finding, note, prod, eng)


@app.task
def reopen_external_issue(finding_id, note, external_issue_provider, **kwargs):
    finding = get_object_or_none(Finding, id=finding_id)
    if not finding:
        logger.warning("Finding with id %s does not exist, skipping reopen_external_issue", finding_id)
        return

    prod = Product.objects.get(engagement=Engagement.objects.get(test=finding.test))
    eng = Engagement.objects.get(test=finding.test)

    if external_issue_provider == "github":
        reopen_external_issue_github(finding, note, prod, eng)


from dojo.notifications.helper import process_tag_notifications  # noqa: E402, F401  -- backward compat


# ---------------------------------------------------------------------------
# Legacy "AES.1" credential encryption: AES-256-OFB with null-byte padding.
# Retained for backward-compatible decryption of values already stored in the
# database. New values are written with the "AES.2" (AES-256-GCM) scheme below
# via dojo_crypto_encrypt(); existing "AES.1" values upgrade lazily the next
# time they are saved.
#
# REMOVAL TRACKING (legacy OFB path):
# Open source no longer stores any credential with these helpers: the Tool
# Configurations that did were dropped by migration 0318. Once any external
# integrations that call them have been confirmed not to persist their own
# "AES.1" values, the entire legacy path can be deleted:
#   - encrypt() / decrypt() / _pad_string() / _unpad_string() below
#   - the OFB import at the top of this module
#   - the "AES.1" else-branch in prepare_for_view()
#   - prepare_for_save() (only ever produced the "AES.1" format)
# Do NOT remove any of the above until all stored secrets have been re-encrypted.
# ---------------------------------------------------------------------------
def encrypt(key, iv, plaintext):
    text = ""
    if plaintext and plaintext is not None:
        backend = default_backend()
        cipher = Cipher(algorithms.AES(key), OFB(iv), backend=backend)
        encryptor = cipher.encryptor()
        plaintext = _pad_string(plaintext)
        encrypted_text = encryptor.update(plaintext) + encryptor.finalize()
        text = binascii.b2a_hex(encrypted_text).rstrip()
    return text


def decrypt(key, iv, encrypted_text):
    backend = default_backend()
    cipher = Cipher(algorithms.AES(key), OFB(iv), backend=backend)
    encrypted_text_bytes = binascii.a2b_hex(encrypted_text)
    decryptor = cipher.decryptor()
    decrypted_text = decryptor.update(encrypted_text_bytes) + decryptor.finalize()
    return _unpad_string(decrypted_text)


def _pad_string(value):
    length = len(value)
    pad_size = 16 - (length % 16)
    return value.ljust(length + pad_size, b"\x00")


def _unpad_string(value):
    if value and value is not None:
        value = value.rstrip(b"\x00")
    return value


def dojo_crypto_encrypt(plaintext):
    # New values are encrypted with the modern "AES.2" (AES-256-GCM) scheme.
    # AESGCM provides authenticated encryption (no separate padding needed) and
    # uses the same key derived by get_db_key(), so it stays interoperable with
    # the legacy "AES.1" decryption path. See prepare_for_view() for reads.
    data = None
    if plaintext:
        key = get_db_key()
        # GCM standard nonce length is 96 bits (12 bytes); never reuse a nonce
        # with the same key, hence a fresh random nonce per encryption.
        nonce = os.urandom(12)
        ciphertext = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), None)
        data = "AES.2:" + binascii.b2a_hex(nonce).decode("utf-8") + ":" + binascii.b2a_hex(ciphertext).decode("utf-8")

    return data


def prepare_for_save(iv, encrypted_value):
    stored_value = None

    if encrypted_value and encrypted_value is not None:
        binascii.b2a_hex(encrypted_value).rstrip()
        stored_value = "AES.1:" + binascii.b2a_hex(iv).decode("utf-8") + ":" + encrypted_value.decode("utf-8")
    return stored_value


def get_db_key():
    db_key = None
    if hasattr(settings, "DB_KEY"):
        db_key = settings.DB_KEY
        db_key = binascii.b2a_hex(
            hashlib.sha256(db_key.encode("utf-8")).digest().rstrip())[:32]

    return db_key


def prepare_for_view(encrypted_value):
    # Reads both the modern "AES.2" (AES-256-GCM) format written by
    # dojo_crypto_encrypt() and the legacy "AES.1" (AES-256-OFB) format. Any
    # unrecognized prefix falls through to the legacy path so that values
    # already stored in the database continue to decrypt unchanged.
    key = None
    decrypted_value = ""
    if encrypted_value is not NotImplementedError and encrypted_value is not None:
        key = get_db_key()
        encrypted_values = encrypted_value.split(":")

        if len(encrypted_values) > 1:
            scheme = encrypted_values[0]
            try:
                iv = binascii.a2b_hex(encrypted_values[1])
                value = encrypted_values[2]
                if scheme == "AES.2":
                    decrypted_value = AESGCM(key).decrypt(iv, binascii.a2b_hex(value), None).decode("utf-8")
                else:
                    # Legacy "AES.1" (AES-256-OFB) read path. Removable once
                    # migration 0272 is guaranteed to have run everywhere and no
                    # "AES.1" values remain -- see the REMOVAL TRACKING note on
                    # the encrypt()/decrypt() block above.
                    decrypted_value = decrypt(key, iv, value).decode("utf-8")
            except (UnicodeDecodeError, InvalidTag, ValueError, IndexError):
                decrypted_value = ""

    return decrypted_value


def get_system_setting(setting, default=None):
    system_settings = System_Settings.objects.get()
    return getattr(system_settings, setting, (default if default is not None else None))


def parse_ids(values: list[str]) -> list[int]:
    return [int(value) for value in values if value.isdecimal() and len(value) <= 19]


def get_lead_filter(lead_values: list[str]) -> Q | None:
    if not lead_values or "0" in lead_values:
        return None
    lead_filter = Q(lead__in=parse_ids(lead_values))
    if "-1" in lead_values:
        return Q(lead__isnull=True) | lead_filter
    return lead_filter


def get_setting(setting):
    # A behaviour setting the System Settings row can hold (dojo.system_settings.behaviour) reads the
    # row first; every other name is the Django setting.
    from dojo.system_settings.behaviour import get_setting as get_behaviour_setting  # noqa: PLC0415 circular import

    return get_behaviour_setting(setting)


def grade_product(crit, high, med, low):
    health = 100
    if crit > 0:
        health = 40
        health -= ((crit - 1) * 5)
    if high > 0:
        if health == 100:
            health = 60
        health -= ((high - 1) * 3)
    if med > 0:
        if health == 100:
            health = 80
        health -= ((med - 1) * 2)
    if low > 0:
        if health == 100:
            health = 95
        health -= low
    return max(health, 5)


def grade_debounce_cache_key(product_id):
    """The cache key that marks a grade recalculation as already queued for this product."""
    return f"dojo_product_grade_pending:{product_id}"


def schedule_product_grade(product_id, *, force_sync=False):
    """
    Queue a recalculation of the product's grade, at most once per debounce window.

    Every finding save used to dispatch its own calculate_grade task, so a bulk operation queued one
    task per finding for a value that only needs computing once per product per burst; on a large
    import that was thousands of identical tasks competing with the import itself for the worker
    pool. Here the first change in a window queues one task with a countdown of
    PRODUCT_GRADE_DEBOUNCE_SECONDS and later changes in the window do nothing. The task drops the
    marker as it starts, so a change that lands while it runs queues the follow-up it needs, and the
    marker expires with the window, so a task the broker never delivered cannot block grading for good.

    Only background dispatch is coalesced. A foreground recalculation (``force_sync``, or a user whose
    profile blocks background execution) runs right away as before: its caller expects the grade when
    the call returns, and there is no queue for it to flood. With the LocMem cache (no DD_CACHE_URL)
    the window is per process, which coalesces less but never loses a recalculation.
    """
    from dojo.celery_dispatch import dojo_dispatch_task  # noqa: PLC0415 circular import
    from dojo.decorators import we_want_async  # noqa: PLC0415 circular import

    if force_sync:
        return dojo_dispatch_task(calculate_grade, product_id, force_sync=True)
    window = settings.PRODUCT_GRADE_DEBOUNCE_SECONDS
    if window <= 0 or not we_want_async(func=calculate_grade):
        return dojo_dispatch_task(calculate_grade, product_id)
    if not cache.add(grade_debounce_cache_key(product_id), value=True, timeout=window):
        logger.debug("grade recalculation for product %s is already queued", product_id)
        return None
    return dojo_dispatch_task(calculate_grade, product_id, countdown=window)


# acks_late with reject_on_worker_lost: a worker child that dies mid-run (SIGTERM on a pod shutdown or
# rollout, raised as WorkerLostError) puts the message back on the queue instead of losing it. Without
# them the message was acknowledged as the task started, and since the task clears the debounce guard
# first, nothing recalculated the grade until the product's findings changed again. A rerun is safe:
# the grade is recomputed from the current findings and saved only when it changed, and the task holds
# one aggregate row in memory, so it cannot be what killed the worker.
@app.task(acks_late=True, reject_on_worker_lost=True)
def calculate_grade(product_id, *args, **kwargs):
    cache.delete(grade_debounce_cache_key(product_id))
    product = get_object_or_none(Product, id=product_id)
    if not product:
        logger.warning("Product with id %s does not exist, skipping calculate_grade", product_id)
        return None
    return calculate_grade_internal(product, *args, **kwargs)


def calculate_grade_internal(product, *args, **kwargs):
    """Internal function for calculating product grade."""
    system_settings = System_Settings.objects.get()
    if not product:
        logger.warning("ignoring calculate product for product None!")
        return

    if system_settings.enable_product_grade:
        logger.debug("calculating product grade for %s:%s", product.id, product.name)
        findings = Finding.objects.filter(
                ~Q(severity="Info"),
                active=True,
                duplicate=False,
                false_p=False,
                test__engagement__product=product)

        if get_system_setting("enforce_verified_status", True) or get_system_setting("enforce_verified_status_product_grading", True):
            findings = findings.filter(verified=True)

        severity_values = findings.values("severity").annotate(
                    Count("numerical_severity")).order_by()

        low = 0
        medium = 0
        high = 0
        critical = 0
        for severity_count in severity_values:
            if severity_count["severity"] == "Critical":
                critical = severity_count["numerical_severity__count"]
            elif severity_count["severity"] == "High":
                high = severity_count["numerical_severity__count"]
            elif severity_count["severity"] == "Medium":
                medium = severity_count["numerical_severity__count"]
            elif severity_count["severity"] == "Low":
                low = severity_count["numerical_severity__count"]
        grade = grade_product(critical, high, medium, low)
        if grade != product.prod_numeric_grade:
            logger.debug("Updating product %s grade from %s to %s", product.id, product.prod_numeric_grade, grade)
            product.prod_numeric_grade = grade
            super(Product, product).save()
        else:
            # Use %s to safely handle None grades without formatter errors
            logger.debug("Product %s grade %s is up to date", product.id, product.prod_numeric_grade)


def perform_product_grading(product):
    system_settings = System_Settings.objects.get()
    if system_settings.enable_product_grade:
        schedule_product_grade(product.id)


def get_celery_worker_status():
    from dojo.celery import app  # noqa: PLC0415 circular import
    # Use the control channel (celery.pidbox) instead of dispatching a task.
    # This bypasses the task queue entirely, so it works correctly even when
    # the queue is clogged with pending tasks.
    try:
        result = app.control.ping(timeout=3)
        return len(result) > 0
    except Exception:
        return False


def _broker_connection():
    """
    A connection to the Celery broker, opened the way Celery opens it.

    It carries the broker transport, TLS options and credentials Celery is configured with
    (``CELERY_BROKER_TRANSPORT``, ``CELERY_BROKER_USE_SSL``, a transport's credential provider),
    which a client built from ``CELERY_BROKER_URL`` alone would leave out.
    """
    from dojo.celery import app  # noqa: PLC0415 circular import
    return app.connection_for_read()


def get_celery_queue_length():
    try:
        with _broker_connection() as conn, conn.SimpleQueue("celery") as queue:
            return queue.qsize()
    except ChannelError as e:
        if "NOT_FOUND" in str(e):
            return 0
        return None
    except Exception:
        return None


def purge_celery_queue():
    from dojo.celery import app  # noqa: PLC0415 circular import
    with app.connection() as conn, conn.channel() as channel:
        return channel.queue_purge(queue="celery")


_PURGE_PIPELINE_BATCH_SIZE = 1000  # fallback; prefer DD_CELERY_QUEUE_PURGE_BATCH_SIZE
_PURGE_MAX_TASKS = 10000  # fallback; prefer DD_CELERY_QUEUE_PURGE_MAX_TASKS


def purge_celery_queue_by_task_name(task_name):
    """Remove all queued tasks with the given task name. Returns count removed, or None on error."""
    try:
        with _broker_connection() as conn:
            client = conn.default_channel.client
            matching = [
                msg_raw
                for msg_raw in client.lrange("celery", 0, -1)
                if json.loads(msg_raw).get("headers", {}).get("task") == task_name
            ]
            purge_max_tasks = getattr(settings, "CELERY_QUEUE_PURGE_MAX_TASKS", _PURGE_MAX_TASKS)
            purge_batch_size = getattr(settings, "CELERY_QUEUE_PURGE_BATCH_SIZE", _PURGE_PIPELINE_BATCH_SIZE)
            if len(matching) > purge_max_tasks:
                logger.warning("Capping purge of '%s' to %d tasks (%d found)", task_name, purge_max_tasks, len(matching))
                matching = matching[:purge_max_tasks]
            logger.info("Purging %d queued tasks for '%s'", len(matching), task_name)
            for i in range(0, len(matching), purge_batch_size):
                batch = matching[i:i + purge_batch_size]
                logger.debug("Purging batch %d-%d of %d", i + 1, i + len(batch), len(matching))
                pipe = client.pipeline()
                for msg_raw in batch:
                    pipe.lrem("celery", 1, msg_raw)
                pipe.execute()
            logger.info("Purged %d queued tasks for '%s'", len(matching), task_name)
            return len(matching)
    except Exception:
        logger.exception("Failed to purge celery queue by task name")
        return None


def get_celery_queue_details():
    """
    Per-task breakdown of the celery queue. O(N) — expensive for large queues.

    Position 1 is the oldest message, the next one a worker takes. kombu's Redis transport adds
    messages at the head of the list (LPUSH) and workers take them from the tail (BRPOP), so the
    list is read tail first.
    """
    tasks = {}
    try:
        with _broker_connection() as conn:
            client = conn.default_channel.client
            for i, msg_raw in enumerate(reversed(client.lrange("celery", 0, -1))):
                try:
                    msg = json.loads(msg_raw)
                    headers = msg.get("headers", {})
                    task_name = headers.get("task", "unknown")
                    eta = headers.get("eta")
                    expires = headers.get("expires")
                except Exception:
                    task_name = "unknown"
                    eta = None
                    expires = None
                if task_name not in tasks:
                    tasks[task_name] = {
                        "task_name": task_name,
                        "count": 0,
                        "oldest_position": i + 1,
                        "newest_position": i + 1,
                        "oldest_eta": eta,
                        "newest_eta": eta,
                        "earliest_expires": expires,
                        "latest_expires": expires,
                    }
                else:
                    tasks[task_name]["newest_position"] = i + 1
                    tasks[task_name]["newest_eta"] = eta
                    # ISO 8601 strings are lexicographically sortable
                    if expires is not None:
                        cur = tasks[task_name]
                        if cur["earliest_expires"] is None or expires < cur["earliest_expires"]:
                            cur["earliest_expires"] = expires
                        if cur["latest_expires"] is None or expires > cur["latest_expires"]:
                            cur["latest_expires"] = expires
                tasks[task_name]["count"] += 1
    except Exception:
        return None
    return sorted(tasks.values(), key=operator.itemgetter("oldest_position"))


# Used to display the counts and enabled tabs in the product view
# Uses @cached_property for lazy loading to avoid expensive queries on every page load
# See: https://github.com/DefectDojo/django-DefectDojo/issues/10313
class Product_Tab:
    def __init__(self, product, title=None, tab=None):
        self._product = product
        self._title = title
        self._tab = tab
        self._engagement = None

    @cached_property
    def engagement_count(self):
        return Engagement.objects.filter(
            product=self._product, active=True).count()

    @cached_property
    def open_findings_count(self):
        return Finding.objects.filter(
            test__engagement__product=self._product,
            false_p=False,
            duplicate=False,
            out_of_scope=False,
            active=True,
            mitigated__isnull=True).count()

    @cached_property
    def _active_endpoints(self):
        # TODO: Delete this after the move to Locations
        if not locations_enabled():
            return Endpoint.objects.filter(
                product=self.product,
                status_endpoint__mitigated=False,
                status_endpoint__false_positive=False,
                status_endpoint__out_of_scope=False,
                status_endpoint__risk_accepted=False,
            )
        return Location.objects.filter(
            products__product=self.product,
            products__status=ProductLocationStatus.Active,
        )

    @cached_property
    def endpoints_count(self):
        return self._active_endpoints.distinct().count()

    @cached_property
    def endpoint_hosts_count(self):
        # TODO: Delete this after the move to Locations
        if not locations_enabled():
            return self._active_endpoints.values("host").distinct().count()
        return self._active_endpoints.values("url__host").distinct().count()

    @cached_property
    def benchmark_type(self):
        return Benchmark_Type.objects.filter(
            enabled=True).order_by("name")

    def setTab(self, tab):
        self._tab = tab

    def setEngagement(self, engagement):
        self._engagement = engagement

    @property
    def engagement(self):
        return self._engagement

    @property
    def tab(self):
        return self._tab

    def setTitle(self, title):
        self._title = title

    @property
    def title(self):
        return self._title

    @property
    def product(self):
        return self._product

    def engagements(self):
        return self.engagement_count

    def findings(self):
        return self.open_findings_count

    def endpoints(self):
        return self.endpoints_count

    def endpoint_hosts(self):
        return self.endpoint_hosts_count


# Used to display the counts and enabled tabs in the product view
def tab_view_count(product_id):
    product = Product.objects.get(id=product_id)
    engagements = Engagement.objects.filter(
        product=product, active=True).count()
    open_findings = Finding.objects.filter(test__engagement__product=product,
                                           false_p=False,
                                           duplicate=False,
                                           out_of_scope=False,
                                           active=True,
                                           mitigated__isnull=True).count()
    endpoints = Endpoint.objects.filter(product=product).count()
    # benchmarks = Benchmark_Product_Summary.objects.filter(product=product, publish=True, benchmark_type__enabled=True).order_by('benchmark_type__name')
    benchmark_type = Benchmark_Type.objects.filter(
        enabled=True).order_by("name")
    return product, engagements, open_findings, endpoints, benchmark_type


def add_language(product, language, files=1, code=1):
    """Add a language to product"""
    prod_language = Languages.objects.filter(
        language__language__iexact=language, product=product)

    if not prod_language:
        try:
            language_type = Language_Type.objects.get(
                language__iexact=language)

            if language_type:
                lang = Languages(language=language_type, product=product, files=files, code=code)
                lang.save()
        except Language_Type.DoesNotExist:
            pass


def truncate_with_dots(the_string, max_length_including_dots):
    if not the_string:
        return the_string
    return (the_string[:max_length_including_dots - 3] + "..." if len(the_string) > max_length_including_dots else the_string)


def max_safe(full_list):
    return max(i for i in full_list if i is not None)


def get_full_url(relative_url):
    # Kept for existing callers; dojo.site_url.absolute_url is the helper to use.
    return absolute_url(relative_url)


def get_site_url():
    # Kept for existing callers; dojo.site_url.site_url is the helper to use.
    return site_url()


@receiver(post_save, sender=User)
@receiver(post_save, sender=Dojo_User)
def user_post_save(sender, instance, created, **kwargs):
    # Default-Notifications row creation for new users lives in
    # dojo.notifications.signals.create_default_notifications.
    # Default-group Dojo_Group_Member bootstrapping lives in
    # pro.authorization.signals (RBAC ownership is Pro's responsibility).

    # Superusers shall always be staff
    if instance.is_superuser and not instance.is_staff:
        instance.is_staff = True
        instance.save()


def get_return_url(request):
    return_url = request.POST.get("return_url", None)
    if return_url is None or not return_url.strip():
        # for some reason using request.GET.get('return_url') never works
        return_url = request.GET["return_url"] if "return_url" in request.GET else None  # noqa: SIM401

    return return_url or None


def redirect_to_return_url_or_else(request, or_else):
    return_url = get_return_url(request)

    if return_url:
        # logger.debug('redirecting to %s: ', return_url.strip())
        return redirect(request, return_url.strip())
    if or_else:
        return redirect(request, or_else)
    messages.add_message(request, messages.ERROR, _("Unable to redirect anywhere."), extra_tags="alert-danger")
    return redirect(request, request.get_full_path())


def redirect(request, redirect_to):
    """Only allow redirects to allowed_hosts to prevent open redirects"""
    if url_has_allowed_host_and_scheme(redirect_to, allowed_hosts=None):
        return HttpResponseRedirect(redirect_to)
    msg = "invalid redirect, host and scheme not in allowed_hosts"
    raise ValueError(msg)


def file_size_mb(file_obj):
    if file_obj:
        file_obj.seek(0, 2)
        size = file_obj.tell()
        file_obj.seek(0, 0)
        if size > 0:
            return size / 1048576
    return 0


def is_scan_file_too_large(scan_file):
    if hasattr(settings, "SCAN_FILE_MAX_SIZE"):
        size = file_size_mb(scan_file)
        if size > get_setting("SCAN_FILE_MAX_SIZE"):
            return True
    return False


def queryset_check(query):
    return query if isinstance(query, QuerySet) else query.qs


from dojo.notifications.helper import sla_compute_and_notify  # noqa: E402, F401  -- backward compat


def get_words_for_field(model, fieldname):
    max_results = getattr(settings, "MAX_AUTOCOMPLETE_WORDS", 20000)
    models = None
    if model == Finding:
        models = get_authorized_findings("view", user=get_current_user())
    elif model == Finding_Template:
        models = Finding_Template.objects.all()

    if models is not None:
        words = [
            word for field_value in models.order_by().filter(**{f"{fieldname}__isnull": False}).values_list(fieldname, flat=True).distinct()[:max_results] for word in (field_value.split() if field_value else []) if len(word) > 2
        ]
    else:
        words = []

    return sorted(set(words))


def get_current_user():
    return crum.get_current_user()


def get_current_request():
    return crum.get_current_request()


ALLOWED_LINK_SCHEMES = {"http", "https", "mailto"}


def create_bleached_link(url, title):
    # format_html escapes the values but does not block a javascript:/data: href.
    scheme = urlparse(url).scheme.lower()
    if scheme and scheme not in ALLOWED_LINK_SCHEMES:
        return escape(title)
    return format_html(
        '<a href="{}" target="_blank" rel="noopener noreferrer" title="{}">{}</a>',
        url, title, title,
    )


def get_object_or_none(klass, *args, **kwargs):
    """
    Use get() to return an object, or return None
    does not exist.
    klass may be a Model, Manager, or QuerySet object. All other passed
    arguments and keyword arguments are used in the get() query.
    Like with QuerySet.get(), MultipleObjectsReturned is raised if more than
    one object is found.
    """
    queryset = klass

    if hasattr(klass, "_default_manager"):
        queryset = klass._default_manager.all()

    if not hasattr(queryset, "get"):
        klass__name = klass.__name__ if isinstance(klass, type) else klass.__class__.__name__
        msg = (
            "First argument to get_object_or_None() must be a Model, Manager, "
            f"or QuerySet, not '{klass__name}'."
        )
        raise ValueError(msg)
    try:
        return queryset.get(*args, **kwargs)
    except queryset.model.DoesNotExist:
        return None


def get_last_object_or_none(klass, *args, **kwargs):
    """
    Use last() to return an object, or return None
    does not exist.
    klass may be a Model, Manager, or QuerySet object. All other passed
    arguments and keyword arguments are used in the get() query.
    Like with QuerySet.get(), MultipleObjectsReturned is raised if more than
    one object is found.
    """
    queryset = klass

    if hasattr(klass, "_default_manager"):
        queryset = klass._default_manager.all()

    if not hasattr(queryset, "get"):
        klass__name = klass.__name__ if isinstance(klass, type) else klass.__class__.__name__
        msg = (
            "First argument to get_last_object_or_None() must be a Model, Manager, "
            f"or QuerySet, not '{klass__name}'."
        )
        raise ValueError(msg)
    try:
        results = queryset.filter(*args, **kwargs).order_by("id")
        logger.debug("last_object_or_none: %s", results.query)
        return results.last()
    except queryset.model.DoesNotExist:
        return None


def add_success_message_to_response(message):
    if get_current_request():
        messages.add_message(get_current_request(),
                            messages.SUCCESS,
                            message,
                            extra_tags="alert-success")


def add_error_message_to_response(message):
    if get_current_request():
        messages.add_message(get_current_request(),
                            messages.ERROR,
                            message,
                            extra_tags="alert-danger")


def add_field_errors_to_response(form):
    if form and get_current_request():
        for error in form.errors.values():
            add_error_message_to_response(error)


def default_mass_model_writer(model_type, batch, fields):
    """Default mass_model_updater ``writer``: persist a batch via Django's bulk_update."""
    if not batch:
        return
    model_type.objects.bulk_update(batch, fields)


def _flush_mass_update(model_type, batch, fields, writer):
    """Persist a batch via the supplied writer, else the default writer."""
    if not batch:
        return
    (writer or default_mass_model_writer)(model_type, batch, fields)


def mass_model_updater(model_type, models, function, fields, page_size=1000, order="asc", log_prefix="", *, skip_unchanged=True, writer=None):
    """
    Using the default for model in queryset can be slow for large querysets. Even
    when using paging as LIMIT and OFFSET are slow on database. In some cases we can optimize
    this process very well if we can process the models ordered by id.
    In that case we don't need LIMIT or OFFSET, but can keep track of the latest id that
    was processed and continue from there on the next page. This is fast because
    it results in an index seek instead of executing the whole query again and skipping
    the first X items.

    When ``fields`` is given:
      - skip_unchanged (default True): rows whose tracked ``fields`` were not changed by
        ``function`` are not written. The pre-``function`` value of each tracked field is
        read with normal attribute access, so callers must ensure the tracked ``fields``
        are loaded by the queryset (i.e. not excluded via ``.only()``/``.defer()``);
        otherwise accessing a deferred tracked field issues a per-row query.
      - writer (optional): a callable ``writer(model_type, batch, fields)`` used to persist
        each batch instead of Django's ``bulk_update`` (e.g. a backend-specific fast path).
        Defaults to ``bulk_update``.
    """
    # force ordering by id to make our paging work
    last_id = 0
    models = models.order_by()
    if order == "asc":
        logger.debug("ordering ascending")
        models = models.order_by("id")
    elif order == "desc":
        logger.debug("ordering descending")
        models = models.order_by("-id")
        # get maximum, which is the first due to descending order
        first = models.first()
        if first:
            last_id = models.first().id + 1
    else:
        msg = "order must be asc or desc"
        raise ValueError(msg)
    # use filter to make count fast on mysql
    total_count = models.filter(id__gt=0).count()
    logger.debug("%s found %d models for mass update:", log_prefix, total_count)

    i = 0
    written = 0
    batch = []
    total_pages = (total_count // page_size) + 2
    # logger.debug("pages to process: %d", total_pages)
    logger.debug("%s%s out of %s models processed ...", log_prefix, i, total_count)
    for _p in range(1, total_pages):
        if order == "asc":
            page = models.filter(id__gt=last_id)[:page_size]
        else:
            page = models.filter(id__lt=last_id)[:page_size]

        logger.debug("page query: %s", page.query)
        for model in page:
            i += 1
            last_id = model.id

            # snapshot tracked fields before mutation; used to skip no-op writes.
            # Read via normal attribute access so the real persisted value is compared
            # (callers must load the tracked fields; see docstring).
            before = None
            if fields and skip_unchanged:
                before = [getattr(model, f) for f in fields]

            function(model)

            if fields and skip_unchanged and before is not None and all(
                getattr(model, f) == old for f, old in zip(fields, before, strict=True)
            ):
                # nothing changed for this row -> no write needed
                pass
            else:
                batch.append(model)

            if fields and len(batch) >= page_size:
                _flush_mass_update(model_type, batch, fields, writer)
                written += len(batch)
                batch = []
            elif not fields and len(batch) >= page_size:
                # function has side effects only; keep memory bounded
                batch = []

            if i > 0 and i % page_size == 0:
                logger.debug("%s%s out of %s models processed ...", log_prefix, i, total_count)

        logger.info("%s%s out of %s models processed ...", log_prefix, i, total_count)

    if fields and batch:
        _flush_mass_update(model_type, batch, fields, writer)
        written += len(batch)
    batch = []
    logger.info("%s%s out of %s models processed (%s written) ...", log_prefix, i, total_count, written)


def to_str_typed(obj):
    """For code that handles multiple types of objects, print not only __str__ but prefix the type of the object"""
    return f"{type(obj).__name__}: {obj}"


def get_product(obj):
    logger.debug("getting product for %s:%s", type(obj), obj)
    if not obj:
        return None

    if isinstance(obj, Finding | Finding_Group):
        return obj.test.engagement.product

    if isinstance(obj, Test):
        return obj.engagement.product

    if isinstance(obj, Engagement):
        return obj.product

    if isinstance(obj, Product):
        return obj
    return None


def prod_name(obj):
    if not obj:
        return "Unknown"

    return get_product(obj).name


# Returns image locations by default (i.e. uploaded_files/09577eb1-6ccb-430b-bc82-0742d4c97a09.png)
# if return_objects=True, return the FileUPload object instead of just the file location
def get_file_images(obj, *, return_objects=False):
    logger.debug("getting images for %s:%s", type(obj), obj)
    files = None
    if not obj:
        return files
    files = obj.files.all()

    images = []
    for file in files:
        file_name = file.file.name
        file_type = mimetypes.guess_type(file_name)[0]
        if file_type and "image" in file_type:
            if return_objects:
                images.append(file)
            else:
                images.append(file_name)
    return images


def get_enabled_notifications_list():
    # Alerts need to enabled by default
    enabled = ["alert"]
    enabled.extend(choice[0] for choice in NOTIFICATION_CHOICES if get_system_setting(f"enable_{choice[0]}_notifications"))
    return enabled


def is_finding_groups_enabled():
    """Returns true is feature is enabled otherwise false"""
    return get_system_setting("enable_finding_groups")


# Supported object types for async cascade deletion
ASYNC_DELETE_SUPPORTED_TYPES = (Product_Type, Product, Engagement, Test)

# Finding scope filters per model type — used to build the finding queryset
# for bulk deletion before cascade_delete handles the rest.
FINDING_SCOPE_FILTERS = {
    Product_Type: "test__engagement__product__prod_type",
    Product: "test__engagement__product",
    Engagement: "test__engagement",
    Test: "test",
}


def _get_object_name(obj):
    """Get the class name of an object or model class."""
    if obj.__class__.__name__ == "ModelBase":
        return obj.__name__
    return obj.__class__.__name__


def _async_delete_object(model_label, pk, *, is_retry=False):
    """
    Delete an object and all its related objects using the SQL cascade walker.

    Takes ``(model_label, pk)`` (e.g. ``("dojo.product", 42)``) so the task
    arguments are JSON-serializable. The instance is refetched in the worker.

    Handles Python-level concerns (duplicates, integrators, M2M, file cleanup,
    product grading) explicitly, then uses cascade_delete_related_objects() for
    efficient bottom-up SQL deletion of all FK-related tables. The top-level
    object is deleted via ORM obj.delete() to fire Django signals.

    Steps 1-4 refetch or re-filter what they delete, so calling this again after a
    failure in one of them resumes from whatever is left. Steps 5 and 6 are NOT
    resumable: once the top-level obj.delete() commits, a re-invocation finds nothing
    and returns early, so any post-delete work is skipped rather than redone. Pass
    ``is_retry=True`` on a re-invocation so that case is logged as the anomaly it is.
    """
    from django.apps import apps  # noqa: PLC0415

    from dojo.finding.helper import (  # noqa: PLC0415 circular import
        bulk_delete_findings,
        prepare_duplicates_for_delete,
    )
    from dojo.utils_cascade_delete import cascade_delete_related_objects  # noqa: PLC0415 circular import

    Model = apps.get_model(model_label)
    obj = Model.objects.filter(pk=pk).first()
    if obj is None:
        if is_retry:
            # The top-level delete committed and the conflict came after it, so the
            # object is gone and step 6 never ran. Louder than the first-call case:
            # nothing is broken, but a product grade may now be stale.
            logger.warning(
                "ASYNC_DELETE: %s pk=%s already gone on a retry -- the delete itself "
                "completed, but post-delete work (product grading) was not redone",
                model_label, pk,
            )
        else:
            logger.info("ASYNC_DELETE: %s pk=%s already gone, nothing to do", model_label, pk)
        return

    logger.debug("ASYNC_DELETE: Deleting %s: %s", _get_object_name(obj), obj)
    if not isinstance(obj, ASYNC_DELETE_SUPPORTED_TYPES):
        logger.debug("ASYNC_DELETE: %s async delete not supported. Deleting normally: %s", _get_object_name(obj), obj)
        obj.delete()
        return

    obj_name = _get_object_name(obj)
    logger.info("ASYNC_DELETE: Starting deletion of %s: %s", obj_name, obj)

    # Capture product reference before deletion for product grading at the end
    product = None
    with suppress(Product.DoesNotExist, Engagement.DoesNotExist, Test.DoesNotExist):
        if isinstance(obj, Product):
            product = obj
        elif isinstance(obj, Engagement):
            product = obj.product
        elif isinstance(obj, Test):
            product = obj.engagement.product

    # Step 1: Determine finding scope
    scope_field = FINDING_SCOPE_FILTERS.get(type(obj))
    if scope_field:
        finding_qs = Finding.objects.filter(**{scope_field: obj})
        # cascade_root is some context we provide to the bulk_delete_findings function
        cascade_root = {"model": obj._meta.label_lower, "pk": obj.pk}

        # Step 2: Prepare duplicate clusters (must happen before any deletion)
        # When CASCADE_DELETE=True, reconfigure_duplicate_cluster skips reconfiguration —
        # and deletes any outside scope duplicates to avoid FK violations during chunked deletion.
        prepare_duplicates_for_delete(obj)

        # Step 3: Delete the main scope findings
        chunk_size = get_setting("ASYNC_OBEJECT_DELETE_CHUNK_SIZE")
        bulk_delete_findings(
            finding_qs,
            chunk_size=chunk_size,
            cascade_root=cascade_root,
        )

    # Step 4: Delete all remaining related objects (Tests, Engagements,
    # Endpoints, etc.) via SQL cascade. Findings are already gone, so
    # skip_relations={Finding} avoids walking empty relations.
    # Single transaction is fine here — the heavy relations (Findings,
    # Endpoint_Status) are already deleted; only lightweight rows remain.
    pk_query = type(obj).objects.filter(pk=obj.pk)
    with transaction.atomic():
        cascade_delete_related_objects(type(obj), pk_query, skip_relations={Finding})

    # Step 5: Delete the top-level object via ORM to fire Django signals
    # (post_delete notifications, pghistory audit, Pro signals).
    # All children are already gone so this is a single-row DELETE.
    obj.delete()

    # Step 6: Recalculate product grade once (Engagement/Test deletes only). Skip when the
    # deleted object is the Product itself — it is removed in step 6 and grading is pointless.
    # For Product TYpe deletiongs we don't have a product instance, so this never fires.
    if product and not isinstance(obj, Product):
        perform_product_grading(product)

    logger.info("ASYNC_DELETE: Successfully deleted %s: %s", obj_name, obj)


# Seconds before the first retry; doubled on each subsequent attempt.
ASYNC_DELETE_RETRY_DELAY = 5
# How often to retry before reporting the conflict as a failure.
ASYNC_DELETE_MAX_CONFLICT_RETRIES = 3


def _is_retryable_delete_conflict(exc):
    """
    Whether a delete failure is a lost concurrency race worth retrying.

    Two shapes, both caused by another transaction touching the same rows while the
    cascade delete runs, and both cleared by re-running the resumable body:

    * a deadlock or serialization failure raised mid-cascade (``OperationalError``); and
    * a foreign-key violation from an import committing a new child row -- e.g. a
      ``Test_Import`` for a ``Test`` being deleted -- between the cascade step (which
      cleared the old children) and the top-level ``obj.delete()`` (``IntegrityError``).

    Any other DB error (a statement timeout, a unique violation, a dropped connection) is
    not a lost race, so it is surfaced rather than retried.
    """
    return is_transient_db_conflict(exc) or is_foreign_key_conflict(exc)


@app.task(bind=True)
def async_delete_task(self, model_label, pk, **kwargs):
    """
    Celery entry point for cascade deletion, retrying transient DB conflicts.

    Deterministic lock ordering in the tag bookkeeping (see
    ``dojo.tags.utils.bulk_remove_all_tags``) is what stops these deletes deadlocking
    against each other. This retry is the backstop for the conflicts that ordering
    cannot rule out -- a delete overlapping an import, say -- because the aborted
    transaction's work is not wrong, only rolled back, and failing here would leave the
    object partly deleted. That overlap has two shapes: a deadlock/serialization failure,
    and a foreign-key violation when the import commits a new child row referencing a row
    being deleted (see ``_is_retryable_delete_conflict``); both are retried the same way.

    Only applies to background execution: under eager execution Celery re-runs the body
    inline and ignores ``countdown``, which would retry into an unfinished conflicting
    transaction, so eager callers get the error instead.

    Accepts **kwargs for _pgh_context injected by dojo_dispatch_task.
    Uses PgHistoryTask base class (default) to preserve pghistory context for audit trail.
    """
    retries = self.request.retries
    try:
        _async_delete_object(model_label, pk, is_retry=retries > 0)
    except (OperationalError, IntegrityError) as exc:
        if not _is_retryable_delete_conflict(exc):
            raise
        if self.request.is_eager:
            # Verified against celery 5.6.3: under apply() retry re-invokes the body
            # immediately and drops countdown, so retrying would just re-run the whole
            # delete inside the caller's request while the winner may still be open.
            logger.warning(
                "ASYNC_DELETE: transient DB conflict on %s pk=%s running eagerly; "
                "not retrying because eager retries ignore the backoff: %s",
                model_label, pk, exc,
            )
            raise
        if retries >= ASYNC_DELETE_MAX_CONFLICT_RETRIES:
            logger.error(
                "ASYNC_DELETE: giving up on %s pk=%s after %s transient DB conflict(s): %s",
                model_label, pk, retries, exc,
            )
            raise
        # Stagger tasks that deadlocked against each other so they do not collide
        # again on the retry. The pk is a stable per-task offset, so no randomness
        # is needed to spread them out.
        backoff = ASYNC_DELETE_RETRY_DELAY * (2 ** retries)
        countdown = backoff + backoff * (pk % 100) / 100
        logger.warning(
            "ASYNC_DELETE: transient DB conflict on %s pk=%s, retry %s/%s in %.1fs: %s",
            model_label, pk, retries + 1, ASYNC_DELETE_MAX_CONFLICT_RETRIES, countdown, exc,
        )
        raise self.retry(exc=exc, countdown=countdown, max_retries=ASYNC_DELETE_MAX_CONFLICT_RETRIES)


class async_delete:

    """
    Entry point class for async object deletion.

    Usage:
        async_del = async_delete()
        async_del.delete(instance)

    This class dispatches deletion to module-level Celery tasks via dojo_dispatch_task,
    which properly handles user context injection and pghistory context.
    """

    def delete(self, obj, **kwargs):
        """
        Entry point to delete an object asynchronously.

        Dispatches to async_delete_task via dojo_dispatch_task to ensure proper
        handling of user context and _pgh_context.
        """
        from dojo.celery_dispatch import dojo_dispatch_task  # noqa: PLC0415 circular import

        dojo_dispatch_task(async_delete_task, obj._meta.label_lower, obj.pk, **kwargs)

    @staticmethod
    def get_object_name(obj):
        return _get_object_name(obj)


@receiver(user_logged_in)
def log_user_login(sender, request, user, **kwargs):
    # to cover more complex cases:
    # http://stackoverflow.com/questions/4581789/how-do-i-get-user-ip-address-in-django

    logger.info("login user: %s via ip: %s", user.username, request.META.get("REMOTE_ADDR"))


@receiver(user_logged_out)
def log_user_logout(sender, request, user, **kwargs):

    # user can be None: Django's auth.logout() sends user_logged_out with user=None whenever the
    # request has no authenticated user. This happens on an IdP-initiated SAML single-logout
    # (POST /saml2/ls/) whose Django session has already expired -- djangosaml2 still calls
    # auth.logout(request), so the signal fires with no user. Guard so logout cannot 500.
    username = user.username if user is not None else "<anonymous>"
    logger.info("logout user: %s via ip: %s", username, request.META.get("REMOTE_ADDR"))


@receiver(user_login_failed)
def log_user_login_failed(sender, credentials, request, **kwargs):

    if "username" in credentials:
        logger.warning("login failed for: %s via ip: %s", credentials["username"], request.META["REMOTE_ADDR"])
    else:
        logger.error("login failed because of missing username via ip: %s", request.META["REMOTE_ADDR"])


def get_password_requirements_string():
    s = "Password must contain {minimum_length} to {maximum_length} characters".format(
        minimum_length=int(get_system_setting("minimum_password_length")),
        maximum_length=int(get_system_setting("maximum_password_length")))

    if bool(get_system_setting("lowercase_character_required")):
        s += ", one lowercase letter (a-z)"
    if bool(get_system_setting("uppercase_character_required")):
        s += ", one uppercase letter (A-Z)"
    if bool(get_system_setting("number_character_required")):
        s += ", one number (0-9)"
    if bool(get_system_setting("special_character_required")):
        s += ', one special character (()[]{}|\\`~!@#$%^&*_-+=;:\'",<>./?)'

    if s.count(", ") == 1:
        password_requirements_string = s.rsplit(", ", 1)[0] + " and " + s.rsplit(", ", 1)[1]
    elif s.count(", ") > 1:
        password_requirements_string = s.rsplit(", ", 1)[0] + ", and " + s.rsplit(", ", 1)[1]
    else:
        password_requirements_string = s

    return password_requirements_string + "."


def get_zero_severity_level():
    return {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}


def sum_by_severity_level(metrics):
    values = get_zero_severity_level()

    for m in metrics:
        if values.get(m.get("severity")) is not None:
            values[m.get("severity")] += 1

    return values


def calculate_finding_age(f):
    start_date = f.get("date", None)
    if start_date and isinstance(start_date, str):
        start_date = parse(start_date).date()

    if isinstance(start_date, datetime):
        start_date = start_date.date()

    if f.get("mitigated"):
        mitigated_date = f.get("mitigated")
        if isinstance(mitigated_date, datetime):
            mitigated_date = f.get("mitigated").date()
        diff = mitigated_date - start_date
    else:
        diff = timezone.now().date() - start_date
    days = diff.days
    return max(0, days)


def get_open_findings_burndown(product):
    findings = Finding.objects.filter(test__engagement__product=product, duplicate=False)
    f_list = list(findings)

    curr_date = datetime.combine(timezone.now().date(), datetime.min.time())
    curr_date = timezone.make_aware(curr_date)
    start_date = curr_date - timedelta(days=90)

    critical_count = 0
    high_count = 0
    medium_count = 0
    low_count = 0
    info_count = 0

    # count all findings older than 90 days that are still active OR will be mitigated/risk-accepted in the next 90 days
    for f in list(findings.filter(date__lt=start_date)):
        if f.active:
            if f.severity == "Critical":
                critical_count += 1
            if f.severity == "High":
                high_count += 1
            if f.severity == "Medium":
                medium_count += 1
            if f.severity == "Low":
                low_count += 1
            if f.severity == "Info":
                info_count += 1
        elif f.is_mitigated:
            f_mitigated_date = f.mitigated.timestamp()
            if f_mitigated_date >= start_date.timestamp():
                if f.severity == "Critical":
                    critical_count += 1
                if f.severity == "High":
                    high_count += 1
                if f.severity == "Medium":
                    medium_count += 1
                if f.severity == "Low":
                    low_count += 1
                if f.severity == "Info":
                    info_count += 1
        elif f.risk_accepted:
            # simple risk acceptance does not have a risk acceptance object, so we fall back to creation date.
            f_risk_accepted_date = f.created.timestamp()
            if f.risk_acceptance:
                f_risk_accepted_date = f.risk_acceptance.created.timestamp()
            if f_risk_accepted_date >= start_date.timestamp():
                if f.severity == "Critical":
                    critical_count += 1
                if f.severity == "High":
                    high_count += 1
                if f.severity == "Medium":
                    medium_count += 1
                if f.severity == "Low":
                    low_count += 1
                if f.severity == "Info":
                    info_count += 1

    running_min, running_max = float("inf"), float("-inf")
    past_90_days = {
        "Critical": [],
        "High": [],
        "Medium": [],
        "Low": [],
        "Info": [],
    }

    # count the number of open findings for the 90-day window
    for i in range(90, -1, -1):
        start = (curr_date - timedelta(days=i))

        d_start = start.timestamp()
        d_end = (start + timedelta(days=1)).timestamp()

        for f in f_list:
            # If a finding was opened on this day we add it to the counter of that day
            f_open_date = datetime.combine(f.date, datetime.min.time()).timestamp()
            if f_open_date >= d_start and f_open_date < d_end:
                if f.severity == "Critical":
                    critical_count += 1
                if f.severity == "High":
                    high_count += 1
                if f.severity == "Medium":
                    medium_count += 1
                if f.severity == "Low":
                    low_count += 1
                if f.severity == "Info":
                    info_count += 1

            # If a finding was mitigated on this day we subtract it
            if f.is_mitigated:
                f_mitigated_date = f.mitigated.timestamp()
                if f_mitigated_date >= d_start and f_mitigated_date < d_end:
                    if f.severity == "Critical":
                        critical_count -= 1
                    if f.severity == "High":
                        high_count -= 1
                    if f.severity == "Medium":
                        medium_count -= 1
                    if f.severity == "Low":
                        low_count -= 1
                    if f.severity == "Info":
                        info_count -= 1

            # If a finding was risk accepted on this day we subtract it
            elif f.risk_accepted:
                f_risk_accepted_date = f.created.timestamp()
                if f.risk_acceptance:
                    f_risk_accepted_date = f.risk_acceptance.created.timestamp()
                if f_risk_accepted_date >= d_start and f_risk_accepted_date < d_end:
                    if f.severity == "Critical":
                        critical_count -= 1
                    if f.severity == "High":
                        high_count -= 1
                    if f.severity == "Medium":
                        medium_count -= 1
                    if f.severity == "Low":
                        low_count -= 1
                    if f.severity == "Info":
                        info_count -= 1

        f_day = [critical_count, high_count, medium_count, low_count, info_count]
        running_min = min(running_min, *f_day)
        running_max = max(running_max, *f_day)

        past_90_days["Critical"].append([d_start * 1000, critical_count])
        past_90_days["High"].append([d_start * 1000, high_count])
        past_90_days["Medium"].append([d_start * 1000, medium_count])
        past_90_days["Low"].append([d_start * 1000, low_count])
        past_90_days["Info"].append([d_start * 1000, info_count])

    past_90_days["y_max"] = running_max
    past_90_days["y_min"] = running_min

    return past_90_days


def get_custom_method(setting_name: str) -> Callable | None:
    """
    Attempts to load and return the method specified by fully-qualified name at the given setting.

    :param setting_name: The name of the setting that holds the fqname of the Python method we want to load
    :return: The callable if it was able to be loaded, else None
    """
    if fq_name := getattr(settings, setting_name, None):
        try:
            mn, _, fn = fq_name.rpartition(".")
            m = importlib.import_module(mn)
            return getattr(m, fn)
        except ModuleNotFoundError:
            pass
    return None


def generate_file_response(file_object: FileUpload) -> FileResponse:
    """
    Serve an uploaded file in a uniformed way.

    This function assumes all permissions have previously validated/verified
    by the caller of this function.

    The file is read through the field's storage backend (``storage.exists``,
    ``storage.size`` and ``storage.open``), never through a path built from
    ``MEDIA_ROOT``, so it works with any configured Django storage backend.
    """
    # Quick check to ensure we have the right type of object
    if not isinstance(file_object, FileUpload):
        msg = f"FileUpload object expected but type <{type(file_object)}> received."
        raise TypeError(msg)
    field_file = file_object.file
    storage = field_file.storage
    name = field_file.name
    # Clean the title by removing some problematic characters
    cleaned_file_name = re.sub(r'[<>:"/\\|?*`=\'&%#;]', "-", file_object.title)
    # The database may reference a file that is no longer present in storage (e.g. media
    # that was never persisted or was removed out of band). Reading its size in that case
    # raises a low-level FileNotFoundError that surfaces as an HTTP 500.
    # Treat a missing file as a 404 so the caller gets a clean "not found" response.
    if not name or not storage.exists(name):
        msg = f"File {cleaned_file_name} could not be found on disk"
        raise Http404(msg)
    full_file_name = f"{cleaned_file_name}{Path(name).suffix}"
    response = FileResponse(
        storage.open(name, "rb"),
        filename=full_file_name,
        content_type=mimetypes.guess_type(name)[0] or "application/octet-stream",
    )
    # Add some important headers
    response["Content-Disposition"] = f'attachment; filename="{full_file_name}"'
    response["Content-Length"] = storage.size(name)
    return response


def generate_file_response_from_file_path(
    file_path: str, file_name: str | None = None, file_size: int | None = None,
) -> FileResponse:
    """Serve an local file in a uniformed way."""
    # Determine the file path
    path = Path(file_path)
    # Guard against a missing file on disk so callers that pass a raw path (e.g. the
    # engagement threat model download) also get a clean 404 instead of a low-level
    # FileNotFoundError bubbling up as an HTTP 500.
    if not path.is_file():
        msg = f"File {path.name} could not be found on disk"
        raise Http404(msg)
    file_extension = path.suffix
    # Determine the file name if not supplied. path.stem is the final path component
    # without its extension (the previous Path.rsplit call raised AttributeError, so this
    # branch — reached e.g. by the engagement threat-model download, which passes no
    # file_name — always 500'd).
    if file_name is None:
        file_name = path.stem
    # Determine the file size if not supplied
    if file_size is None:
        file_size = pathlib.Path(file_path).stat().st_size
    # Generate the FileResponse
    full_file_name = f"{file_name}{file_extension}"
    response = FileResponse(
        path.open("rb"),
        filename=full_file_name,
        content_type=mimetypes.guess_type(file_path)[0] or "application/octet-stream",
    )
    # Add some important headers
    response["Content-Disposition"] = f'attachment; filename="{full_file_name}"'
    response["Content-Length"] = file_size
    return response


def parse_cvss_data(cvss_vector_string: str) -> dict:
    if not cvss_vector_string:
        return {}

    vectors = cvss.parser.parse_cvss_from_text(cvss_vector_string)
    if len(vectors) > 0:
        vector = vectors[0]
        # For CVSS2, environmental score is at index 2
        # For CVSS3, environmental score is at index 2
        # For CVSS4, only base score is available (at index 0)
        # These CVSS2/3/4 objects do not have a version field (only a minor_version field)
        major_version = cvssv2 = cvssv2_score = cvssv3 = cvssv3_score = cvssv4 = cvssv4_score = severity = None
        if type(vector) is CVSS4:
            major_version = 4
            cvssv4 = vector.clean_vector()
            cvssv4_score = vector.scores()[0]
            logger.debug("CVSS4 vector: %s, score: %s", cvssv4, cvssv4_score)
            severity = vector.severities()[0]
        elif type(vector) is CVSS3:
            major_version = 3
            cvssv3 = vector.clean_vector()
            cvssv3_score = vector.scores()[2]
            severity = vector.severities()[0]
        elif type(vector) is CVSS2:
            # CVSS2 is not supported, but we return it anyway to allow parser to use the severity or score for other purposes
            cvssv2 = vector.clean_vector()
            cvssv2_score = vector.scores()[2]
            severity = vector.severities()[0]
            major_version = 2

        return {
            "major_version": major_version,
            "cvssv2": cvssv2,
            "cvssv2_score": cvssv2_score,
            "cvssv3": cvssv3,
            "cvssv3_score": cvssv3_score,
            "cvssv4": cvssv4,
            "cvssv4_score": cvssv4_score,
            "severity": severity,
        }
    logger.debug("No valid CVSS3 or CVSS4 vector found in %s", cvss_vector_string)
    return {}


def truncate_timezone_aware(dt):
    """
    Truncate datetime to date and make it timezone-aware.
    This replaces the django_filters._truncate function which creates naive datetimes.
    """
    if dt is None:
        return None

    # Get the date part and create a new datetime at midnight
    truncated = datetime.combine(dt.date(), datetime.min.time())

    # Make it timezone-aware if it isn't already
    if timezone.is_naive(truncated):
        truncated = timezone.make_aware(truncated)

    return truncated


def redirect_view(to: str):
    """"View" that redirects to the view named in 'to.'"""
    def _redirect(request, **kwargs):
        return django_redirect(to, **kwargs)
    return _redirect
