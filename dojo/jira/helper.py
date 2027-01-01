import importlib
import io
import json
import logging
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import requests
from django.conf import settings
from django.contrib import messages
from django.core.cache import cache
from django.db import IntegrityError, transaction
from django.db.models import Q
from django.template import TemplateDoesNotExist
from django.template.loader import render_to_string
from django.urls import reverse
from django.utils import timezone
from django.utils.translation import gettext as _
from jira import JIRA
from jira.exceptions import JIRAError

from dojo.celery import app
from dojo.celery_dispatch import dojo_dispatch_task
from dojo.forms import JIRAEngagementForm, JIRAProjectForm
from dojo.location.feature import locations_enabled
from dojo.models import (
    Engagement,
    Finding,
    Finding_Group,
    JIRA_Instance,
    JIRA_Issue,
    JIRA_Project,
    Notes,
    Product,
    Risk_Acceptance,
    System_Settings,
    Test,
    User,
)
from dojo.notifications.helper import create_notification
from dojo.system_settings.behaviour import get_setting as get_behaviour_setting
from dojo.system_settings.behaviour import jira_timeout
from dojo.utils import (
    add_error_message_to_response,
    get_file_images,
    get_full_url,
    get_object_or_none,
    get_system_setting,
    prod_name,
    to_str_typed,
    truncate_with_dots,
)
from dojo.utils_ssrf import describe_request_failure, guard_configured_url_session

logger = logging.getLogger(__name__)

RESOLVED_STATUS = [
    "Inactive",
    "Mitigated",
    "False Positive",
    "Out of Scope",
    "Duplicate",
]

OPEN_STATUS = [
    "Active",
    "Verified",
]


def is_jira_enabled():
    if not get_system_setting("enable_jira"):
        logger.debug("JIRA is disabled, not doing anything")
        return False

    return True


def is_jira_configured_and_enabled(obj):
    if not is_jira_enabled():
        return False

    jira_project = get_jira_project(obj)
    if jira_project is None:
        logger.debug('JIRA project not found for: "%s" not doing anything', obj)
        return False

    return jira_project.enabled


def is_push_to_jira(instance, push_to_jira_parameter=None):
    if not is_jira_configured_and_enabled(instance):
        return False

    jira_project = get_jira_project(instance)

    # caller explicitly stated true or false (False is different from None!)
    if push_to_jira_parameter is not None:
        return push_to_jira_parameter

    # Check to see if jira project is disabled to prevent pushing findings
    if not jira_project.enabled:
        return False

    # push_to_jira was not specified, so look at push_all_issues in JIRA_Project
    return jira_project.push_all_issues


def is_push_all_issues(instance):
    if not is_jira_configured_and_enabled(instance):
        return False

    if jira_project := get_jira_project(instance):
        # Check to see if jira project is disabled to prevent pushing findings
        if not jira_project.enabled:
            return None
        return jira_project.push_all_issues
    return None


def _safely_get_obj_status_for_jira(obj: Finding | Finding_Group, *, isenforced: bool = False) -> str:
    # Accommodating a strange behavior where a obj sometimes prefers `obj.status` rather than `obj.status()`
    status = []
    if isinstance(obj, Finding):
        try:
            return obj.status()
        except TypeError:  # TypeError: 'str' object is not callable
            return obj.status

    if isinstance(obj, Finding_Group):
        # only consider findings that are above the minimum threshold, but includ inactive and non-verified findings
        findings = get_finding_group_findings_above_threshold(obj)
        if not findings:
            return ["Empty", "Inactive"]

        for find in findings:
            logger.debug(f"Finding {find.id} status {find.active} {find.verified} {find.is_mitigated}")

        # This iterates 3 times over the list of findings, but any code doing 1 iteration would looke it's from 1990
        if any(find.active for find in findings):
            status += ["Active"]

        if any((find.active and find.verified) for find in findings):
            status += ["Verified"]

        if all(find.is_mitigated for find in findings):
            status += ["Mitigated", "Inactive"]

    # if no active findings are found, we must assume the status is inactive
    return status or ["Inactive"]


def is_keep_in_sync_with_jira(obj: Finding | Finding_Group, prefetched_jira_instance: JIRA_Instance = None):
    """Determine if any automatic sync should occur"""
    jira_issue_exists = False
    # Check for a jira issue on each type of object
    if isinstance(obj, Finding):
        jira_issue_exists = obj.has_jira_issue or (obj.finding_group and obj.finding_group.has_jira_issue)
    elif isinstance(obj, Finding_Group):
        jira_issue_exists = obj.has_jira_issue
    # Now determine if we need to pull the jira instance to check if sync is enabled
    # but only if there is a jira issue that would need syncing
    if jira_issue_exists and (jira_instance := prefetched_jira_instance or get_jira_instance(obj)) is not None:
        return jira_instance.finding_jira_sync
    return False


def is_delete_sync_allowed(finding, push_to_jira=None):
    if push_to_jira is not None:
        return is_push_to_jira(finding, push_to_jira_parameter=push_to_jira)
    return bool(is_keep_in_sync_with_jira(finding) or is_push_all_issues(finding))


# checks if a finding can be pushed to JIRA
# optionally provides a form with the new data for the finding
# any finding that already has a JIRA issue can be pushed again to JIRA
# returns True/False, error_message, error_code
def can_be_pushed_to_jira(obj, form=None):
    # logger.debug('can be pushed to JIRA: %s', finding_or_form)
    jira_project = get_jira_project(obj)
    if not jira_project:
        return False, f"{to_str_typed(obj)} cannot be pushed to jira as there is no jira project configuration for this product.", "error_no_jira_project"

    if not jira_project.enabled:
        return False, f"{to_str_typed(obj)} cannot be pushed to jira as the jira project is not enabled.", "error_no_jira_project"

    if not hasattr(obj, "has_jira_issue"):
        return False, f"{to_str_typed(obj)} cannot be pushed to jira as there is no jira_issue attribute.", "error_no_jira_issue_attribute"

    if obj.has_jira_issue:
        # findings or groups already having an existing jira issue can always be pushed
        return True, None, None

    jira_minimum_threshold = None
    if System_Settings.objects.get().jira_minimum_severity:
        jira_minimum_threshold = Finding.get_number_severity(System_Settings.objects.get().jira_minimum_severity)

    isenforced = get_system_setting("enforce_verified_status", True) or get_system_setting("enforce_verified_status_jira", True)

    if isinstance(obj, Finding):
        if form:
            active = form["active"].value()
            verified = form["verified"].value()
            severity = form["severity"].value()
        else:
            active = obj.active
            verified = obj.verified
            severity = obj.severity

        logger.debug("can_be_pushed_to_jira: %s, %s, %s", active, verified, severity)

        if not active or (not verified and isenforced):
            logger.debug("Findings must be active and verified, if enforced by system settings, to be pushed to JIRA")
            return False, "Findings must be active and verified, if enforced by system settings, to be pushed to JIRA", "error_not_active_or_verified"

        if jira_minimum_threshold and jira_minimum_threshold > Finding.get_number_severity(severity):
            logger.debug(f"Finding below the minimum JIRA severity threshold ({System_Settings.objects.get().jira_minimum_severity}).")
            return False, f"Finding below the minimum JIRA severity threshold ({System_Settings.objects.get().jira_minimum_severity}).", "error_below_minimum_threshold"
    elif isinstance(obj, Finding_Group):
        finding_group_status = _safely_get_obj_status_for_jira(obj)
        if "Empty" in finding_group_status:
            return False, f"{to_str_typed(obj)} cannot be pushed to jira as it contains no findings above minimum treshold.", "error_empty"

        if isenforced and "Verified" not in finding_group_status:
            return False, f"{to_str_typed(obj)} cannot be pushed to jira as it contains no active and verified findings above minimum treshold.", "error_not_active_or_verified"

        if "Active" not in _safely_get_obj_status_for_jira(obj):
            return False, f"{to_str_typed(obj)} cannot be pushed to jira as it contains no active findings above minimum treshold.", "error_inactive"

    else:
        return False, f"{to_str_typed(obj)} cannot be pushed to jira as it is of unsupported type.", "error_unsupported"

    return True, None, None


# use_inheritance=True means get jira_project config from product if engagement itself has none
def get_jira_project(obj, *, use_inheritance=True, jira_enabled: bool = False):
    if not jira_enabled and not (jira_enabled := is_jira_enabled()):
        return None

    if obj is None:
        return None

    # logger.debug('get jira project for: ' + str(obj.id) + ':' + str(obj))

    if isinstance(obj, JIRA_Project):
        return obj

    if isinstance(obj, JIRA_Issue):
        if obj.jira_project:
            return obj.jira_project
        # some old jira_issue records don't have a jira_project, so try to go via the finding instead
        if (hasattr(obj, "finding") and obj.finding) or (hasattr(obj, "engagement") and obj.engagement):
            return get_jira_project(obj.finding, use_inheritance=use_inheritance, jira_enabled=jira_enabled)
        return None

    if isinstance(obj, Finding):
        finding = obj
        return get_jira_project(finding.test, jira_enabled=jira_enabled)

    if isinstance(obj, Finding_Group):
        return get_jira_project(obj.test, jira_enabled=jira_enabled)

    if isinstance(obj, Test):
        test = obj
        return get_jira_project(test.engagement, jira_enabled=jira_enabled)

    if isinstance(obj, Engagement):
        engagement = obj
        jira_project = None
        try:
            jira_project = engagement.jira_project  # first() doesn't work with prefetching
            if jira_project:
                logger.debug("found jira_project %s for %s", jira_project, engagement)
                return jira_project
        except JIRA_Project.DoesNotExist:
            pass  # leave jira_project as None

        if use_inheritance:
            logger.debug("delegating to product %s for %s", engagement.product, engagement)
            return get_jira_project(engagement.product, jira_enabled=jira_enabled)
        logger.debug("not delegating to product %s for %s", engagement.product, engagement)
        return None

    if isinstance(obj, Product):
        # TODO: refactor relationships, but now this would brake APIv1 (and v2?)
        product = obj
        jira_projects = product.jira_project_set.all()  # first() doesn't work with prefetching
        jira_project = jira_projects[0] if len(jira_projects) > 0 else None
        if jira_project:
            logger.debug("found jira_project %s for %s", jira_project, product)
            return jira_project

    logger.debug("no jira_project found for %s", obj)
    return None


def get_jira_instance(obj, jira_enabled: bool = False):  # noqa: FBT001, FBT002
    if not jira_enabled and not (jira_enabled := is_jira_enabled()):
        return None

    jira_project = get_jira_project(obj, jira_enabled=jira_enabled)
    if jira_project:
        logger.debug("found jira_instance %s for %s", jira_project.jira_instance, obj)
        return jira_project.jira_instance

    return None


def get_jira_url(obj):
    logger.debug("getting jira url")

    # finding + engagement
    issue = get_jira_issue(obj)
    if issue is not None:
        return get_jira_issue_url(issue)
    if isinstance(obj, Finding):
        # finding must only have url if there is a jira_issue
        # engagement can continue to show url of jiraproject instead of jira issue
        return None

    if isinstance(obj, JIRA_Project):
        return get_jira_project_url(obj)

    return get_jira_project_url(get_jira_project(obj))


def get_jira_issue_url(issue):
    logger.debug("getting jira issue url")
    jira_project = get_jira_project(issue)
    jira_instance = get_jira_instance(jira_project)
    if jira_instance is None:
        return None

    # example http://jira.com/browser/SEC-123
    return jira_instance.url + "/browse/" + issue.jira_key


def get_jira_project_url(obj):
    logger.debug("getting jira project url")
    jira_project = get_jira_project(obj) if not isinstance(obj, JIRA_Project) else obj

    if jira_project:
        logger.debug("getting jira project url2")
        jira_instance = get_jira_instance(obj)
        if jira_project and jira_instance:
            logger.debug("getting jira project url3")
            return jira_project.jira_instance.url + "/browse/" + jira_project.project_key

    return None


def get_jira_key(obj):
    if hasattr(obj, "has_jira_issue") and obj.has_jira_issue:
        return get_jira_issue_key(obj)

    if isinstance(obj, JIRA_Project):
        return get_jira_project_key(obj)

    return get_jira_project_key(get_jira_project(obj))


def get_jira_issue_key(obj):
    if obj.has_jira_issue:
        return obj.jira_issue.jira_key

    return None


def get_jira_project_key(obj):
    jira_project = get_jira_project(obj)

    if not get_jira_project:
        return None

    return jira_project.project_key


def get_jira_issue_template(obj):
    jira_project = get_jira_project(obj)

    template_dir = jira_project.issue_template_dir if jira_project else None
    if not template_dir:
        jira_instance = get_jira_instance(obj)
        template_dir = jira_instance.issue_template_dir if jira_instance else None

    # fallback to default as before
    if not template_dir:
        template_dir = "issue-trackers/jira_full/"

    if isinstance(obj, Finding_Group):
        return Path(template_dir) / "jira-finding-group-description.tpl"
    return Path(template_dir) / "jira-description.tpl"


def get_jira_creation(obj):
    if isinstance(obj, Finding | Engagement | Finding_Group):
        if obj.has_jira_issue:
            return obj.jira_issue.jira_creation
    return None


def get_jira_change(obj):
    if isinstance(obj, Finding | Engagement | Finding_Group):
        if obj.has_jira_issue:
            return obj.jira_issue.jira_change
    else:
        logger.debug("get_jira_change unsupported object type: %s", obj)
    return None


def get_epic_name_field_name(jira_instance):
    if not jira_instance or not jira_instance.epic_name_id:
        return None

    return "customfield_" + str(jira_instance.epic_name_id)


def get_jira_finding_text(jira_instance):
    if jira_instance and jira_instance.finding_text:
        return jira_instance.finding_text

    logger.debug("finding_text not found in Jira instance")
    return None


def has_jira_issue(obj: Finding | Engagement | Finding_Group) -> bool:
    return get_jira_issue(obj) is not None


def get_jira_issue(obj: Finding | Engagement | Finding_Group) -> JIRA_Issue | None:
    """
    This pattern is "cheaper" than the try/catch handling of the DoesNotExist exception
    that would happen if we try to access obj.jira_issue when there is none, and it also
    works with prefetch_related where the related object is None instead of a RelatedManager
    """
    return getattr(obj, "jira_issue", None)


def has_jira_configured(obj):
    return get_jira_project(obj) is not None


class AddressCheckedJIRA(JIRA):

    """
    A Jira client that uses the shared session for configured URLs.

    The library connects as soon as it is created, so its session is set up when it is assigned.
    """

    @property
    def _session(self):
        return self.__dict__.get("_session")

    @_session.setter
    def _session(self, session):
        self.__dict__["_session"] = session if session is None else guard_configured_url_session(session)


def connect_to_jira(jira_server, jira_username, jira_password):
    max_retries = get_behaviour_setting("JIRA_MAX_RETRIES")
    timeout = jira_timeout()

    return AddressCheckedJIRA(
        server=jira_server,
        basic_auth=(jira_username, jira_password),
        max_retries=max_retries,
        timeout=timeout,
        options={
            "verify": get_behaviour_setting("JIRA_SSL_VERIFY"),
            "headers": settings.ADDITIONAL_HEADERS,
        },
    )


def get_jira_connect_method():
    if hasattr(settings, "JIRA_CONNECT_METHOD"):
        try:
            mn, _, fn = settings.JIRA_CONNECT_METHOD.rpartition(".")
            m = importlib.import_module(mn)
            return getattr(m, fn)
        except ModuleNotFoundError:
            pass
    return connect_to_jira


def get_jira_description_context_method():
    """
    Return the callable that may adjust the issue description's template context.

    ``settings.JIRA_DESCRIPTION_CONTEXT_METHOD`` names it (``"module.function"``); it is called
    as ``method(obj, context)`` and returns the context to render. Without the setting the
    context is rendered as built.
    """
    if hasattr(settings, "JIRA_DESCRIPTION_CONTEXT_METHOD"):
        try:
            mn, _, fn = settings.JIRA_DESCRIPTION_CONTEXT_METHOD.rpartition(".")
            m = importlib.import_module(mn)
            return getattr(m, fn)
        except (ModuleNotFoundError, AttributeError, ValueError):
            pass
    return lambda _obj, context: context


NOT_AS_JIRA = "The address did not answer as Jira does."


def describe_connection_failure(error: Exception) -> str:
    """Describe a failed connection to Jira for a page or an alert. The log has the full answer."""
    if isinstance(error, JIRAError):
        if error.status_code is None:
            return NOT_AS_JIRA
        return f"Response status code: {error.status_code}"
    return describe_request_failure(error)


def _shorten(error: JIRAError | requests.exceptions.RequestException) -> None:
    """Leave only the description in an error, because the text of one ends up in alerts and responses."""
    description = describe_connection_failure(error)
    error.args = (description,)
    if isinstance(error, JIRAError):
        error.text, error.url, error.request, error.response = description, None, None, None


def _host_of(url: str) -> tuple[str | None, int | None]:
    """The host and port of a URL, without a port that is the usual one for its scheme."""
    parts = urlparse(url)
    return parts.hostname, None if parts.port == {"http": 80, "https": 443}.get(parts.scheme) else parts.port


def _is_from_jira(answer: requests.Response, jira: JIRA) -> bool:
    """Whether the configured host sent an answer, in the form Jira reports errors in."""
    if _host_of(answer.url) != _host_of(jira.server_url):
        return False
    try:
        content = answer.json()
    except ValueError:
        return False
    return isinstance(content, dict) and ("errorMessages" in content or "errors" in content)


def keep_answers_from_jira(error: Exception, jira: JIRA) -> None:
    """
    Shorten an error from a Jira client to what Jira says is wrong, or to a description when Jira did not say.

    A redirect, or an address in one of Jira's answers, can lead to another host. What that host
    answered, and what a connection ran into, is for the log.
    """
    if not isinstance(error, JIRAError | requests.exceptions.RequestException):
        return
    if isinstance(error, JIRAError):
        answer = error.response if error.response is not None else error.request
        if answer is None:  # The library's own message
            return
        if _is_from_jira(answer, jira):
            error.request = error.response = None  # Its text has the message, and these the headers and the body
            return
    logger.warning("A request to JIRA %s failed: %s", jira.server_url, error)
    _shorten(error)


def _shorten_errors(jira: JIRA) -> None:
    """
    Apply keep_answers_from_jira() to everything the client's session raises.

    An answer from a host that a redirect led to is an error too. The credentials are not sent
    there, so it is not an answer to the request, and the library quotes answers it cannot use.
    """
    send = jira._session.request

    def request(*args, **kwargs):
        try:
            answer = send(*args, **kwargs)
        except (JIRAError, requests.exceptions.RequestException) as e:
            keep_answers_from_jira(e, jira)
            raise
        except (KeyError, TypeError, ValueError) as e:  # From reading the answer, and can quote it
            logger.warning("An answer from JIRA %s could not be read: %s", jira.server_url, e)
            raise JIRAError(NOT_AS_JIRA) from e
        if answer.history and _host_of(answer.url) != _host_of(answer.history[0].url):
            logger.warning("A request to JIRA %s was redirected to %s", jira.server_url, answer.url)
            raise JIRAError(NOT_AS_JIRA)
        return answer

    jira._session.request = request


def get_jira_connection_raw(jira_server, jira_username, jira_password):
    try:
        connect_method = get_jira_connect_method()
        try:
            jira = connect_method(jira_server, jira_username, jira_password)
        except requests.exceptions.RequestException:  # Some of these are a ValueError too
            raise
        except (KeyError, TypeError, ValueError) as e:
            # The library reads the version, and how long to wait, out of the first answer.
            raise JIRAError(NOT_AS_JIRA) from e

        logger.debug("logged in to JIRA %s successfully", jira_server)

    except JIRAError as e:
        logger.exception("logged in to JIRA %s unsuccessful", jira_server)

        error_message = describe_connection_failure(e)

        if e.status_code in {401, 403}:
            log_jira_generic_alert("JIRA Authentication Error", error_message)
        else:
            log_jira_generic_alert("Unknown JIRA Connection Error", error_message)

        add_error_message_to_response("Unable to authenticate to JIRA. Please check the URL, username, password, captcha challenge, Network connection. Details in alert on top right. " + error_message)
        _shorten(e)
        raise

    except requests.exceptions.RequestException as re:
        logger.exception("Unknown JIRA Connection Error")
        error_message = describe_connection_failure(re)
        log_jira_generic_alert("Unknown JIRA Connection Error", error_message)

        add_error_message_to_response("Unable to authenticate to JIRA. Please check the URL, username, password, captcha challenge, Network connection. Details in alert on top right. " + error_message)
        _shorten(re)
        raise

    _shorten_errors(jira)
    return jira


# Gets a connection to a Jira server based on the finding
def get_jira_connection(obj):
    jira_instance = obj
    if not isinstance(jira_instance, JIRA_Instance):
        jira_instance = get_jira_instance(obj)

    if jira_instance is not None:
        return get_jira_connection_raw(jira_instance.url, jira_instance.username, jira_instance.password)
    return None


def jira_get_resolution_id(jira, issue, status):
    transitions = jira.transitions(issue)
    resolution_id = None
    for t in transitions:
        if t["name"] == "Resolve Issue":
            resolution_id = t["id"]
            break
        if t["name"] == "Reopen Issue":
            resolution_id = t["id"]
            break

    return resolution_id


def jira_transition(jira, issue, transition_id, fields=None):
    try:
        if issue and transition_id:
            if fields and not isinstance(fields, dict):
                # The transition ID is not part of `fields`; JIRA rejects anything but an object there.
                logger.warning(
                    "Ignoring transition fields %r for jira issue %s: expected a JSON object",
                    fields,
                    issue.key,
                )
                fields = None
            if fields:
                jira.transition_issue(issue, transition_id, fields=fields)
            else:
                jira.transition_issue(issue, transition_id)
            return True
    except JIRAError as jira_error:
        logger.debug("error transitioning jira issue " + issue.key + " " + str(jira_error))
        logger.exception("Error with Jira transation issue")
        alert_text = f"JiraError HTTP {jira_error.status_code}"
        if jira_error.url:
            alert_text += f" url: {jira_error.url}"
        if jira_error.text:
            alert_text += f"\ntext: {jira_error.text}"
        log_jira_generic_alert("error transitioning jira issue " + issue.key, alert_text)
        return None


# Used for unit testing so geting all the connections is manadatory
def get_jira_updated(finding):
    if finding.has_jira_issue:
        j_issue = finding.jira_issue.jira_id
    elif finding.finding_group and finding.finding_group.has_jira_issue:
        j_issue = finding.finding_group.jira_issue.jira_id

    if j_issue:
        project = get_jira_project(finding)
        issue = jira_get_issue(project, j_issue)
        return issue.fields.updated
    return None


# Used for unit testing so geting all the connections is manadatory
def get_jira_status(finding):
    if finding.has_jira_issue:
        j_issue = finding.jira_issue.jira_id
    elif finding.finding_group and finding.finding_group.has_jira_issue:
        j_issue = finding.finding_group.jira_issue.jira_id

    if j_issue:
        project = get_jira_project(finding)
        issue = jira_get_issue(project, j_issue)
        return issue.fields.status
    return None


# Used for unit testing so geting all the connections is manadatory
def get_jira_priortiy(finding):
    if finding.has_jira_issue:
        j_issue = finding.jira_issue.jira_id
    elif finding.finding_group and finding.finding_group.has_jira_issue:
        j_issue = finding.finding_group.jira_issue.jira_id

    if j_issue:
        project = get_jira_project(finding)
        issue = jira_get_issue(project, j_issue)
        return issue.fields.priority
    return None


# Used for unit testing so geting all the connections is manadatory
def get_jira_comments(finding):
    if finding.has_jira_issue:
        j_issue = finding.jira_issue.jira_id
    elif finding.finding_group and finding.finding_group.has_jira_issue:
        j_issue = finding.finding_group.jira_issue.jira_id

    if j_issue:
        project = get_jira_project(finding)
        issue = jira_get_issue(project, j_issue)
        return issue.fields.comment.comments
    return None


def _jira_config_failure_ttl():
    """Seconds to remember a project/issue-type level Jira failure. 0 disables the behavior."""
    return getattr(settings, "JIRA_CONFIG_FAILURE_CACHE_TTL", 300)


def _jira_config_failure_cache_key(jira_instance, project_key, issuetype_name):
    return f"jira_config_failure:{jira_instance.id}:{project_key}:{issuetype_name}"


def note_jira_config_failure(jira_instance, project_key, issuetype_name, exception, message):
    """
    Remember that this Jira project / issue type is currently unusable.

    A misconfiguration (project key renamed or archived, Create Issue permission revoked,
    issue type dropped from the project's scheme) fails identically for every object in an
    import. Without this, a single import repeats the same doomed metadata call, error log
    and user notification once per finding - hundreds of times, for minutes, with no chance
    of a different outcome.

    Only failures that cannot resolve themselves inside the cache window are recorded, so a
    timeout or a Jira-side 5xx still lets the next object retry normally. A status of None is
    what DefectDojo itself raises when Jira returns no matching project or issue type.
    """
    ttl = _jira_config_failure_ttl()
    if not ttl:
        return

    if exception is not None and getattr(exception, "status_code", None) not in {None, 400, 401, 403, 404}:
        return

    cache.set(_jira_config_failure_cache_key(jira_instance, project_key, issuetype_name), message, ttl)


def get_jira_config_failure(jira_instance, project_key, issuetype_name):
    """Return the remembered failure message for this Jira project / issue type, if any."""
    if not _jira_config_failure_ttl():
        return None

    return cache.get(_jira_config_failure_cache_key(jira_instance, project_key, issuetype_name))


def clear_jira_config_failure(jira_instance, project_key, issuetype_name):
    """Forget a remembered failure, so a fixed configuration recovers immediately."""
    cache.delete(_jira_config_failure_cache_key(jira_instance, project_key, issuetype_name))


def log_jira_generic_alert(title, description):
    """Creates a notification for JIRA errors happening outside the scope of a specific (finding/group/epic) object"""
    create_notification(
        event="jira_update",
        title=title,
        description=description,
        icon="bullseye",
        source="JIRA")


def log_jira_alert(error, obj):
    """Creates a notification for JIRA errors when handling a specific (finding/group/epic) object"""
    create_notification(
        event="jira_update",
        title="Error pushing to JIRA " + "(" + truncate_with_dots(prod_name(obj), 25) + ")",
        description=error + "\n" + to_str_typed(obj),
        url=obj.get_absolute_url(),
        icon="bullseye",
        source="Push to JIRA",
        obj=obj)


def log_jira_cannot_be_pushed_reason(error, obj):
    """Creates an Alert for GUI display  when handling a specific (finding/group/epic) object"""
    create_notification(
        event="jira_update",
        title="Error pushing to JIRA " + "(" + truncate_with_dots(prod_name(obj), 25) + ")",
        description=error + "\n" + obj.__class__.__name__,
        url=obj.get_absolute_url(),
        icon="bullseye",
        source="Push to JIRA",
        obj=obj,
        alert_only=True)


# Displays an alert for Jira notifications
def log_jira_message(text, finding):
    create_notification(
        event="jira_update",
        title="Pushing to JIRA: ",
        description=text + " Finding: " + str(finding.id),
        url=reverse("view_finding", args=(finding.id, )),
        icon="bullseye",
        source="JIRA", finding=finding)


def get_labels(obj):
    # Update Label with system settings label
    labels = []
    system_settings = System_Settings.objects.get()
    system_labels = system_settings.jira_labels
    prod_name_label = prod_name(obj).replace(" ", "_")
    jira_project = get_jira_project(obj)

    if system_labels:
        system_labels = system_labels.split()
        for system_label in system_labels:
            labels.append(system_label)
        # Update the label with the product name (underscore)
        labels.append(prod_name_label)

    # labels per-product/engagement
    if jira_project and jira_project.jira_labels:
        project_labels = jira_project.jira_labels.split()
        for project_label in project_labels:
            labels.append(project_label)
        # Update the label with the product name (underscore)
        if prod_name_label not in labels:
            labels.append(prod_name_label)

    if system_settings.add_vulnerability_id_to_jira_label or (jira_project and jira_project.add_vulnerability_id_to_jira_label):
        if isinstance(obj, Finding) and obj.vulnerability_ids:
            for vul_id in obj.vulnerability_ids:
                labels.append(vul_id)
        elif isinstance(obj, Finding_Group):
            for finding in obj.findings.all():
                for vul_id in finding.vulnerability_ids:
                    labels.append(vul_id)

    return labels


def get_tags(obj):
    # Update Label with system setttings label
    tags = []
    if isinstance(obj, Finding | Engagement):
        obj_tags = obj.tags.all()
        if obj_tags:
            tags.extend(str(tag.name.replace(" ", "-")) for tag in obj_tags)
    if isinstance(obj, Finding_Group):
        for finding in obj.findings.all():
            obj_tags = finding.tags.all()
            if obj_tags:
                for tag in obj_tags:
                    if tag not in tags:
                        tags.append(str(tag.name.replace(" ", "-")))

    return tags


def jira_summary(obj):
    summary = ""
    if isinstance(obj, Finding):
        summary = obj.title
    if isinstance(obj, Finding_Group):
        summary = obj.name

    return summary.replace("\r", "").replace("\n", "")[:255]


def jira_description(obj, **kwargs):
    template = get_jira_issue_template(obj)

    logger.debug("rendering description for jira from: %s", template)

    if isinstance(obj, Finding):
        kwargs["finding"] = obj
    elif isinstance(obj, Finding_Group):
        kwargs["finding_group"] = obj

    kwargs["V3_FEATURE_LOCATIONS"] = locations_enabled()
    kwargs = get_jira_description_context_method()(obj, kwargs)
    description = render_to_string(template, kwargs)
    defect_dojo_obj_url = get_full_url(obj.get_absolute_url())
    max_length = get_behaviour_setting("JIRA_DESCRIPTION_MAX_LENGTH")
    suffix = f"\n\nIssue Description Too Long: See [DefectDojo|{defect_dojo_obj_url}] for full description."
    if len(description) > max_length:
        # suffix can be longer after rendering do to urlenocoding, so we take twice the length of the suffix as a buffer
        description = description[:max_length - (2 * len(suffix))] + suffix
    logger.debug("rendered description: %s", description)
    return description


def jira_priority(obj):
    if isinstance(obj, Finding):
        return get_jira_instance(obj).get_priority(obj.severity)

    if isinstance(obj, Finding_Group):
        # priority based on qualified findings, so if alls criticals get closed, the priority will gets lowered etc
        active_findings = get_qualified_findings(obj)

        if not active_findings:
            # using a string literal "Info" as we don't really have a "enum" for this anywhere
            max_number_severity = Finding.get_number_severity("Info")
        else:
            max_number_severity = max(Finding.get_number_severity(find.severity) for find in active_findings)
        return get_jira_instance(obj).get_priority(Finding.get_severity(max_number_severity))

    msg = f"Unsupported object type for jira_priority: {obj.__class__.__name__}"
    raise ValueError(msg)


def jira_environment(obj):
    if isinstance(obj, Finding):
        if not locations_enabled():
            # TODO: Delete this after the move to Locations
            return "\n".join([str(endpoint) for endpoint in obj.endpoints.all()])
        return "\n".join([str(location_ref.location) for location_ref in obj.locations.all()])
    if isinstance(obj, Finding_Group):
        envs = [
            jira_environment(finding)
            for finding in obj.findings.all()
        ]

        jira_environments = [env for env in envs if env]
        return "\n".join(jira_environments)
    return ""


def push_to_jira(obj, *args, **kwargs):
    """
    Push an object to Jira, in the foreground or via a Celery worker.

    Returns a (success, message) tuple when the push ran in the foreground, and
    an AsyncResult when it was queued -- callers must not assume either shape.
    Pass force_sync=True if you need the tuple, or use interpret_push_result.
    """
    if obj is None:
        msg = "Cannot push None to JIRA"
        raise ValueError(msg)

    if isinstance(obj, Finding):
        if obj.has_finding_group:
            logger.debug("pushing finding group for %s to JIRA", obj)
            return dojo_dispatch_task(push_finding_group_to_jira, obj.finding_group.id, *args, **kwargs)
        return dojo_dispatch_task(push_finding_to_jira, obj.id, *args, **kwargs)

    if isinstance(obj, Finding_Group):
        return dojo_dispatch_task(push_finding_group_to_jira, obj.id, *args, **kwargs)

    if isinstance(obj, Engagement):
        return dojo_dispatch_task(push_engagement_to_jira, obj.id, *args, **kwargs)
    message = f"unsupported object passed to push_to_jira: {obj.__class__.__name__} {obj.id} {obj}"
    logger.error(message)
    return False, message


# we need thre separate celery tasks due to the decorators we're using to map to/from ids
@app.task
def push_finding_to_jira(finding_id, *args, **kwargs) -> tuple[str, bool]:
    finding = get_object_or_none(Finding, id=finding_id)
    if not finding:
        message = f"Finding with id {finding_id} does not exist, skipping push_finding_to_jira"
        logger.warning(message)
        return False, message

    if finding.has_jira_issue:
        return update_jira_issue(finding, *args, **kwargs)
    return add_jira_issue(finding, *args, **kwargs)


@app.task
def push_finding_group_to_jira(finding_group_id, *args, **kwargs) -> tuple[str, bool]:
    # Prefetch the group's findings: the JIRA helpers below (jira_description,
    # jira_priority, get_sla_deadline, get_labels, ...) each call
    # finding_group.findings.all(), which would otherwise re-query per call and
    # N+1 on dojo_finding_group_findings (Sentry DJANGO-42P8).
    finding_group = get_object_or_none(Finding_Group.objects.prefetch_related("findings"), id=finding_group_id)
    if not finding_group:
        message = f"Finding_Group with id {finding_group_id} does not exist, skipping push_finding_group_to_jira"
        logger.warning(message)
        return False, message

    # Look for findings that have single ticket associations separate from the group
    for finding in finding_group.findings.filter(jira_issue__isnull=False):
        update_jira_issue(finding, *args, **kwargs)
    if finding_group.has_jira_issue:
        # Update the jira issue for the group
        return update_jira_issue(finding_group, *args, **kwargs)
    return add_jira_issue(finding_group, *args, **kwargs)


@app.task
def push_engagement_to_jira(engagement_id, *args, **kwargs) -> tuple[str, bool]:
    engagement = get_object_or_none(Engagement, id=engagement_id)
    if not engagement:
        message = f"Engagement with id {engagement_id} does not exist, skipping push_engagement_to_jira"
        logger.warning(message)
        return False, message

    if engagement.has_jira_issue:
        return dojo_dispatch_task(update_epic, engagement.id, *args, **kwargs)
    return dojo_dispatch_task(add_epic, engagement.id, *args, **kwargs)


def add_issues_to_epic(jira, obj, epic_id, issue_keys, *, ignore_epics=True):
    try:
        return jira.add_issues_to_epic(epic_id=epic_id, issue_keys=issue_keys, ignore_epics=ignore_epics)
    except JIRAError as e:
        """
        We must try to accommodate the following:

        The request contains a next-gen issue. This operation can't add next-gen issues to epics.
        To add a next-gen issue to an epic, use the Edit issue operation and set the parent property
        (i.e., '"parent":{"key":"PROJ-123"}' where "PROJ-123" has an issue type at level one of the issue type hierarchy).
        See <a href="https://developer.atlassian.com/cloud/jira/platform/rest/v2/"> developer.atlassian.com </a> for more details.
        """
        try:
            if "The request contains a next-gen issue." in str(e):
                # Attempt to update the issue manually
                for issue_key in issue_keys:
                    issue = jira.issue(issue_key)
                    epic = jira.issue(epic_id)
                    issue.update(parent={"key": epic.key})
        except JIRAError as e:
            logger.exception("error adding issues %s to epic %s for %s", issue_keys, epic_id, obj.id)
            log_jira_alert(e.text, obj)
            return False


def prepare_jira_issue_fields(
        project_key,
        issuetype_name,
        summary,
        description,
        component_name=None,
        custom_fields=None,
        labels=None,
        environment=None,
        priority_name=None,
        epic_name_field=None,
        default_assignee=None,
        duedate=None,
        issuetype_fields=None):

    if issuetype_fields is None:
        issuetype_fields = []
    fields = {
            "project": {"key": project_key},
            "issuetype": {"name": issuetype_name},
            "summary": summary,
            "description": description,
    }

    if component_name:
        # The component field holds a comma-separated list of component names, so split it
        # into the list of components Jira expects ([{"name": "A"}, {"name": "B"}]). A single
        # value without commas yields a single component. (SC-13173)
        components = [{"name": name.strip()} for name in component_name.split(",") if name.strip()]
        if components:
            fields["components"] = components

    if custom_fields:
        fields.update(custom_fields)

    if labels and "labels" in issuetype_fields:
        fields["labels"] = labels

    if environment and "environment" in issuetype_fields:
        fields["environment"] = environment

    if priority_name and "priority" in issuetype_fields:
        fields["priority"] = {"name": priority_name}

    if epic_name_field and epic_name_field in issuetype_fields:
        fields[epic_name_field] = summary

    if duedate and "duedate" in issuetype_fields:
        fields["duedate"] = duedate.strftime("%Y-%m-%d")

    if default_assignee:
        fields["assignee"] = {"name": default_assignee}

    return fields


def _jira_issue_linked_in_db(obj) -> JIRA_Issue | None:
    """Read the object's JIRA_Issue link from the database, ignoring any cached relation."""
    link_field = {Finding: "finding", Finding_Group: "finding_group", Engagement: "engagement"}.get(type(obj))
    if link_field is None:
        return None
    # set_obj cached the unsaved JIRA_Issue on obj; drop it so later reads see the saved link.
    obj._state.fields_cache.pop("jira_issue", None)
    return JIRA_Issue.objects.filter(**{link_field: obj}).first()


def _discard_duplicate_jira_issue(new_issue, obj, winner: JIRA_Issue) -> None:
    logger.warning(
        "%s was linked to %s by a concurrent push; deleting duplicate JIRA issue %s",
        to_str_typed(obj), winner.jira_key, new_issue.key,
    )
    try:
        new_issue.delete()
    except Exception:
        logger.exception("could not delete duplicate JIRA issue %s for %s", new_issue.key, to_str_typed(obj))


def add_jira_issue(obj, *args, **kwargs) -> tuple[str, bool]:
    def failure_to_add_message(message: str, exception: Exception, _: Any) -> tuple[str, bool]:
        if exception:
            logger.error("Exception occurred", exc_info=exception)
        logger.error(message)
        log_jira_alert(message, obj)
        return False, message

    logger.info("trying to create a new jira issue for %d:%s", obj.id, to_str_typed(obj))

    if not is_jira_enabled():
        return False, "JIRA integration is not enabled."

    if not is_jira_configured_and_enabled(obj):
        message = f"Object {obj.id} cannot be pushed to JIRA as there is no JIRA configuration for {to_str_typed(obj)}."
        return failure_to_add_message(message, None, obj)

    jira_project = get_jira_project(obj)
    jira_instance = get_jira_instance(obj)

    if not jira_instance:
        message = f"Object {obj.id} cannot be pushed to JIRA as the JIRA instance has been deleted or is not available."
        return failure_to_add_message(message, None, obj)

    # An earlier object already proved this project / issue type is misconfigured. Skip quietly
    # (the first failure was logged and notified) instead of repeating it for every object in
    # the import; the retry happens once the remembered failure expires.
    if remembered_failure := get_jira_config_failure(jira_instance, jira_project.project_key, jira_instance.default_issue_type):
        logger.debug("skipping jira push for %d: %s", obj.id, remembered_failure)
        return False, remembered_failure

    obj_can_be_pushed_to_jira, error_message, error_code = can_be_pushed_to_jira(obj)
    if not obj_can_be_pushed_to_jira:
        # Expected validation failures (not verified, not active, below threshold)
        # should not create alerts when auto-pushing via "push all issues"
        # These are expected conditions that don't indicate a problem
        expected_validation_errors = [
            "error_not_active_or_verified",
            "error_below_minimum_threshold",
            "error_empty",
            "error_inactive",
        ]

        # not sure why this check is not part of can_be_pushed_to_jira, but afraid to change it
        if isinstance(obj, Finding) and obj.duplicate and not obj.active:
            message = f"{to_str_typed(obj)} is a duplicate and inactive finding, and will not be pushed to JIRA: {error_message}."
            # Duplicates are expected, don't create alerts
            logger.info(message)
        elif error_code in expected_validation_errors:
            message = f"{to_str_typed(obj)} cannot be pushed to JIRA: {error_message}."
            # These are expected when auto-pushing, only log, don't alert
            logger.info(message)
        else:
            # Unexpected errors (configuration issues, etc.) should still alert
            message = f"{to_str_typed(obj)} cannot be pushed to JIRA due to an unexpected error: {error_message}."
            log_jira_cannot_be_pushed_reason(message, obj)
            logger.warning("%s cannot be pushed to JIRA: %s.", to_str_typed(obj), message)
            logger.warning("The JIRA issue will NOT be created.")
        return False, message
    logger.debug("Trying to create a new JIRA issue for %s...", to_str_typed(obj))
    # Attempt to get the jira connection
    try:
        JIRAError.log_to_tempfile = False
        jira = get_jira_connection(jira_instance)
    except Exception as e:
        message = f"The following jira instance could not be connected: {jira_instance} - {e}"
        return failure_to_add_message(message, e, obj)
    # Set the list of labels to set on the jira issue
    labels = get_labels(obj) + get_tags(obj)
    if labels:
        labels = list(dict.fromkeys(labels))  # de-dup
    # Determine what due date to set on the jira issue
    duedate = None

    if System_Settings.objects.get().enable_finding_sla:
        duedate = get_sla_deadline(obj)
    # Set the fields that will compose the jira issue
    try:
        issuetype_fields = get_issuetype_fields(jira, jira_project.project_key, jira_instance.default_issue_type)
        fields = prepare_jira_issue_fields(
            project_key=jira_project.project_key,
            issuetype_name=jira_instance.default_issue_type,
            summary=jira_summary(obj),
            description=jira_description(obj, finding_text=get_jira_finding_text(jira_instance)),
            component_name=jira_project.component,
            custom_fields=jira_project.custom_fields,
            labels=labels,
            environment=jira_environment(obj),
            priority_name=jira_priority(obj),
            epic_name_field=get_epic_name_field_name(jira_instance),
            duedate=duedate,
            issuetype_fields=issuetype_fields,
            default_assignee=jira_project.default_assignee)
    except TemplateDoesNotExist as e:
        message = f"Failed to find a jira issue template to be used - {e}"
        return failure_to_add_message(message, e, obj)
    except Exception as e:
        message = f"Failed to fetch fields for {jira_instance.default_issue_type} under project {jira_project.project_key} - {e}"
        note_jira_config_failure(jira_instance, jira_project.project_key, jira_instance.default_issue_type, e, message)
        return failure_to_add_message(message, e, obj)
    # Create a new issue in Jira with the fields set in the last step
    try:
        logger.debug("Creating new JIRA issue with fields: %s", json.dumps(fields, indent=4))
        new_issue = jira.create_issue(fields)
        logger.debug("saving JIRA_Issue for %s finding %s", new_issue.key, obj.id)
        j_issue = JIRA_Issue(jira_id=new_issue.id, jira_key=new_issue.key, jira_project=jira_project)
        j_issue.set_obj(obj)
        j_issue.jira_creation = timezone.now()
        j_issue.jira_change = timezone.now()
        try:
            # A savepoint, so a lost race below leaves the caller's transaction usable.
            with transaction.atomic():
                j_issue.save()
        except IntegrityError:
            winner = _jira_issue_linked_in_db(obj)
            if winner is None:
                raise
            # Another push linked this object between our "has no Jira issue" check and this
            # save. Keep its link and remove the ticket we just filed so Jira holds one ticket.
            _discard_duplicate_jira_issue(new_issue, obj, winner)
            return True, f"JIRA issue {winner.jira_key} was already linked by a concurrent push."
        jira.issue(new_issue.id)
        logger.info("Created the following jira issue for %d:%s", obj.id, to_str_typed(obj))
        # The configuration works, so a previously remembered failure is stale.
        clear_jira_config_failure(jira_instance, jira_project.project_key, jira_instance.default_issue_type)
    except Exception as e:
        keep_answers_from_jira(e, jira)
        message = f"Failed to create jira issue with the following payload: {fields} - {e}"
        return failure_to_add_message(message, e, obj)
    # Attempt to set a default assignee
    try:
        if jira_project.default_assignee:
            created_assignee = str(new_issue.get_field("assignee"))
            logger.debug("new issue created with assignee %s", created_assignee)
            if created_assignee != jira_project.default_assignee:
                jira.assign_issue(new_issue.key, jira_project.default_assignee)
    except Exception as e:
        message = f"Failed to assign the default user: {jira_project.default_assignee} - {e}"
        # Do not return here as this should be a soft failure that should be logged
        failure_to_add_message(message, e, obj)
    # Upload dojo finding screenshots to Jira
    try:
        findings = [obj]
        if isinstance(obj, Finding_Group):
            findings = obj.findings.all()

        for find in findings:
            for image in get_file_images(find, return_objects=True):
                try:
                    jira_attachment(find, jira, new_issue, image.file)
                except FileNotFoundError as e:
                    logger.info(e)
    except Exception as e:
        message = f"Failed to attach attachments to the jira issue: {e}"
        # Do not return here as this should be a soft failure that should be logged
        failure_to_add_message(message, e, obj)
    # Add any notes that already exist in the finding to the JIRA
    try:
        for find in findings:
            if find.notes.all():
                for note in find.notes.all().reverse():
                    add_comment(obj, note)
    except Exception as e:
        message = f"Failed to add notes to the jira ticket: {e}"
        # Do not return here as this should be a soft failure that should be logged
        failure_to_add_message(message, e, obj)
    # Determine whether to assign this new jira issue to a mapped epic
    try:
        if jira_project.enable_engagement_epic_mapping:
            eng = obj.test.engagement
            logger.debug("Adding to EPIC Map: %s", eng.name)
            epic = get_jira_issue(eng)
            if epic:
                add_issues_to_epic(jira, obj, epic_id=epic.jira_id, issue_keys=[str(new_issue.id)], ignore_epics=True)
            else:
                logger.info("The following EPIC does not exist: %s", eng.name)
    except Exception as e:
        message = f"Failed to assign jira issue to existing epic: {e}"
        return failure_to_add_message(message, e, obj)

    return True, "JIRA issue created successfully."


def _jira_project_readable(jira, project_key) -> bool:
    """Whether the configured account can read the Jira project ``project_key`` (a 404 on an issue is then a deletion)."""
    try:
        jira.project(project_key)
    except Exception:
        return False
    return True


def update_jira_issue(obj, *args, **kwargs) -> tuple[str, bool]:
    def failure_to_update_message(message: str, exception: Exception, obj: Any) -> tuple[str, bool]:
        if exception:
            logger.error(exception)
        logger.error(message)
        log_jira_alert(message, obj)
        return False, message

    logger.debug("trying to update a linked jira issue for %d:%s", obj.id, to_str_typed(obj))

    if not is_jira_enabled():
        return False, "JIRA integration is not enabled."

    jira_project = get_jira_project(obj)
    jira_instance = get_jira_instance(obj)

    if not is_jira_configured_and_enabled(obj):
        message = f"Object {obj.id} cannot be pushed to JIRA as there is no JIRA configuration for {to_str_typed(obj)}."
        return failure_to_update_message(message, None, obj)

    if not jira_instance:
        message = f"Object {obj.id} cannot be pushed to JIRA as the JIRA instance has been deleted or is not available."
        return failure_to_update_message(message, None, obj)

    # See add_jira_issue: skip quietly while this project / issue type is known-broken.
    if remembered_failure := get_jira_config_failure(jira_instance, jira_project.project_key, jira_instance.default_issue_type):
        logger.debug("skipping jira update for %d: %s", obj.id, remembered_failure)
        return False, remembered_failure

    j_issue = obj.jira_issue
    instance_name = jira_instance.configuration_name or jira_instance.url
    try:
        JIRAError.log_to_tempfile = False
        jira = get_jira_connection(jira_instance)
        if not jira:
            message = f"Object {obj.id} cannot be pushed to JIRA as the JIRA connection could not be established."
            return failure_to_update_message(message, None, obj)
    except Exception as e:
        message = f"The following jira instance could not be connected: {instance_name} - {e}"
        return failure_to_update_message(message, e, obj)
    try:
        issue = jira.issue(j_issue.jira_id)
    except JIRAError as e:
        if e.status_code == 404:
            # Jira answers 404 both for an issue that was deleted and for one the configured account may not see.
            # Only when the account can still read the issue's project is the issue taken as deleted, and the stale
            # link dropped so the next push creates a new issue; otherwise the link stays, so a credential or
            # permission change never turns every push into a duplicate issue.
            if _jira_project_readable(jira, jira_project.project_key):
                message = (
                    f"Jira issue {j_issue.jira_key} was not found in {instance_name}: it may have been deleted in "
                    "Jira. The link to it was removed, so the next push creates a new issue."
                )
                j_issue.delete()
                return failure_to_update_message(message, e, obj)
            message = (
                f"Jira issue {j_issue.jira_key} was not found in {instance_name}, or the configured account may not "
                "see it. The link to it was kept."
            )
            return failure_to_update_message(message, e, obj)
        message = f"Jira issue {j_issue.jira_key} could not be read from {instance_name} - {e}"
        return failure_to_update_message(message, e, obj)
    except Exception as e:
        message = f"Jira issue {j_issue.jira_key} could not be read from {instance_name} - {e}"
        return failure_to_update_message(message, e, obj)
    # Set the list of labels to set on the jira issue
    labels = get_labels(obj) + get_tags(obj)
    if labels:
        labels = list(dict.fromkeys(labels))  # de-dup

    # Only Finding Groups will have their priority synced on updates.
    # For Findings we resepect any priority change made in JIRA
    # https://github.com/DefectDojo/django-DefectDojo/pull/9571 and https://github.com/DefectDojo/django-DefectDojo/pull/12475
    jira_priority_name = None
    if isinstance(obj, Finding_Group):
        jira_priority_name = jira_priority(obj)

    # Determine what due date to set on the jira issue
    duedate = None
    if System_Settings.objects.get().enable_finding_sla:
        duedate = get_sla_deadline(obj)

    # Set the fields that will compose the jira issue
    try:
        issuetype_fields = get_issuetype_fields(jira, jira_project.project_key, jira_instance.default_issue_type)
        fields = prepare_jira_issue_fields(
            project_key=jira_project.project_key,
            issuetype_name=jira_instance.default_issue_type,
            summary=jira_summary(obj),
            description=jira_description(obj, finding_text=get_jira_finding_text(jira_instance)),
            component_name=jira_project.component if not issue.fields.components else None,
            labels=labels + issue.fields.labels,
            environment=jira_environment(obj),
            priority_name=jira_priority_name,
            duedate=duedate,
            issuetype_fields=issuetype_fields)
    except Exception as e:
        message = f"Failed to fetch fields for {jira_instance.default_issue_type} under project {jira_project.project_key} - {e}"
        note_jira_config_failure(jira_instance, jira_project.project_key, jira_instance.default_issue_type, e, message)
        return failure_to_update_message(message, e, obj)

    # Update the status in jira FIRST, before applying the other field
    # updates (priority, description, labels, etc.). This ordering matters
    # because each call to the Jira REST API fires its own
    # jira:issue_updated webhook. If we updated fields first, the
    # pre-transition webhook would see the old (stale) resolution /
    # statusCategory - for a reopen, the webhook would still report the
    # issue as resolved and our handler would ricochet the linked finding
    # back to mitigated before the transition webhook even arrived. By
    # transitioning first, every webhook that fires during this sync sees
    # the intended post-transition state.
    try:
        push_status_to_jira(obj, jira_instance, jira, issue, jira_project=jira_project)
    except Exception as e:
        message = f"Failed to update the jira issue status - {e}"
        return failure_to_update_message(message, e, obj)
    # Update the rest of the issue fields in jira (summary, description,
    # priority, labels, due date, etc.) AFTER the transition above.
    try:
        logger.debug("Updating JIRA issue with fields: %s", json.dumps(fields, indent=4))
        issue.update(
            summary=fields["summary"],
            description=fields["description"],
            fields=fields)
        j_issue.jira_change = timezone.now()
        j_issue.save()
    except Exception as e:
        message = f"Failed to update the jira issue with the following payload: {fields} - {e}"
        return failure_to_update_message(message, e, obj)
    # Upload dojo finding screenshots to Jira
    try:
        findings = [obj]
        if isinstance(obj, Finding_Group):
            findings = obj.findings.all()

        for find in findings:
            for image in get_file_images(find, return_objects=True):
                try:
                    jira_attachment(find, jira, issue, image.file)
                except FileNotFoundError as e:
                    logger.info(e)
    except Exception as e:
        message = f"Failed to attach attachments to the jira issue: {e}"
        # Do not return here as this should be a soft failure that should be logged
        failure_to_update_message(message, e, obj)
    # Determine whether to assign this new jira issue to a mapped epic
    try:
        if jira_project.enable_engagement_epic_mapping:
            eng = find.test.engagement
            logger.debug("Adding to EPIC Map: %s", eng.name)
            epic = get_jira_issue(eng)
            if epic:
                add_issues_to_epic(jira, obj, epic_id=epic.jira_id, issue_keys=[str(j_issue.jira_id)], ignore_epics=True)
            else:
                logger.info("The following EPIC does not exist: %s", eng.name)
    except Exception as e:
        message = f"Failed to assign jira issue to existing epic: {e}"
        return failure_to_update_message(message, e, obj)

    return True, "JIRA issue updated successfully."


def get_jira_issue_from_jira(find):
    logger.debug("getting jira issue from JIRA for %d:%s", find.id, find)

    if not is_jira_enabled():
        return False

    jira_project = get_jira_project(find)
    jira_instance = get_jira_instance(find)

    j_issue = find.jira_issue
    if not jira_project:
        logger.error("Unable to retrieve latest status change from JIRA %s for finding %s as there is no JIRA_Project configured for this finding.", j_issue.jira_key, format(find.id))
        log_jira_alert(f"Unable to retrieve latest status change from JIRA {j_issue.jira_key} for finding {find} as there is no JIRA_Project configured for this finding.", find)
        return False

    meta = None
    try:
        JIRAError.log_to_tempfile = False
        jira = get_jira_connection(jira_instance)

        logger.debug("getting issue from JIRA")
        return jira.issue(j_issue.jira_id)

    except JIRAError as e:
        jira_url = jira_project.jira_instance.url if (jira_project and jira_project.jira_instance) else "N/A"
        logger.exception("jira_meta for project: %s and url: %s meta: %s", jira_project.project_key if jira_project else "N/A", jira_url, json.dumps(meta, indent=4))
        log_jira_alert(e.text, find)
        return None


def issue_status_category_is_done(status_category_key: str | None) -> bool:
    return status_category_key == "done"


def issue_from_jira_is_active(issue_from_jira):
    try:
        statusCategoryKey = issue_from_jira.fields.status.statusCategory.key
    except AttributeError:
        statusCategoryKey = None
    return not issue_status_category_is_done(statusCategoryKey)


def push_status_to_jira(obj, jira_instance, jira, issue, *, save=False, jira_project=None):
    if not jira_instance:
        logger.warning("Cannot push status to JIRA for %d:%s - jira_instance is None", obj.id, to_str_typed(obj))
        return False

    if jira_project is None:
        jira_project = get_jira_project(obj)

    status_list = _safely_get_obj_status_for_jira(obj)
    issue_closed = False
    updated = False
    logger.debug("pushing status to JIRA for %d:%s status:%s", obj.id, to_str_typed(obj), status_list)
    # check RESOLVED_STATUS first to avoid corner cases with findings that are Inactive, but verified
    if not updated and any(item in status_list for item in RESOLVED_STATUS):
        if issue_from_jira_is_active(issue):
            logger.debug("Transitioning Jira issue to Resolved")
            updated = jira_transition(jira, issue, jira_instance.close_status_key,
                                      fields=jira_project.close_transition_fields if jira_project else None)
        else:
            logger.debug("Jira issue already Resolved")
            updated = False
        issue_closed = True

    if not issue_closed and any(item in status_list for item in OPEN_STATUS):
        if not issue_from_jira_is_active(issue):
            logger.debug("Transitioning Jira issue to Active (Reopen)")
            updated = jira_transition(jira, issue, jira_instance.open_status_key,
                                      fields=jira_project.reopen_transition_fields if jira_project else None)
        else:
            logger.debug("Jira issue already Active")
            updated = False

    if updated and save:
        obj.jira_issue.jira_change = timezone.now()
        obj.jira_issue.save()
    return updated


def close_jira_issue_for_deleted_finding(finding, push_to_jira=None) -> tuple[bool | None, str]:
    logger.debug("queueing linked Jira issue close for deleted finding %d", finding.id)

    if not is_jira_enabled():
        return False, "JIRA integration is not enabled."

    if not finding.has_jira_issue:
        return False, f"Finding {finding.id} has no linked JIRA issue."

    if not is_delete_sync_allowed(finding, push_to_jira=push_to_jira):
        return False, f"Finding {finding.id} is not configured to sync deleted findings to JIRA."

    if not is_jira_configured_and_enabled(finding):
        message = (
            f"Finding {finding.id} cannot close its linked JIRA issue "
            "because JIRA is not configured or enabled."
        )
        logger.debug(message)
        return False, message

    jira_issue = get_jira_issue(finding)
    if not jira_issue:
        return False, f"Finding {finding.id} has no local JIRA issue record."

    jira_project = get_jira_project(jira_issue)
    if not jira_project or not jira_project.jira_instance:
        return False, f"Finding {finding.id} has no JIRA instance for its linked issue."

    dojo_dispatch_task(
        close_deleted_finding_jira_issue,
        jira_issue.jira_id,
        jira_project.jira_instance.id,
        finding.id,
    )
    return True, f"Jira issue {jira_issue.jira_key} close queued."


@app.task
def close_deleted_finding_jira_issue(jira_id, jira_instance_id, finding_id, **_kwargs) -> tuple[bool | None, str]:
    jira_instance = get_object_or_none(JIRA_Instance, id=jira_instance_id)
    if not jira_instance:
        message = f"JIRA instance {jira_instance_id} is not available for issue {jira_id}."
        logger.warning(message)
        return False, message

    try:
        JIRAError.log_to_tempfile = False
        jira = get_jira_connection(jira_instance)
        if not jira:
            message = f"JIRA connection could not be established for issue {jira_id}."
            logger.warning(message)
            return False, message
        issue = jira.issue(jira_id)
    except Exception as e:
        message = f"The following jira instance could not be connected: {jira_instance} - {e}"
        logger.exception(message)
        return False, message

    if not issue_from_jira_is_active(issue):
        logger.debug("Jira issue %s is already resolved", jira_id)
        return False, f"Jira issue {jira_id} is already resolved."

    updated = jira_transition(jira, issue, jira_instance.close_status_key)
    if updated:
        jira.add_comment(
            jira_id,
            f"DefectDojo finding {finding_id} was deleted. This Jira issue was closed automatically.",
        )
        return True, f"Jira issue {jira_id} closed successfully."

    return updated, f"Jira issue {jira_id} was not closed."


def reassign_jira_issue_to_finding(jira_issue, finding):
    jira_issue.finding = finding
    jira_issue.finding_group = None
    jira_issue.engagement = None
    jira_issue.save(update_fields=["finding", "finding_group", "engagement"])


# gets the metadata for the provided issue type in the provided jira project
def get_issuetype_fields(
        jira,
        project_key,
        issuetype_name):

    issuetype_fields = None
    use_cloud_api = jira.deploymentType.lower() == "cloud" or jira._version < (9, 0, 0)

    try:
        if use_cloud_api:
            try:
                meta = jira.createmeta(
                        projectKeys=project_key,
                        issuetypeNames=issuetype_name,
                        expand="projects.issuetypes.fields")
            except JIRAError as e:
                e.text = f"Jira API call 'createmeta' failed with status: {e.status_code} and message: {e.text}"
                raise
            project = None
            try:
                project = meta["projects"][0]
            except Exception:
                logger.debug("JIRA meta: %s", json.dumps(meta, indent=4))  # this is None safe
                msg = "Project misconfigured or no permissions in Jira ?"
                raise JIRAError(msg)

            try:
                issuetype_fields = project["issuetypes"][0]["fields"].keys()
            except Exception:
                logger.debug("JIRA meta: %s", json.dumps(meta, indent=4))  # this is None safe
                msg = "Misconfigured default issue type ?"
                raise JIRAError(msg)

        else:
            try:
                issuetypes = jira.project_issue_types(project_key)
            except JIRAError as e:
                e.text = f"Jira API call 'createmeta/issuetypes' failed with status: {e.status_code} and message: {e.text}. Project misconfigured or no permissions in Jira ?"
                raise

            issuetype_id = None
            for it in issuetypes:
                if it.name == issuetype_name:
                    issuetype_id = it.id
                    break

            if not issuetype_id:
                msg = "Issue type ID can not be matched. Misconfigured default issue type ?"
                raise JIRAError(msg)

            try:
                issuetype_fields = jira.project_issue_fields(project_key, issuetype_id)
            except JIRAError as e:
                e.text = f"Jira API call 'createmeta/fieldtypes' failed with status: {e.status_code} and message: {e.text}. Misconfigured project or default issue type ?"
                raise

            try:
                issuetype_fields = [f.fieldId for f in issuetype_fields]
            except Exception:
                msg = "Misconfigured default issue type ?"
                raise JIRAError(msg)

    except JIRAError as e:
        e.text = f"Failed retrieving field metadata from Jira version: {jira._version}, project: {project_key}, issue type: {issuetype_name}. {e.text}"
        logger.warning(e.text)
        add_error_message_to_response(e.text)

        raise

    return issuetype_fields


def is_jira_project_valid(jira_project):
    if not jira_project or not jira_project.jira_instance:
        return False
    try:
        jira = get_jira_connection(jira_project)
        get_issuetype_fields(jira, jira_project.project_key, jira_project.jira_instance.default_issue_type)
    except JIRAError:
        logger.debug("invalid JIRA Project Config, can't retrieve metadata for '%s'", jira_project)
        return False
    return True


def jira_attachment(finding, jira, issue, file, jira_filename=None):
    """
    Attach a file to a Jira issue.

    ``file`` is a ``FieldFile`` (for example ``FileUpload.file``); it is read through
    its storage backend rather than from a path on the local filesystem.
    """
    basename = file
    if jira_filename is None:
        basename = Path(file.name).name

    # Check to see if the file has been uploaded to Jira
    # TODO: JIRA: check for local existince of attachment as it currently crashes if local attachment doesn't exist
    if jira_check_attachment(issue, basename) is False:
        try:
            if jira_filename is not None:
                attachment = io.StringIO()
                attachment.write(jira_filename)
                jira.add_attachment(
                    issue=issue, attachment=attachment, filename=jira_filename)
            else:
                # read and upload a file
                with file.open("rb") as f:
                    jira.add_attachment(issue=issue, attachment=f, filename=basename)
        except JIRAError as e:
            logger.exception("Unable to add attachment")
            # Without a status it is the library's own message, which can quote the answer.
            log_jira_alert("Attachment: " + (describe_connection_failure(e) if e.status_code is None else e.text), finding)
            return False
        return True
    return None


def jira_check_attachment(issue, source_file_name):
    file_exists = False
    for attachment in issue.fields.attachment:
        filename = attachment.filename

        if filename == source_file_name:
            file_exists = True
            break

    return file_exists


@app.task
def close_epic(engagement_id, push_to_jira, **kwargs):
    engagement = get_object_or_none(Engagement, id=engagement_id)
    if not engagement:
        logger.warning("Engagement with id %s does not exist, skipping close_epic", engagement_id)
        return False
    if not is_jira_enabled():
        return False

    if not is_jira_configured_and_enabled(engagement):
        return False

    jira_project = get_jira_project(engagement)
    jira_instance = get_jira_instance(engagement)
    if not jira_instance:
        logger.warning("JIRA close epic failed: jira_instance is None")
        return False

    if jira_project and jira_project.enable_engagement_epic_mapping:
        if push_to_jira:
            try:
                jissue = get_jira_issue(engagement)
                if jissue is None:
                    logger.warning("JIRA close epic failed: no issue found")
                    return False

                req_url = jira_instance.url + "/rest/api/latest/issue/" + \
                    jissue.jira_id + "/transitions"
                json_data = {"transition": {"id": jira_instance.close_status_key}}
                if jira_project.close_transition_fields and isinstance(jira_project.close_transition_fields, dict):
                    json_data["fields"] = jira_project.close_transition_fields
                r = get_jira_connection(jira_instance)._session.post(req_url, json=json_data)
                if r.status_code != 204:
                    logger.warning(f"JIRA close epic failed with error: {r.text}")
                    return False
            except (JIRAError, requests.exceptions.RequestException) as e:
                logger.exception("Jira Engagement/Epic Close Error")
                log_jira_generic_alert("Jira Engagement/Epic Close Error", describe_connection_failure(e))
                return False
            return True
        return None
    add_error_message_to_response("Push to JIRA for Epic skipped because enable_engagement_epic_mapping is not checked for this engagement")
    return False


@app.task
def update_epic(engagement_id, **kwargs):
    engagement = get_object_or_none(Engagement, id=engagement_id)
    if not engagement:
        message = f"Engagement with id {engagement_id} does not exist, skipping update_epic"
        logger.warning(message)
        return False, message

    logger.debug("trying to update jira EPIC for %d:%s", engagement.id, engagement.name)

    if not is_jira_configured_and_enabled(engagement):
        return False, "JIRA integration is not properly configured for this engagement."

    logger.debug("config found")

    jira_project = get_jira_project(engagement)
    jira_instance = get_jira_instance(engagement)
    if jira_project.enable_engagement_epic_mapping:
        try:
            jira = get_jira_connection(jira_instance)
            j_issue = get_jira_issue(engagement)
            issue = jira.issue(j_issue.jira_id)
            epic_name = kwargs.get("epic_name")
            if not epic_name:
                epic_name = engagement.name
            description = epic_name
            branch_tag = engagement.branch_tag
            if branch_tag:
                description += "\nBranch: " + branch_tag
            jira_issue_update_kwargs = {
                "summary": epic_name,
                "description": description,
            }
            if (epic_priority := kwargs.get("epic_priority")) is not None:
                jira_issue_update_kwargs["priority"] = {"name": epic_priority}
            issue.update(**jira_issue_update_kwargs)
        except JIRAError as e:
            message = f"Failed to update the JIRA EPIC for engagement {engagement.id} - {e}"
            logger.exception(message)
            log_jira_generic_alert("Jira Engagement/Epic Update Error", message)
            return False, message

        return True, "JIRA EPIC updated successfully."

    message = f"Push to JIRA for Epic skipped because enable_engagement_epic_mapping is not checked for engagement {engagement.id}."
    add_error_message_to_response(message)
    return False, message


@app.task
def add_epic(engagement_id, **kwargs):
    engagement = get_object_or_none(Engagement, id=engagement_id)
    if not engagement:
        message = f"Engagement with id {engagement_id} does not exist, skipping add_epic"
        logger.warning(message)
        return False, message

    logger.debug("trying to create a new jira EPIC for %d:%s", engagement.id, engagement.name)

    if not is_jira_configured_and_enabled(engagement):
        message = f"JIRA integration is not properly configured for engagement {engagement.id}."
        return False, message

    logger.debug("config found")

    jira_project = get_jira_project(engagement)
    jira_instance = get_jira_instance(engagement)
    if not jira_instance:
        message = f"JIRA add epic failed for engagement {engagement.id}: jira_instance is None"
        logger.warning(message)
        return False, message

    if jira_project and jira_project.enable_engagement_epic_mapping:
        epic_name = kwargs.get("epic_name")
        epic_issue_type_name = getattr(jira_project, "epic_issue_type_name", "Epic")
        if not epic_name:
            epic_name = engagement.name
        description = epic_name
        branch_tag = engagement.branch_tag
        if branch_tag:
            description += "\nBranch: " + branch_tag
        issue_dict = {
            "project": {
                "key": jira_project.project_key,
            },
            "summary": epic_name,
            "description": description,
            "issuetype": {
                "name": epic_issue_type_name,
            },
        }
        if kwargs.get("epic_priority"):
            issue_dict["priority"] = {"name": kwargs.get("epic_priority")}
        try:
            jira = get_jira_connection(jira_instance)
            # Determine if we should add the epic name or not
            if (epic_name_field := get_epic_name_field_name(jira_instance)) in get_issuetype_fields(jira, jira_project.project_key, epic_issue_type_name):
                issue_dict[epic_name_field] = epic_name
            logger.debug("add_epic: %s", issue_dict)
            new_issue = jira.create_issue(fields=issue_dict)
            j_issue = JIRA_Issue(
                jira_id=new_issue.id,
                jira_key=new_issue.key,
                engagement=engagement,
                jira_project=jira_project)
            j_issue.save()
        except JIRAError as e:
            # should we try to parse the errors as JIRA is very strange in how it responds.
            # for example a non existent project_key leads to "project key is required" which sounds like something is missing
            # but it's just a non-existent project (or maybe a project for which the account has no create permission?)
            #
            # {"errorMessages":[],"errors":{"project":"project is required"}}
            error = str(e)
            message = ""
            if "customfield" in error:
                message = "The 'Epic name id' in your DefectDojo Jira Configuration does not appear to be correct. Please visit, " + jira_instance.url + \
                    "/rest/api/2/field and search for Epic Name. Copy the number out of cf[number] and place in your DefectDojo settings for Jira and try again. For example, if your results are cf[100001] then copy 100001 and place it in 'Epic name id'. (Your Epic Id will be different.) \n\n"
            logger.exception(message)
            message = f"JIRA add epic failed for engagement {engagement.id}: {message}"
            log_jira_generic_alert("Jira Engagement/Epic Create Error", message)
            return False, message

        return True, "JIRA EPIC created successfully."

    message = f"Push to JIRA for Epic skipped because enable_engagement_epic_mapping is not checked for engagement {engagement.id}."
    add_error_message_to_response(message)
    return False, message


def jira_get_issue(jira_project, issue_key):
    try:
        jira_instance = jira_project.jira_instance
        jira = get_jira_connection(jira_instance)
        return jira.issue(issue_key)

    except JIRAError as jira_error:
        logger.exception("error retrieving jira issue %s", issue_key)
        log_jira_generic_alert("error retrieving jira issue " + issue_key, str(jira_error))
        return None


def add_comment(obj, note, *, force_push=False, **kwargs):
    """
    Wrapper function that extracts jira_issue from obj and calls the internal Celery task.

    The decorators convert obj and note to IDs before Celery serialization.
    After deserialization, obj and note are model instances again.
    """
    if not is_jira_configured_and_enabled(obj):
        return False

    logger.debug("trying to add a comment to a linked jira issue for: %d:%s", obj.id, obj)

    # Get the jira_issue from obj
    jira_issue = get_jira_issue(obj)
    if not jira_issue:
        logger.warning("No jira_issue found for obj %s, skipping add_comment", obj)
        return False

    # Call the internal task with IDs (runs synchronously within this task)
    return dojo_dispatch_task(add_comment_internal, jira_issue.id, note.id, force_push=force_push, **kwargs)


@app.task
def add_comment_internal(jira_issue_id, note_id, *, force_push=False, **kwargs):
    """Internal Celery task that adds a comment to a JIRA issue."""
    jira_issue = get_object_or_none(JIRA_Issue, id=jira_issue_id)
    if not jira_issue:
        logger.warning("JIRA_Issue with id %s does not exist, skipping add_comment_internal", jira_issue_id)
        return False

    note = get_object_or_none(Notes, id=note_id)
    if not note:
        logger.warning("Note with id %s does not exist, skipping add_comment_internal", note_id)
        return False

    if note.private:
        return None

    jira_project = get_jira_project(jira_issue)
    if not jira_project:
        logger.warning("No jira_project found for jira_issue %s, skipping add_comment_internal", jira_issue_id)
        return False

    jira_instance = jira_project.jira_instance
    if not jira_instance:
        logger.warning("No jira_instance found for jira_project %s, skipping add_comment_internal", jira_project.id)
        return False

    if jira_project.push_notes or force_push is True:
        try:
            jira = get_jira_connection(jira_instance)
            jira.add_comment(
                jira_issue.jira_id,
                f"({note.author.get_full_name() or note.author.username}): {note.entry}")
        except JIRAError as e:
            log_jira_generic_alert("Jira Add Comment Error", str(e))
            return False
        return True
    return None


def add_simple_jira_comment(jira_instance, jira_issue, comment):
    try:
        jira_project = get_jira_project(jira_issue)

        # Check to see if jira project is disabled to prevent pushing findings
        if not jira_project.enabled:
            log_jira_generic_alert("JIRA Project is disabled", "Push to JIRA for Epic skipped because JIRA Project is disabled")
            return False

        jira = get_jira_connection(jira_instance)

        jira.add_comment(
            jira_issue.jira_id, comment,
        )
    except Exception as e:
        log_jira_generic_alert("Jira Add Comment Error", str(e))
        return False
    return True


def add_simple_jira_comment_async(jira_id, jira_instance_id, comment):
    return dojo_dispatch_task(add_simple_jira_comment_by_id, jira_id, jira_instance_id, comment)


@app.task
def add_simple_jira_comment_by_id(jira_id, jira_instance_id, comment, **_kwargs):
    jira_instance = get_object_or_none(JIRA_Instance, id=jira_instance_id)
    if not jira_instance:
        logger.warning("JIRA instance %s is not available for issue %s", jira_instance_id, jira_id)
        return False

    try:
        jira = get_jira_connection(jira_instance)
        jira.add_comment(jira_id, comment)
    except Exception as e:
        log_jira_generic_alert("Jira Add Comment Error", str(e))
        return False
    return True


def jira_already_linked(obj, jira_issue_key, jira_id, *, jira_project=None, exclude_id=None) -> JIRA_Issue | None:
    """
    Return the link that already holds this Jira issue, for a finding, finding group or engagement about to link to it.

    ``obj`` is None for a finding that is not saved yet, which then belongs to the product of ``jira_project``.
    """
    if obj is None:
        product = jira_project.product or jira_project.engagement.product
    elif isinstance(obj, Engagement):
        product = obj.product
    else:
        product = obj.test.engagement.product

    # Jira accepts the id and the key interchangeably, so either one can name the same issue.
    same_issue = Q()
    for identifier in filter(None, (jira_id, jira_issue_key)):
        same_issue |= Q(jira_id__iexact=identifier) | Q(jira_key__iexact=identifier)
    if not same_issue:
        return None

    # Every saved link holds its issue, including one a default queryset filter leaves out.
    jira_issues = JIRA_Issue.unfiltered.filter(same_issue)

    # Two Jira servers can use the same ids and keys for different issues.
    projects = (jira_project, get_jira_project(obj, jira_enabled=True))
    instance_ids = {project.jira_instance_id for project in projects if project and project.jira_instance_id}
    if instance_ids:
        jira_issues = jira_issues.filter(
            Q(jira_project__jira_instance__in=instance_ids) | Q(jira_project__jira_instance__isnull=True),
        )

    # Inside one product, an engagement can share an issue with the other objects of the product.
    # A finding or a finding group cannot share one with another finding or finding group, in any product.
    jira_issues = jira_issues.exclude(engagement__product=product)
    if isinstance(obj, Engagement):
        jira_issues = jira_issues.exclude(finding__test__engagement__product=product)
        jira_issues = jira_issues.exclude(finding_group__test__engagement__product=product)
    elif isinstance(obj, Finding_Group):
        jira_issues = jira_issues.exclude(finding_group=obj)
    elif obj is not None and obj.pk:
        jira_issues = jira_issues.exclude(finding=obj)

    if exclude_id:
        jira_issues = jira_issues.exclude(id=exclude_id)

    return jira_issues.first()


def finding_link_jira(request, finding, new_jira_issue_key):
    logger.debug("linking existing jira issue %s for finding %i", new_jira_issue_key, finding.id)

    jira_project = get_jira_project(finding)
    existing_jira_issue = jira_get_issue(jira_project, new_jira_issue_key)

    # Check to see if jira project is disabled to prevent pushing findings
    if not jira_project.enabled:
        add_error_message_to_response("Push to JIRA for finding skipped because JIRA Project is disabled")
        return False

    if not existing_jira_issue:
        raise ValueError("JIRA issue not found or cannot be retrieved: " + new_jira_issue_key)

    jira_issue = JIRA_Issue(
        jira_id=existing_jira_issue.id,
        jira_key=existing_jira_issue.key,
        finding=finding,
        jira_project=jira_project)

    jira_issue.jira_key = new_jira_issue_key
    # jira timestampe are in iso format: 'updated': '2020-07-17T09:49:51.447+0200'
    # seems to be a pain to parse these in python < 3.7, so for now just record the curent time as
    # as the timestamp the jira link was created / updated in DD
    jira_issue.jira_creation = timezone.now()
    jira_issue.jira_change = timezone.now()

    jira_issue.save()

    finding.save(push_to_jira=False, dedupe_option=False, issue_updater_option=False)

    return True


def finding_group_link_jira(request, finding_group, new_jira_issue_key):
    logger.debug("linking existing jira issue %s for finding group %i", new_jira_issue_key, finding_group.id)

    jira_project = get_jira_project(finding_group)
    existing_jira_issue = jira_get_issue(jira_project, new_jira_issue_key)

    # Check to see if jira project is disabled to prevent pushing findings
    if not jira_project.enabled:
        add_error_message_to_response("Push to JIRA for group skipped because JIRA Project is disabled")
        return False

    if not existing_jira_issue:
        raise ValueError("JIRA issue not found or cannot be retrieved: " + new_jira_issue_key)

    jira_issue = JIRA_Issue(
        jira_id=existing_jira_issue.id,
        jira_key=existing_jira_issue.key,
        finding_group=finding_group,
        jira_project=jira_project)

    jira_issue.jira_key = new_jira_issue_key
    # jira timestampe are in iso format: 'updated': '2020-07-17T09:49:51.447+0200'
    # seems to be a pain to parse these in python < 3.7, so for now just record the curent time as
    # as the timestamp the jira link was created / updated in DD
    jira_issue.jira_creation = timezone.now()
    jira_issue.jira_change = timezone.now()

    jira_issue.save()

    finding_group.save()

    return True


def finding_unlink_jira(request, finding):
    return unlink_jira(request, finding)


def unlink_jira(request, obj):
    logger.debug("removing linked jira issue %s for %i:%s", obj.jira_issue.jira_key, obj.id, to_str_typed(obj))
    obj.jira_issue.delete()
    # finding.save(push_to_jira=False, dedupe_option=False, issue_updater_option=False)


# return True if no errors
def process_jira_project_form(request, instance=None, target=None, product=None, engagement=None):
    if not get_system_setting("enable_jira"):
        return True, None

    error = False
    jira_project = None
    # supply empty instance to form so it has default values needed to make has_changed() work
    # jform = JIRAProjectForm(request.POST, instance=instance if instance else JIRA_Project(), product=product)
    jform = JIRAProjectForm(request.POST, instance=instance, target=target, product=product, engagement=engagement)
    # logging has_changed because it sometimes doesn't do what we expect
    logger.debug("jform has changed: %s", jform.has_changed())

    if jform.has_changed():  # if no data was changed, no need to do anything!
        logger.debug("jform changed_data: %s", jform.changed_data)
        logger.debug("jform: %s", vars(jform))
        logger.debug("request.POST: %s", request.POST)

        # calling jform.is_valid() here with inheritance enabled would call clean() on the JIRA_Project model
        # resulting in a validation error if no jira_instance or project_key is provided
        # this validation is done because the form is a model form and cannot be skipped
        # so we check for inheritance checkbox before validating the form.
        # seems like it's impossible to write clean code with the Django forms framework.
        if request.POST.get("jira-project-form-inherit_from_product", False):
            logger.debug("inherit chosen")
            if not instance:
                logger.debug("inheriting but no existing JIRA Project for engagement, so nothing to do")
            else:
                error = True
                msg = "Not allowed to remove existing JIRA Config for an engagement"
                raise ValueError(msg)
        elif jform.is_valid():
            try:
                jira_project = jform.save(commit=False)
                # could be a new jira_project, so set product_id
                if engagement:
                    jira_project.engagement_id = engagement.id
                    obj = engagement
                elif product:
                    jira_project.product_id = product.id
                    obj = product

                if not jira_project.product_id and not jira_project.engagement_id:
                    msg = "encountered JIRA_Project without product_id and without engagement_id"
                    raise ValueError(msg)

                # only check jira project if form is sufficiently populated
                if jira_project.jira_instance and jira_project.project_key:
                    # is_jira_project_valid already adds messages if not a valid jira project
                    if not is_jira_project_valid(jira_project):
                        logger.debug("unable to retrieve jira project from jira instance, invalid?!")
                        error = True
                    else:
                        logger.debug(vars(jira_project))
                        jira_project.save()
                        # update the in memory instance to make jira_project attribute work and it can be retrieved when pushing
                        # an epic in the next step

                        obj.jira_project = jira_project

                        messages.add_message(request,
                                                messages.SUCCESS,
                                                _("JIRA Project config stored successfully."),
                                                extra_tags="alert-success")
                        error = False
                        logger.debug("stored JIRA_Project successfully")
            except Exception:
                error = True
                logger.exception("Unable to store Jira project")
        else:
            logger.debug(jform.errors)
            error = True

        if error:
            messages.add_message(request,
                                    messages.ERROR,
                                    _("JIRA Project config not stored due to errors."),
                                    extra_tags="alert-danger")
    return not error, jform


def interpret_push_result(result) -> tuple[bool, str | None]:
    """
    Normalise a push_to_jira return value into (success, message).

    push_to_jira returns whatever dojo_dispatch_task returns, and that differs
    per dispatch path: the task's own (success, message) tuple when it runs in
    the foreground, but an AsyncResult when it is handed to a Celery worker.
    A queued push has not reported a result yet, so treat it as success --
    failures inside the worker surface as alerts, not as a return value.

    Callers must not test the raw return value for truthiness: a populated
    (False, message) tuple and an AsyncResult are both truthy, so a failed push
    reads as a successful one.
    """
    if isinstance(result, tuple):
        return result
    return True, None


# return True if no errors
def process_jira_epic_form(request, engagement=None):
    if not get_system_setting("enable_jira"):
        return True, None

    logger.debug("checking jira epic form for engagement: %i:%s", engagement.id if engagement else 0, engagement)
    # push epic
    error = False
    jira_epic_form = JIRAEngagementForm(request.POST, instance=engagement)

    jira_project = get_jira_project(engagement)  # uses inheritance to get from product if needed

    if jira_project:
        if jira_epic_form.is_valid():
            if jira_epic_form.cleaned_data.get("push_to_jira"):
                logger.debug("pushing engagement to JIRA")
                epic_name = engagement.name
                if jira_epic_form.cleaned_data.get("epic_name"):
                    epic_name = jira_epic_form.cleaned_data.get("epic_name")
                epic_priority = None
                if jira_epic_form.cleaned_data.get("epic_priority"):
                    epic_priority = jira_epic_form.cleaned_data.get("epic_priority")
                success, message = interpret_push_result(
                    push_to_jira(engagement, epic_name=epic_name, epic_priority=epic_priority),
                )
                if success:
                    logger.debug("Push to JIRA for Epic queued successfully")
                    messages.add_message(
                        request,
                        messages.SUCCESS,
                        _("Push to JIRA for Epic queued succesfully, check alerts on the top right for errors"),
                        extra_tags="alert-success")
                else:
                    error = True
                    logger.debug("Push to JIRA for Epic failed")
                    messages.add_message(
                        request,
                        messages.ERROR,
                        message,
                        extra_tags="alert-danger")
        else:
            logger.debug("invalid jira epic form")
    else:
        logger.debug("no jira_project for this engagement, skipping epic push")
    return not error, jira_epic_form


# some character will mess with JIRA formatting, for example when constructing a link:
# [name|url]. if name contains a '|' is will break it
# so [%s|%s] % (escape_for_jira(name), url)
def escape_for_jira(text):
    return text.replace("|", "%7D")


def process_resolution_from_jira(
    finding,
    resolution_id,
    resolution_name,
    assignee_name,
    jira_now,
    jira_issue,
    finding_group: Finding_Group = None,
    *,
    status_category_key: str | None = None,
) -> bool:
    """Processes the resolution field in the JIRA issue and updated the finding in Defect Dojo accordingly"""
    import dojo.risk_acceptance.helper as ra_helper  # noqa: PLC0415 import error
    status_changed = False
    # A Jira issue is treated as "resolved" (the linked finding should be
    # mitigated / risk-accepted / false-positive'd) when the issue's
    # statusCategory.key is "done". Jira's statusCategory is the canonical
    # closure signal (one of "new", "indeterminate", "done", "undefined"),
    # always returned by the API, and does not depend on per-workflow
    # resolution-field hygiene.
    #
    # Relying on statusCategory prevents real-world bugs:
    #   1. Workflows where reopen transitions do not clear the resolution -
    #      the issue ends up in an "open but resolved" state and every
    #      webhook event for the issue would otherwise mis-mitigate the
    #      finding.
    #   2. Workflows that set a default resolution on brand-new issues
    #      (for example "Unresolved") - a webhook would otherwise mis-
    #      mitigate the finding as soon as the issue was created.
    #   3. Ricochets during DefectDojo's own push to Jira: the issue.update()
    #      call and the subsequent status transition each fire a webhook,
    #      and the first webhook sees the pre-transition (still-resolved)
    #      state even though the intended final state is reopened.
    #
    # The resolution value (when present) is still used downstream to
    # classify "done" issues as risk-accepted, false-positive, or the
    # default mitigated category (see jira_instance.accepted_resolutions
    # and .false_positive_resolutions below).
    resolved = issue_status_category_is_done(status_category_key)
    jira_instance = get_jira_instance(finding)

    if resolved:
        if (
            jira_instance
            and resolution_name in jira_instance.accepted_resolutions
            and (
            finding.test.engagement.product.enable_simple_risk_acceptance
            or finding.test.engagement.product.enable_full_risk_acceptance
            )
        ):
            if not finding.risk_accepted:
                logger.debug(f"Marking related finding of {jira_issue.jira_key} as accepted.")
                finding.risk_accepted = True
                finding.active = False
                finding.mitigated = None
                finding.is_mitigated = False
                finding.false_p = False

                if finding.test.engagement.product.enable_full_risk_acceptance:
                    logger.debug(f"Creating risk acceptance for finding linked to {jira_issue.jira_key}.")
                    # loads the expiration from the system setting "Risk acceptance form default days" as otherwise
                    # the acceptance will never expire
                    expiration_date_from_system_settings = ra_helper.default_expiration_date()
                    ra = Risk_Acceptance.objects.create(
                        accepted_by=assignee_name,
                        owner=finding.reporter,
                        expiration_date=expiration_date_from_system_settings,
                        decision_details=f"Risk Acceptance automatically created from JIRA issue {jira_issue.jira_key} with resolution {resolution_name}",
                    )
                    finding.test.engagement.risk_acceptance.add(ra)
                    ra_helper.add_findings_to_risk_acceptance(User.objects.get_or_create(username="JIRA")[0], ra, [finding])
                status_changed = True
        elif jira_instance and resolution_name in jira_instance.false_positive_resolutions:
            if not finding.false_p:
                logger.debug(f"Marking related finding of {jira_issue.jira_key} as false-positive")
                finding.active = False
                finding.verified = False
                finding.mitigated = None
                finding.is_mitigated = False
                finding.false_p = True
                ra_helper.risk_unaccept(User.objects.get_or_create(username="JIRA")[0], finding)
                status_changed = True
        # Mitigated by default as before
        elif not finding.is_mitigated:
            logger.debug(f"Marking related finding of {jira_issue.jira_key} as mitigated (default)")
            finding.active = False
            finding.mitigated = jira_now
            finding.is_mitigated = True
            finding.mitigated_by, _created = User.objects.get_or_create(username="JIRA")
            if locations_enabled():
                for location_ref in finding.locations.all():
                    location_ref.location.disassociate_from_finding(finding)
            else:
                # TODO: Delete this after the move to Locations
                finding.endpoints.clear()
            finding.false_p = False
            ra_helper.risk_unaccept(User.objects.get_or_create(username="JIRA")[0], finding)
            status_changed = True
    elif not finding.active and (finding_group is None or get_behaviour_setting("JIRA_WEBHOOK_ALLOW_FINDING_GROUP_REOPEN")):
        # Reopen / Open Jira issue
        logger.debug(f"Re-opening related finding of {jira_issue.jira_key}")
        finding.active = True
        finding.mitigated = None
        finding.is_mitigated = False
        finding.false_p = False
        ra_helper.risk_unaccept(User.objects.get_or_create(username="JIRA")[0], finding)
        status_changed = True

    # for findings in a group, there is no jira_issue attached to the finding
    jira_issue.jira_change = jira_now
    jira_issue.save()
    if status_changed:
        finding.save()
    return status_changed


def get_finding_group_findings_above_threshold(finding_group):
    """Get the findings that are above the minimum threshold"""
    jira_minimum_threshold = 0
    if System_Settings.objects.get().jira_minimum_severity:
        jira_minimum_threshold = Finding.get_numerical_severity(System_Settings.objects.get().jira_minimum_severity)

    return [finding for finding in finding_group.findings.all() if finding.numerical_severity <= jira_minimum_threshold]


def is_qualified(finding):
    """Check if the finding is qualified to be pushed to JIRA, i.e. active, verified (unless not enforced) and severity is above the threshold"""
    jira_minimum_threshold = None
    if System_Settings.objects.get().jira_minimum_severity:
        jira_minimum_threshold = Finding.get_numerical_severity(System_Settings.objects.get().jira_minimum_severity)

    isenforced = get_system_setting("enforce_verified_status", True) or get_system_setting("enforce_verified_status_jira", True)

    return finding.active and (finding.verified or not isenforced) and (finding.numerical_severity <= jira_minimum_threshold)


def get_qualified_findings(finding_group):
    """Filters findings to return only findings qualified to be pushed to JIRA, i.e. active, verified (unless not enforced) and severity is above the threshold"""
    if not finding_group.findings.all():
        return None

    return [find for find in finding_group.findings.all() if is_qualified(find)]


def get_non_qualified_findings(finding_group):
    """Filters findings to return only findings not qualified to be pushed to JIRA, i.e. inactive, not-verified (unless not enforced) and severity is below the threshold"""
    if not finding_group.findings.all():
        return None

    return [find for find in finding_group.findings.all() if not is_qualified(find)]


def get_sla_deadline(obj):
    """Get the earliest SLA deadline from a finding or a list of findings, this typically includes all qualified findings in the group"""
    if not obj:
        return None

    if isinstance(obj, Finding):
        return obj.sla_deadline()

    if isinstance(obj, Finding_Group):
        return min([find.sla_deadline() for find in get_qualified_findings(obj) if find.sla_deadline()], default=None)

    msg = f"get_sla_deadline: obj passed that is not a Finding or Finding_Group: {type(obj)}"
    raise ValueError(msg)


def get_severity(findings):
    max_number_severity = max(Finding.get_number_severity(find.severity) for find in findings)
    return Finding.get_severity(max_number_severity)
