import json
import logging
import re

import dateutil.parser

from dojo.location.feature import locations_enabled
from dojo.models import Finding
from dojo.tools.locations import LocationData

logger = logging.getLogger(__name__)

SEVERITY_MAPPING = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "info": "Info",
}
DEFAULT_SEVERITY = "Info"

PRODUCT_BY_AGENT_KIND = {
    "python": "es-python",
    "browser": "es-chromium",
}

# The class of an event is its first impact tag (the worst one). This is the CWE each class stands for.
CWE_BY_CLASS = {
    "sqli": 89,
    "nosql injection": 943,
    "ldap injection": 90,
    "xpath injection": 643,
    "command injection": 78,
    "argument injection": 88,
    "ssti": 1336,
    "rce": 94,
    "unsafe reflection": 470,
    "header injection": 93,
    "xxe": 611,
    "log forging": 117,
    "env injection": 454,
    "format injection": 134,
    "csv injection": 1236,
    "xss": 79,
    "open redirect": 601,
    "path traversal": 22,
    "arbitrary file write": 22,
    "file deletion": 22,
    "permission change": 732,
    "ssrf": 918,
    "unsafe deserialization": 502,
    "race condition": 367,
    "predictable temp file": 377,
    "data exfiltration": 200,
    "secret disclosure": 200,
    "data leak": 359,
    "weak hash": 328,
    "weak kdf": 916,
    "predictable token": 330,
    "predictable randomness": 338,
}

# How a class is written in a title. Any other class is written as it is, capitalised.
CLASS_NAMES = {
    "sqli": "SQL injection",
    "rce": "Remote code execution",
    "ssrf": "SSRF",
    "ssti": "Server-side template injection",
    "xss": "XSS",
    "xxe": "XXE",
}

# impact_tags is "label:severity" pairs separated by a space; a label can itself contain spaces.
IMPACT_SEVERITIES = ("critical", "high", "medium", "low", "info")
# A real event carries a handful of impact tags; cap them so a hostile report cannot fan one finding out
# into thousands of tags.
MAX_IMPACT_TAGS = 20

# One frame of a call path: `File "/srv/app/views.py", line 58, in diagnostics` or `/srv/app/views.py:58 diagnostics`.
TRACEBACK_FRAME_PATTERN = re.compile(r'File "(?P<file>[^"]+)", line (?P<line>\d+)(?:, in (?P<function>\S+))?')
PLAIN_FRAME_PATTERN = re.compile(r"^(?P<file>\S.*?):(?P<line>\d+)(?:\s+(?P<function>\S+))?$")

# Path fragments of code that belongs to the language runtime or an installed package, not to the application.
DEPENDENCY_PATH_MARKERS = ("site-packages/", "dist-packages/", "/lib/python", "/lib64/python")

MAX_VALUE_LENGTH = 2000


class EyalsecParser:

    """
    Parses the JSON events export of EyalSec es-python.

    es-python is runtime application self-protection (RASP) and interactive application security
    testing (IAST) for Python: it reports untrusted data that reached a risky operation while the
    program ran. Every event in the export is one such flow, and becomes one dynamic Finding.

    Create the file with `eyalsec-cli events export --format json --view python -O es-python.json`.
    """

    def get_scan_types(self):
        return ["EyalSec es-python Scan"]

    def get_label_for_scan_types(self, scan_type):
        return "EyalSec es-python Scan"

    def get_description_for_scan_types(self, scan_type):
        return (
            "Import the JSON events export of EyalSec es-python, created with "
            "`eyalsec-cli events export --format json`."
        )

    def get_fields(self) -> list[str]:
        """
        Return the list of fields used in the EyalSec Parser.

        Fields:
        - title: The class of the event and its sink, for example "Command injection at os system".
        - severity: The event's severity; anything unrecognised is Info.
        - description: The sink, source, value, machine, origin, exploitability and call path of the event.
        - cwe: The CWE of the event's class (its first impact tag), when the class has one.
        - file_path: The file of the first frame of the call path that is in the application's own code.
        - line: The line of that frame.
        - date: The time of the event.
        - unique_id_from_tool: The event id.
        - vuln_id_from_tool: The sink.
        - nb_occurences: How many times the event happened.
        - impact: The event's impact tags.
        - active: False for an event EyalSec marked as suppressed.
        - static_finding: Set to false.
        - dynamic_finding: Set to true.

        NOTE: This parser supports tags.
        """
        return [
            "title",
            "severity",
            "description",
            "cwe",
            "file_path",
            "line",
            "date",
            "unique_id_from_tool",
            "vuln_id_from_tool",
            "nb_occurences",
            "impact",
            "active",
            "static_finding",
            "dynamic_finding",
        ]

    def get_dedupe_fields(self) -> list[str]:
        """
        Return the list of fields used for deduplication in the EyalSec Parser.

        Fields:
        - unique_id_from_tool: The event id, which stays the same for as long as EyalSec stores the event.
        """
        return ["unique_id_from_tool"]

    def get_findings(self, filename, test):
        data = json.load(filename)
        events = self.events(data)
        if isinstance(data, dict) and str(data.get("truncated")).lower() == "true":
            # A reimport closes every Finding missing from the report, so importing a partial export would close
            # real findings past the cap. Refuse it instead.
            msg = (
                f"EyalSec export is truncated at max_rows ({data.get('max_rows')}): it holds the first {len(events)} "
                "events of a larger set. Narrow it with --severity/--machine and export again."
            )
            raise ValueError(msg)
        if not events:
            logger.info("EyalSec export holds no events")
        return [self.build_finding(event, test) for event in events]

    def events(self, data):
        """Return the events of an export: a JSON object with an "events" list."""
        if isinstance(data, dict) and isinstance(data.get("events"), list):
            return [event for event in data["events"] if isinstance(event, dict)]
        msg = (
            "This is not an EyalSec events export: expected a JSON object with an 'events' list, as written by "
            f"`eyalsec-cli events export --format json`; got {type(data).__name__}."
        )
        raise ValueError(msg)

    def build_finding(self, event, test):
        sink = self.text(event, "sink")
        impact_tags = self.impact_tags(event)
        event_class = impact_tags[0][0] if impact_tags else None
        frames = self.frames(self.text(event, "trace"))
        location = self.application_frame(frames)
        suppressed = self.text(event, "suppressed").lower() == "true"

        finding = Finding(
            test=test,
            title=self.title(event_class, sink),
            severity=SEVERITY_MAPPING.get(self.text(event, "severity").lower(), DEFAULT_SEVERITY),
            description=self.describe(event),
            unique_id_from_tool=self.text(event, "id") or None,
            vuln_id_from_tool=sink or None,
            nb_occurences=self.count(event),
            active=not suppressed,
            # es-python reports what a running program did.
            static_finding=False,
            dynamic_finding=True,
        )
        if event_class in CWE_BY_CLASS:
            finding.cwe = CWE_BY_CLASS[event_class]
        if impact_tags:
            finding.impact = ", ".join(f"{label} ({severity})" for label, severity in impact_tags)
        if created_at := self.text(event, "created_at"):
            try:
                finding.date = dateutil.parser.isoparse(created_at)
            except ValueError:
                logger.debug("EyalSec event %s has an unreadable created_at: %s", event.get("id"), created_at)
        finding.unsaved_tags = self.tags(event, impact_tags)

        if location:
            finding.file_path = location["file"]
            finding.line = location["line"]
            if locations_enabled():
                finding.unsaved_locations.append(
                    LocationData.code(file_path=location["file"], line=location["line"]),
                )
        return finding

    def text(self, event, key):
        """Return a field of the event as stripped text. The export writes every field as a string."""
        value = event.get(key)
        if value is None:
            return ""
        return str(value).strip()

    def count(self, event):
        try:
            count = int(self.text(event, "count"))
        except ValueError:
            return 1
        # nb_occurences is a 32-bit integer column; a hostile count must not fail the save.
        return min(max(count, 1), 2**31 - 1)

    def impact_tags(self, event):
        """Return the event's impact tags as (label, severity) pairs, worst first, as the export lists them."""
        # A linear token scan: a lazy regex over this attacker-controlled field backtracks
        # cubically on long whitespace runs (2,000 spaces took about 10 seconds).
        tags, label = [], []
        for token in self.text(event, "impact_tags").split():
            name, sep, severity = token.rpartition(":")
            if sep and severity in IMPACT_SEVERITIES and (name or label):
                label.append(name)
                tags.append((" ".join(label).strip(), severity))
                label = []
                if len(tags) >= MAX_IMPACT_TAGS:
                    break
            else:
                label.append(token)
        return tags

    def title(self, event_class, sink):
        sink = sink or "an operation"
        if not event_class:
            return f"Untrusted data reached {sink}"
        name = CLASS_NAMES.get(event_class) or event_class[:1].upper() + event_class[1:]
        return f"{name} at {sink}"

    def tags(self, event, impact_tags):
        tags = []
        agent_kind = self.text(event, "agent_kind")
        if agent_kind:
            tags.append(PRODUCT_BY_AGENT_KIND.get(agent_kind, f"es-{agent_kind}"))
        seen = set(tags)
        for label, _severity in impact_tags:
            tag = label.replace(" ", "-")
            if tag not in seen:
                seen.add(tag)
                tags.append(tag)
        return tags

    def frames(self, trace):
        """
        Return the frames of a call path that name a file and a line, innermost call first.

        es-python lists the innermost call first, one `file:line function` per line. A standard Python
        traceback ("most recent call last") lists it last, so that form is reversed.
        """
        frames = []
        for raw_line in trace.splitlines():
            line = raw_line.strip()
            match = TRACEBACK_FRAME_PATTERN.search(line) or PLAIN_FRAME_PATTERN.match(line)
            if not match or match.group("file").startswith("<"):
                continue
            frames.append({
                "file": match.group("file"),
                "line": int(match.group("line")),
                "function": match.group("function") or "",
            })
        if trace.lstrip().startswith("Traceback (most recent call last)"):
            frames.reverse()
        return frames

    def application_frame(self, frames):
        """Return the innermost frame in the application's own code, else the innermost frame, else None."""
        for frame in frames:
            path = frame["file"].replace("\\", "/")
            if not any(marker in path for marker in DEPENDENCY_PATH_MARKERS):
                return frame
        return frames[0] if frames else None

    def describe(self, event):
        lines = []

        def add(label, key, *, code=False):
            value = self.text(event, key)
            if not value:
                return
            if code:
                value = "`" + value.replace("`", "'") + "`"
            lines.append(f"**{label}:** {value}")

        add("Sink", "sink", code=True)
        add("Source", "source")
        add("Origin", "origin")
        value = self.text(event, "value")
        if value:
            if len(value) > MAX_VALUE_LENGTH:
                value = value[:MAX_VALUE_LENGTH] + "..."
            lines.append("**Value that reached the sink:**\n```\n" + value.replace("```", "\\`\\`\\`") + "\n```")
        add("Value when the data came in", "repr_created")
        add("Context", "page_or_context")
        add("Machine", "machine")
        agent_kind = self.text(event, "agent_kind")
        if agent_kind:
            lines.append(f"**Product:** {PRODUCT_BY_AGENT_KIND.get(agent_kind, f'es-{agent_kind}')}")
        add("Occurrences", "count")
        add("Seen", "created_at")
        exploitability = self.text(event, "exploitability")
        if exploitability:
            reason = self.text(event, "exploitability_reason")
            lines.append(f"**Exploitability:** {exploitability}" + (f". {reason}" if reason else ""))
        if self.text(event, "suppressed").lower() == "true":
            reason = self.text(event, "sanitize_reason")
            lines.append("**Suppressed by EyalSec:** " + (reason or "yes"))
        else:
            add("Sanitization", "sanitize_reason")
        trace = self.text(event, "trace")
        if trace:
            lines.append("**Call path:**\n```\n" + trace.replace("```", "\\`\\`\\`") + "\n```")
        return "\n".join(lines)
