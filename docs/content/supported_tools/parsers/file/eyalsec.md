---
title: "EyalSec es-python"
toc_hide: true
---
### File Types
[es-python](https://eyalsec.com) is runtime application self-protection (RASP) and interactive application security testing (IAST) for Python, made by EyalSec. It runs a Django, Flask or FastAPI application, worker, script or test suite and reports untrusted data that reaches a risky operation: SQL injection, command injection, insecure deserialization, path traversal and SSRF.

This parser imports the JSON events export. Create it with [eyalsec-cli](https://github.com/EyalSec/eyalsec-cli):

```
export EYALSEC_API_KEY=...
eyalsec-cli events export --format json --view python -O es-python.json
```

`--view python` selects the es-python events. The usual filters narrow the file, for example `--severity critical,high` or `--machine web-01`. The same file is what `POST /api/events_export?format=json` of the [EyalSec API](https://eyalsec.com/docs/api-events) returns.

Import the file with the scan type **EyalSec es-python Scan**.

### Acceptable JSON Format
The export is a JSON object with an `events` list. Every field of an event is a string, and the parser reads all of them as optional.

~~~
{
  "count": 1,
  "events": [
    {
      "id": "90213",
      "created_at": "2026-10-14T09:12:00Z",
      "severity": "critical",
      "agent_kind": "python",
      "machine": "web-01",
      "sink": "os system",
      "source": "",
      "value": "ping -c1 example.com; id",
      "count": "2",
      "page_or_context": "",
      "origin": "socket:connected",
      "repr_created": "'example.com; id'",
      "trace": "/srv/app/app/tools.py:31 ping\n/srv/app/app/views.py:58 diagnostics",
      "suppressed": "false",
      "sanitize_reason": "This value was not sanitized.",
      "impact_tags": "command injection:critical",
      "taint_chain": "",
      "exploitability": "unproven",
      "exploitability_reason": "Nothing on this path proves that every input is safe."
    }
  ],
  "max_rows": 50000,
  "truncated": false
}
~~~

A file that is not such an object is refused with an error.

An export holds at most `max_rows` events (50,000 in the sample files). When there are more, EyalSec sets `truncated` to `true`, and the parser refuses the file with an error: a reimport closes every Finding that is missing from the report, so importing a partial export would close real findings. Narrow the export, for example with `--severity` or `--machine`, until `truncated` is `false`, and import that file.

### Field Mapping Details
Each event becomes one Finding.

- **title**: the class of the event and its sink, for example `Command injection at os system`. The class is the first label in `impact_tags`. An event without impact tags is titled `Untrusted data reached <sink>`.
- **severity**: `severity`: `critical`, `high`, `medium`, `low` and `info` map to the DefectDojo severity of the same name. Any other value is Info.
- **cwe**: the CWE of the class, for example 89 for `sqli`, 78 for `command injection`, 502 for `unsafe deserialization`, 22 for `path traversal` and 918 for `ssrf`. A class the parser has no CWE for leaves it unset.
- **description**: the sink, source, origin, the value that reached the sink, the value when the data came in, the context, machine, product, number of occurrences, time, exploitability with its reason, the sanitization result and the call path. Empty fields are left out.
- **file_path** and **line**: `trace` is the call path, one `file:line function` per line, innermost call first. The parser takes the first frame in the application's own code, which skips frames in the Python standard library and in installed packages. When every frame is in those, it takes the innermost one.
- **date**: `created_at`.
- **unique_id_from_tool**: `id`, the event id.
- **vuln_id_from_tool**: `sink`.
- **nb_occurences**: `count`, how many times the event happened.
- **impact**: the impact tags with their severities, for example `sqli (high), data exfiltration (medium)`.
- **tags**: the product (`es-python`) and each impact tag label, with spaces written as hyphens.
- **active**: an event EyalSec marked as suppressed (`suppressed` is `true`: the value was shown to be harmless where it was used) is imported inactive, with the reason in the description. Every other event is active.
- **static_finding** / **dynamic_finding**: es-python reports what a running program did, so every Finding is dynamic.

### Deduplication
The "EyalSec es-python Scan" scan type uses the `unique_id_from_tool` [deduplication algorithm](/triage_findings/finding_deduplication/about_deduplication/). EyalSec keeps one event for the same flow however often it happens and counts the occurrences, so the event id is the same in every export and a reimport updates the Finding it created.

### SARIF
`eyalsec-cli events export --format sarif` writes the same events as SARIF 2.1.0, which the [SARIF](/supported_tools/parsers/file/sarif/) parser imports with no other setup.

### Sample Scan Data
Sample scan data for testing purposes can be found [here](https://github.com/DefectDojo/django-DefectDojo/tree/master/unittests/scans/eyalsec).

### Default Deduplication Hashcode Fields

<!-- dedupe:start - generated by scripts/docs_parser_dedupe.py, do not edit -->

**Algorithm:** unique ID from tool

By default, DefectDojo identifies duplicate Findings by the unique ID from the tool only. It also calculates a hash code from these [hashcode fields](/triage_findings/finding_deduplication/about_deduplication/), but does not use it for matching:

- title
- cwe
- line
- file path
- description

<!-- dedupe:end -->
