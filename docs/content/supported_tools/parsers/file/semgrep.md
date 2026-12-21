---
title: "Semgrep JSON Report"
toc_hide: true
aliases:
  - "/en/connecting_your_tools/parsers/file/semgrep/"
---

Choose **Semgrep JSON Report** for Semgrep or Opengrep JSON with a `results` array, or for
dependency reports with a `vulns` array.

For Semgrep Pro exports using `findings`, see
[Semgrep Pro JSON Report](../semgrep_pro/).

## Supported File Types

To save a report using your local rules, replace `rules.yaml` and `src/` with your rules file and source directory.

```bash
semgrep scan --config rules.yaml --json --json-output=semgrep.json src/
```

Upload `semgrep.json`. Check the scan errors and review the source snippets before sharing the file.
DefectDojo copies `extra.lines` into finding descriptions. The parser selects the report layout by
key, regardless of the reported version. The samples include Semgrep 1.30.0 and 1.100.0.

### Opengrep

[Opengrep](https://github.com/opengrep/opengrep) is a fork of Semgrep. Its JSON uses the same
`results` mapping, verified with Opengrep 1.26.0. Use the same scan type.

```bash
opengrep scan --config rules.yaml --json --json-output=opengrep.json src/
```

Opengrep can prefix rule IDs with the configuration path. Moving a rule file can therefore
change the finding title and hash.

## Default Deduplication Hashcode Fields

The default matching algorithm uses **unique ID from tool or hash code**. A usable
`extra.fingerprint` supplies the ID. The default hash uses title, primary CWE, line, file path
and description. A populated service also contributes to the hash.
See [finding deduplication](/triage_findings/finding_deduplication/about_deduplication/).

On reimport, either key can match an existing finding. For example, moving a result from line 31
to line 24 changes the hash, but the same fingerprint can keep the original finding open.
Check the stored line before using it to locate the code. A match can retain the original line.
Changing only the fingerprint can still match by hash.

### Sample Scan Data

The [sample reports](https://github.com/DefectDojo/django-DefectDojo/tree/master/unittests/scans/semgrep)
include `one_finding.json` for a code result, `repeated_findings.json` for occurrence counting
and `sca-deployments-vulns.json` for dependency findings. Despite its name, `many_vulns.json`
uses `results`.

## Link To Tool

- [Semgrep](https://semgrep.dev/)
- [Semgrep CLI reference](https://docs.semgrep.dev/cli-reference)

## JSON Format

**Check the top-level keys before reimporting.** If `results` exists, even as an empty array,
the parser ignores `vulns`. An object with neither key produces zero findings. With **Close old
findings** enabled, an empty report can close existing findings in scope. Combine all pages of a
paginated report before importing. The parser does not follow `cursor`.

### Total Fields in JSON

The [16 sample files](https://github.com/DefectDojo/django-DefectDojo/tree/9511666c29209f23f4219e388e172a024e8451bf/unittests/scans/semgrep)
contain **71 distinct record fields**. The parser uses **18** and ignores **53**.
The nine report keys are counted separately.

| Scope | Fields | Used | Ignored |
|---|---:|---:|---:|
| Report | 9 | 2 | 7 |
| Distinct paths under `results[]` | 36 | 11 | 25 |
| Distinct paths under `vulns[]` | 35 | 7 | 28 |

Count each key once per scope across all samples. Expand only `start`, `extra`, `extra.metadata`,
`advisory`, `advisory.references` and `dependencyFileLocation` into child keys. Count other objects
and arrays as one field each, including empty or null values. Other exports can contain more fields.

### JSON Field Mapping Details

<details>
<summary>Report keys and layout selection</summary>

| Source | Use |
|---|---|
| `version` | Ignored |
| `results` | First choice, one candidate per code result |
| `errors`, `paths`, `interfile_languages_used`, `skipped_rules` | Ignored |
| `vulns` | One candidate per dependency record when `results` is absent |
| `hasMore`, `cursor` | Ignored |

</details>

<details>
<summary>Code results — fields relative to results[]</summary>

| Source | Finding field | Rule |
|---|---|---|
| `check_id` | `title`, `vuln_id_from_tool` | Rule ID. The saved title can change capitalization. |
| `path`, `start.line` | `file_path`, `line` | Start of the match |
| `start.col`, `start.offset`, `end`, `extra.metavars` | — | Ignored |
| `extra.message` | `description` | Appears under **Result message** |
| `extra.metadata.cwe` | `cwe`, associated CWEs | First CWE is primary |
| `extra.metadata.references` | `references` | List entries joined with newlines |
| Other keys under `extra.metadata` | — | Ignores `owasp`, `asvs`, `category`, `technology`, `confidence`, `cwe2022-top25`, `cwe2021-top25`, `subcategory`, `likelihood`, `impact`, `license`, `vulnerability_class`, `source`, `shortlink`, `semgrep.dev`, `source-rule-url` and `bandit-code` |
| `extra.severity` | `severity` | Converted below |
| `extra.fingerprint` | `unique_id_from_tool` | Skips missing, null, empty and literal `requires login` values |
| `extra.lines` | `description` | Adds a fenced snippet unless missing, null or exactly `requires login` |
| `extra.is_ignored`, `extra.dataflow_trace`, `extra.engine_kind`, `extra.validation_state` | — | Ignored |
| `extra.fix`, `extra.fix_regex` | `mitigation` | Uses `fix` when the key exists, even if empty. Otherwise formats `fix_regex` as JSON in a code block. |

</details>

<details>
<summary>Dependency findings — fields relative to vulns[]</summary>

| Source | Finding field | Rule |
|---|---|---|
| `title` | `title` | Top-level record title |
| `advisory.ruleId`, `advisory.title`, `advisory.ecosystem` | — | Ignored |
| `advisory.description` | `description` | Copied directly |
| `advisory.severity` | `severity` | Converted below |
| `advisory.references.cweIds` | `cwe`, associated CWEs | First CWE is primary |
| Other keys under `advisory.references` | — | Ignores `cveIds`, `owaspIds` and `urls` |
| Other keys under `advisory` | — | Ignores `announcedAt`, `ruleText`, `reachability`, `vulnerableDependencies`, `safeDependencies` and `reachableIf` |
| `exposureType` | — | Ignored |
| `repositoryId` | `vuln_id_from_tool` | Repository ID, separate from the matching fingerprint |
| `matchedDependency` | — | No component name or version is extracted |
| `dependencyFileLocation.path`, `dependencyFileLocation.startLine` | `file_path`, `line` | Dependency file and starting line |
| Other keys under `dependencyFileLocation` | — | Ignores `url`, `startCol`, `endLine` and `endCol` |
| `triage`, `groupKey`, `closestSafeDependency`, `repositoryName`, `openedAt`, `firstTriagedAt`, `transitivity`, `subdirectory`, `usages`, `packageManager` | — | Ignored |

The parser also checks `extra.fingerprint` with the same rules as for code results.
This field is absent from the dependency sample and excluded from its totals.

</details>

### Additional Finding Field Settings

<details>
<summary>Finding type, status, occurrences and locations</summary>

| Field | Initial value or behavior |
|---|---|
| `static_finding`, `dynamic_finding` | True and false respectively for both layouts |
| `active`, `verified` | Active and unverified by default. Import options can override these values. Neither `extra.is_ignored` nor `triage` sets status. |
| `nb_occurences` | Starts at 1 and increases for each additional record in the same group |
| Locations | With locations enabled, a nonempty code result path stages a code location with its starting line. Saving it requires code location support. Dependency records only set the file and line fields. |

</details>

## Special Processing Notes

### Grouping within a report

Before import filters run, the parser concatenates the raw title, file path and line without
separators. The first record for each key supplies all finding details. Later matches only
increase the occurrence count, even if severity or fingerprint differs. In the dependency
sample, 22 records produce 18 findings. This grouping also runs when platform deduplication is off.

### Severity

Both layouts use the same case-insensitive conversion.

| Report value | DefectDojo severity |
|---|---|
| `CRITICAL` | Critical |
| `HIGH`, `ERROR` | High |
| `MEDIUM`, `WARNING` | Medium |
| `LOW`, `INFO` | Low |

A minimum severity of Medium excludes both `INFO` and `LOW`. An unknown severity can fail
the entire import. Check for leading or trailing spaces.

### CWEs and snippets

Supply `extra.metadata` for code results or `advisory.references` for dependency records, even
if the object is empty. The CWE key is optional. Use a string such as `CWE-327` or a nonempty
list such as `["CWE-327", "CWE-696"]`. The latter sets 327 as primary and associates both CWEs.
An empty list or malformed identifier can stop the import.

For [issue #8435](https://github.com/DefectDojo/django-DefectDojo/issues/8435), the parser
replaces `<![` with `<! [` in snippets and adds a warning. Remove the inserted space when
comparing the snippet with the source.
