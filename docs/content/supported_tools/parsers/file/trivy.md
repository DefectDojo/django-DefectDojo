---
title: "Trivy"
toc_hide: true
aliases:
  - "/en/connecting_your_tools/parsers/file/trivy/"
---

Use **Trivy Scan** to import a [Trivy](https://github.com/aquasecurity/trivy) JSON report. One report can contain package vulnerabilities, misconfigurations, secrets and license findings. Each accepted record creates a separate finding before import filters and duplicate handling. For Trivy Operator reports, use the separate [Trivy Operator](../trivy_operator/) parser.

## Supported File Types

Set `IMAGE` to the container image reference. This command saves the native JSON report to `trivy.json`.

```sh
trivy image --format json --output trivy.json "$IMAGE"
```

Upload `trivy.json` with **Trivy Scan**. Compatibility depends on the report layout. The parser accepts schema version 2, legacy result arrays and Kubernetes workload reports with a non-null `ClusterName`. See [Trivy reporting options](https://trivy.dev/docs/latest/configuration/reporting/).

**Before uploading**, check that secret matches are masked. DefectDojo copies the supplied `Match` text into the finding description. To preserve the vendor status mapping, leave **Active** and **Verified** unset where available. Set minimum severity to **Info** to include unknown severities.

## Default Deduplication Hashcode Fields

When hash-based deduplication is enabled, the default Trivy hash uses title, severity, vulnerability IDs, CWE and description. Changing the installed version changes the title. A target or fixed version can change the description. As a result, two records with the same CVE can have different hashes. See [finding deduplication](/triage_findings/finding_deduplication/about_deduplication/).

### Sample Scan Data

The [Trivy sample reports](https://github.com/DefectDojo/django-DefectDojo/tree/master/unittests/scans/trivy) include `scheme_2_many_vulns.json` for package findings, `all_statuses.json` for vendor statuses and `kubernetes.json` for workload names.

## JSON Format

### Total Fields in JSON

The [23 sample files](https://github.com/DefectDojo/django-DefectDojo/tree/9511666c29209f23f4219e388e172a024e8451bf/unittests/scans/trivy) contain 77 distinct finding fields across the four record types. The parser uses 41 of them, some only when a condition applies. Each field path counts once per record type. The tables use `[]` for repeated elements and `*` for a vendor name. Empty or null containers add no fields. The counts exclude shared report and target fields, which are listed separately. Other Trivy versions and scan options can produce different fields.

| Finding record | Observed | Used or conditional | Ignored |
|---|---:|---:|---:|
| Vulnerabilities | 33 | 17 | 16 |
| Misconfigurations | 30 | 12 | 18 |
| Secrets | 7 | 5 | 2 |
| Licenses | 7 | 7 | 0 |
| **Total** | **77** | **41** | **36** |

### JSON Field Mapping Details

For each target, the parser processes `Vulnerabilities[]`, `Misconfigurations[]`, `Secrets[]` and `Licenses[]` in that order. The following tables use paths relative to each record. Parent fields belong to the enclosing result.

<details>
<summary>Report layouts and shared fields</summary>

| Source | Destination | Processing |
|---|---|---|
| JSON null or an array | Legacy routing | Null returns zero findings. An array supplies the result objects directly. |
| SchemaVersion, Results | Report routing | Numeric 2 selects Results first, even if ClusterName is present. A missing Results list defaults to empty. |
| ClusterName | Kubernetes routing | Any non-null value selects this path after the schema 2 check. The cluster name itself is omitted from service. Other object shapes raise a schema error. |
| Vulnerabilities, Misconfigurations, Resources at cluster root | Workload lists | Read Results under each workload in that order. These lists are distinct from the finding lists inside each result. |
| Namespace, Kind, Name | `service` | Join populated workload fields with “ / ”. All missing gives an empty service. Other layouts leave service unset. |
| Target | Eligibility and context | Skip non-object results and results without this key. See each finding type for the use of its value. |
| Type, Class | `tags` | Vulnerabilities and misconfigurations take nonempty Type then Class. Secrets and licenses take Class only. |
| ArtifactType, Metadata.RepoDigests | Image locations | For schema 2 container_image reports with Locations enabled, the parser prepares one image per distinct digest. Each needs a repository. See [location support](#location-support). |
| Metadata.RepoTags, ArtifactName | Image tag fallback | Prefer an inline tag, then the first tag matching the registry and repository. Without usable digest locations, split ArtifactName or the first nonempty tag for a single tag-based image. |
| CreatedAt, ReportID, Trivy.Version, OS, ImageID, DiffIDs, ImageConfig, workload Metadata | Ignored | No report timestamp or image identity is inferred from these fields. |
| Packages, MisconfSummary | Ignored | Inventory rows and summary counts do not create findings. |

</details>

<details>
<summary>Vulnerabilities</summary>

Each path below is relative to a member of `Vulnerabilities[]` within a result. The parser skips non-object entries. A null vulnerability list behaves like an empty list.

| Source | DefectDojo field | Mapping |
|---|---|---|
| VulnerabilityID | `title`, vulnerability IDs | Defaults to the string 0 when absent. A nonempty ID, including the default `0`, enters the vulnerability ID list. The parser leaves both tool ID fields unset. |
| PkgName | `component_name`, `title` | The parser skips records without this key. |
| InstalledVersion | `component_version`, `title` | A missing key gives an empty string, saved as null for component_version. Title joins the ID, package and installed version with spaces. |
| Title, Description | `description` | Start with the source title, then labeled Target, Type and Fixed version lines, a blank line and the source description. Missing text defaults to empty. |
| Status | `impact`, `active`, `verified`, `is_mitigated` | The raw value goes to impact. See [status handling](#status-handling). |
| FixedVersion | `mitigation`, `description`, `fix_available` | Retain the entire value, including comma-separated versions. A nonempty value sets fix_available to true. The parser leaves fix_version unset. |
| PkgPath | `file_path` | For os-pkgs or lang-pkgs use PkgPath, falling back to Target only when missing or null. Empty string survives. For config use Target. Other classes leave the path unset. |
| PkgIdentifier.PURL | Dependency location | With Locations enabled, the parser uses the [Package URL](#package-url) or falls back to name and version. Both paths include `file_path`. |
| CweIDs[] | `cwe`, related CWEs | The number in the first CWE becomes primary, or 0 for absent or empty lists. All listed CWEs, including the first, become related CWEs. Malformed entries can raise a parsing error. |
| References[] | `references` | Join with newlines. Absent gives an empty string. PrimaryURL is ignored here. |
| Severity | `severity` | Recognized explicit labels take precedence. An unsupported nonempty label skips the record. Missing or empty permits CVSS fallback. |
| SeveritySource | CVSS selection | First non-null provider object from the named source, nvd, ghsa, redhat, bitnami. An empty selected object stops the search. |
| `CVSS.*.V40Vector` | `cvssv4`, `cvssv4_score` | Use the cleaned vector and computed score when the vector parses. |
| `CVSS.*.V3Vector`, V3Score | `cvssv3`, `cvssv3_score` | After the v4 checks, prefer the parsed vector. Otherwise take a non-null numeric score, leaving the vector unset. |
| `CVSS.*.V2Score` | severity only | Last numeric fallback when no explicit severity. No v2 score or vector is stored by this parser. |

**Ignored vulnerability fields (16)** — PkgID, PkgIdentifier.UID, Layer.DiffID, Layer.Digest, PrimaryURL, DataSource.ID, DataSource.Name, DataSource.URL, `VendorSeverity.*`, `CVSS.*.V2Vector`, `CVSS.*.V40Score`, PublishedDate, LastModifiedDate, Ref, VendorIDs[] and Fingerprint.

</details>

<details>
<summary>Misconfigurations</summary>

| Source | DefectDojo field | Mapping |
|---|---|---|
| ID, Title | `title` | Join ID and Title with “ - ”. A missing title defaults to Unknown Misconfiguration. A missing ID appears as `None` in this title. |
| AVDID | vulnerability IDs | Default to ID only when the key is absent. A nonempty value becomes a vulnerability ID. |
| Type, Description, Message | `description`, `impact` | Labeled Target and the check’s Type precede Description and Message. Description alone supplies impact. The parent Type supplies a tag. |
| Resolution | `mitigation` | Copied as supplied. fix_available is always true for this type. |
| Severity | `severity` | Uppercase labels use the standard map. Missing and unrecognized severities both produce Info. |
| PrimaryURL, References[] | `url`, `references` | PrimaryURL supplies url and comes first when present. Append references excluding matches to PrimaryURL, preserving other duplicates. With neither source, references remain unset. |
| CauseMetadata.Code.Lines[].Number and Content | `description` | Append a tab-separated Number and Content table to Message. Null Lines omits it. Missing or empty Lines produces just the header. No finding line is set. |
| Parent Target | `file_path`, code location | Target supplies the path. With Locations enabled, a nonempty path also supplies a code location. |

**Ignored misconfiguration fields (18)** — Namespace, Query and Status. Under CauseMetadata, the parser ignores Provider, Service, StartLine, EndLine, Resource, Occurrences[].Resource, Occurrences[].Filename, Occurrences[].Location.StartLine and Occurrences[].Location.EndLine. Within each code line it ignores IsCause, Annotation, Truncated, Highlighted, FirstCause and LastCause.

</details>

<details>
<summary>Secrets and licenses</summary>

| Record and source | DefectDojo field | Mapping |
|---|---|---|
| Secret Title, parent Target | `title`, `file_path` | “Secret detected in {Target} - {Title}”. Target supplies the path. |
| Secret Title, Category, Match | `description` | Title followed by labeled Category and Match lines. The parser copies Match verbatim. |
| Secret StartLine | `line`, code location | StartLine sets the finding line. With Locations enabled, a nonempty Target and StartLine supply the code location. RuleID and EndLine are ignored. |
| License Name, parent Target | `title` | “License detected in {Target} - {Name}”. |
| License Name, Category, PkgName | `description` | Name followed by labeled Category and Package lines. PkgName does not populate component_name. |
| License FilePath, Confidence, Link | `file_path`, `scanner_confidence`, `url` | Copy directly, including empty strings. No separate code or dependency location is created. |
| Both types, Severity | `severity` | Direct uppercase lookup. A missing or unsupported label can abort parsing with KeyError. Both types always set fix_available true. |

</details>

### Additional Finding Field Settings

<details>
<summary>Click to expand Additional Settings Table</summary>

| Finding field | Value | Applies to |
|---|---|---|
| `static_finding` | True | All four finding types |
| `dynamic_finding` | False | All four finding types |
| `fix_available` | True when `FixedVersion` is nonempty, otherwise false | Vulnerabilities |
| `fix_available` | True, even without remediation instructions | Misconfigurations, secrets and licenses |

DefectDojo normalizes title capitalization and spacing and truncates long titles. For example, the package field can retain `freetype` even when the title shows `Freetype`.

</details>

## Special Processing Notes

### Status handling

For vulnerabilities, the OS or package vendor supplies `Status`. The table shows the result when you leave the import status overrides unset.

| Status | Active | Verified | Mitigated |
|---|---|---|---|
| unknown | True by default | False | False |
| not_affected | False | True | True |
| affected, fixed | True | True | False |
| under_investigation | True | False | False |
| will_not_fix, fix_deferred, end_of_life | True | True | False |
| Missing or unrecognized | Model default, True | Model default, False | Model default, False |

DefectDojo keeps the vendor status in the finding’s impact. For `under_investigation`, the finding stays active but unverified. For `not_affected`, the finding is mitigated with both the false positive and out-of-scope flags clear.

A vendor decision to defer or decline a fix does not automatically accept risk for your asset. For `will_not_fix`, `fix_deferred` and `end_of_life`, assess the affected asset and decide whether to mitigate the issue or record a risk acceptance. To exclude particular statuses, [filter the Trivy export](https://trivy.dev/docs/latest/configuration/filtering/). Check the [reimport scope](#reimporting-a-report) before changing filters.

### Field fix_available

A vendor status of `fixed` can mean an update exists while the installed package remains vulnerable. DefectDojo sets `fix_available` for vulnerabilities only when `FixedVersion` is nonempty. In `all_statuses.json`, CVE-2018-1000876 has status `fixed` and no fixed version. It remains active and verified with `fix_available` set to false.

### Severity and CVSS

The uppercase labels CRITICAL, HIGH, MEDIUM and LOW map to their corresponding severities. UNKNOWN maps to Info. For vulnerabilities, an explicit label takes precedence over a calculated score. For example, `severity_prio.json` produces a Low finding with a score of 6.5.

Within the selected provider, the parser tries `V40Vector`, `V4Score`, `V3Vector`, `V3Score`, then `V2Score`. The spelling matters. The parser reads `V4Score` into `cvssv4_score` and ignores `V40Score`. When that is the only score and no severity is given, the finding receives Info. A valid `V40Vector` still supplies a calculated score.

For numeric fallback, zero or no usable score gives Info. Positive scores below 4 give Low, 4 to below 7 Medium, 7 to below 9 High and 9 or above Critical.

### Location support

The parser can prepare dependency, code and image locations when Locations is enabled. The [OSS location manager](https://github.com/DefectDojo/django-DefectDojo/blob/9511666c29209f23f4219e388e172a024e8451bf/dojo/importers/location_manager.py) supports only URL locations in the referenced revision. It discards these three types during conversion. Check the finding's component, path and line fields even when its Locations list is empty.

### Package URL

With Locations enabled, the parser uses a valid `PkgIdentifier.PURL` to identify the dependency. The full Package URL preserves the ecosystem, namespace and qualifiers such as architecture and distribution. If an older report omits the PURL or the value cannot be parsed, the parser needs both the package name and installed version to identify the dependency.

On installations that [save dependency locations](#location-support), check the first reimport after upgrading from name-and-version matching to PURL matching. A package with a valid PURL can appear as a new dependency location. Its finding may now reference that location instead of the earlier name-and-version location.

### Reimporting a report

Reimport a complete report into the same test to track changes. With **Close old findings** enabled, an omitted finding can be marked mitigated. [Filtering a report](https://trivy.dev/docs/latest/configuration/filtering/) before export can therefore close findings that still exist. Use the same scan scope each time.

For example, reimporting the five findings in `scheme_2_many_vulns.json` unchanged keeps the same five findings. Omitting just the freetype vulnerability closes it when closing is enabled. Restoring the original report reactivates that same finding. This example uses unchanged matching fields and no status overrides. Cross-test deduplication was disabled in this example.
