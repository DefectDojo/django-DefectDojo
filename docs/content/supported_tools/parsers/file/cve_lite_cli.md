---
title: "CVE Lite CLI"
description: "Import OWASP CVE Lite CLI JSON scan results into DefectDojo."
toc_hide: true
---

Import the JSON report of [OWASP CVE Lite CLI](https://owasp.org/cve-lite-cli), which checks the
dependencies in npm, pnpm, Yarn and Bun lockfiles against OSV and the npm advisory database.

### File Types

JSON, as written by `cve-lite`. Generated with **CVE Lite CLI 1.49.0**:

```
cve-lite . --json --output cve-lite.json
```

### Field Mapping Details

A report entry is one package version with every advisory that matched it. One finding is created
per advisory *and installed version*, because each advisory has its own identifiers, severity and
CVSS vector.

- **Severity** comes from the advisory (`critical`/`high`/`medium`/`low`), not from the package entry,
  whose severity is the highest of its advisories. When the advisory's severity is `unknown`, the
  severity is derived from its CVSS vector. With neither, the finding is `Info`.
- **Vulnerability IDs** are the advisory id (for example a GHSA id) followed by its aliases, which is
  where the CVE is listed.
- **CVSS** vector and score are parsed from the advisory's `cvssScore`.
- **EPSS** score and percentile are taken from the report's entry for the advisory's CVE.
- **Fix version** is the report's validated first fixed version. The recommended action and the fix
  command are kept in the mitigation; for a transitive dependency they name the parent to upgrade.
- **File path** is the lockfile the report was built from.
- The dependency paths, the direct/transitive relationship and the priority signal are kept in the
  description.

Only vulnerability findings are imported. The report's `overrideFindings` and `maintenanceFindings`
are not.

### Sample Scan Data

Sample CVE Lite CLI scans can be found [here](https://github.com/DefectDojo/django-DefectDojo/tree/master/unittests/scans/cve_lite_cli).

### Link To Tool

- [CVE Lite CLI](https://github.com/OWASP/cve-lite-cli)

### Default Deduplication Hashcode Fields

By default, DefectDojo identifies duplicate findings using these [hashcode fields](/triage_findings/finding_deduplication/about_deduplication/):

- component_name
- component_version
- vuln_id_from_tool
