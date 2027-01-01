---
title: "Bun Audit"
toc_hide: true
---

Import the JSON report of
[`bun audit`](https://bun.com/docs/pm/cli/audit), which checks a `bun.lock` file against the npm
advisory database.

### File Types

JSON, as written by `bun audit --json`. Generated with **bun 1.5.0**:

```
bun audit --json > bun_audit.json
```

Bun prints the **npm registry advisory response** — an object keyed by package name, each holding a
list of advisories. That is neither the npm v6 `advisories` envelope (`NPM Audit Scan`) nor the npm
7+ `vulnerabilities` shape (`NPM Audit v7+ Scan`), so those parsers cannot read this report and this
one cannot read theirs.

Severity comes from the registry (`critical`/`high`/`moderate`/`low`/`info`). The first `CWE-nnn`
entry in the advisory's list is converted to the numeric CWE, and the CVSS vector and score are kept
when the registry reports them. When the registry has no CVSS for an advisory it writes a score of
zero with a null vector; that zero is dropped rather than shown as a measured 0.0.

**The report does not say which version bun matched.** It carries the vulnerable range only, so the
component version is left empty rather than guessed; the package name and the GitHub advisory id are
what identify the finding.

**The report has no CVE field.** The GitHub advisory id is the only public identifier available, so
that is what is attached — no CVE is inferred.

`--audit-level` and `--ignore` change bun's exit code but not the JSON, which is unfiltered.

### Sample Scan Data

Sample Bun Audit scans can be found [here](https://github.com/DefectDojo/django-DefectDojo/tree/master/unittests/scans/bun_audit).

### Default Deduplication Hashcode Fields

By default, DefectDojo identifies duplicate findings using these [hashcode fields](/triage_findings/finding_deduplication/about_deduplication/):

- component_name
- vuln_id_from_tool
