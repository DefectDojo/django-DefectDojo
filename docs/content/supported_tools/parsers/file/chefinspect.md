---
title: "Chef Inspect Log"
toc_hide: true
---
Chef Inspect outputs log from https://github.com/inspec/inspec

### File Types
DefectDojo parser accepts Chef Inspect log scan data as a .log or .txt file.

### Which controls are imported
Each line of the log is one control. Controls whose `status` is `passed` or `skipped` are not imported. Every other control is imported, including one whose `status` is `failed` or `error` and one with no `status`.

### Sample Scan Data
Sample Chef Inspect logs can be found at https://github.com/DefectDojo/django-DefectDojo/tree/master/unittests/scans/chefinspect

### Default Deduplication Hashcode Fields
By default, DefectDojo identifies duplicate Findings using these [hashcode fields](/triage_findings/finding_deduplication/about_deduplication/):

- title
- cwe
- line
- file path
- description
