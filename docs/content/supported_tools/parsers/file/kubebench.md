---
title: "kube-bench Scanner"
toc_hide: true
---
Import JSON reports of Kubernetes CIS benchmark scans.

### Sample Scan Data
Sample kube-bench Scanner scans can be found [here](https://github.com/DefectDojo/django-DefectDojo/tree/master/unittests/scans/kubebench).

### Default Deduplication Hashcode Fields
By default, DefectDojo identifies duplicate Findings using these [hashcode fields](/triage_findings/finding_deduplication/about_deduplication/):

- title
- vuln id from tool
- description

### Separating hosts
kube-bench's report does not name the host it scanned. When you import the results of several hosts into one Product, give each import its own `service` or its own endpoint. DefectDojo hashes the `service` and compares endpoints, so each host keeps its own findings. If the imports have neither, the results of the hosts deduplicate against each other and merge into one set of findings.
