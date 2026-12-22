---
title: "Trivy Operator"
toc_hide: true
---
JSON report of [trivy operator scanner](https://github.com/aquasecurity/trivy-operator).

To import the generated Vulnerability Reports, you can also use the [trivy-dojo-report-operator](https://github.com/telekom-mms/trivy-dojo-report-operator).

### Sample Scan Data
Sample Trivy Operator scans can be found [here](https://github.com/DefectDojo/django-DefectDojo/tree/master/unittests/scans/trivy_operator).

### Default Deduplication Hashcode Fields
By default, DefectDojo identifies duplicate Findings using these [hashcode fields](/triage_findings/finding_deduplication/about_deduplication/):

- title
- severity
- vulnerability ids
- description

### ReplicaSet Names Across Rollouts
Kubernetes adds a pod-template-hash to the name of every ReplicaSet a Deployment creates (for example
`nginx-deployment-965685897`), and the hash changes on every rollout. The resource name is part of
`service` and of the description, so by default each rollout gives a Deployment's findings new hash
codes. Turn on **Trivy Operator: remove the ReplicaSet hash** in System Settings to remove the hash: `service` and the
description then use `nginx-deployment`, and the full ReplicaSet name moves to **Steps to Reproduce**
as a `**replicaset:**` line. Turning it on changes the hash code of existing ReplicaSet findings once,
so the first import or reimport after the switch creates them again.
