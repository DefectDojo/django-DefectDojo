---
title: "docker-bench-security Scanner"
toc_hide: true
---
Import JSON reports of OWASP [docker-bench-security](https://github.com/docker/docker-bench-security).
docker-bench-security is a script that make tests based on [CIS Docker Benchmark](https://www.cisecurity.org/benchmark/docker/).

### Sample Scan Data
Sample docker-bench-security Scanner scans can be found [here](https://github.com/DefectDojo/django-DefectDojo/tree/master/unittests/scans/dockerbench).

### Default Deduplication Hashcode Fields
By default, DefectDojo identifies duplicate Findings using these [hashcode fields](/triage_findings/finding_deduplication/about_deduplication/):

- title
- unique id from tool

The unique id from tool is the CIS test number, for example `1.1.1`. A check that has no test number (reported as "No test number - ...") has no unique id from tool, so its title tells it apart from other checks. Because the title is part of the hash, a docker-bench-security release that rewords a check makes reimport close the old Finding and open a new one.

### Separating hosts
docker-bench-security's report does not name the host it scanned. When you import the results of several hosts into one Product, give each import its own `service` or its own endpoint. DefectDojo hashes the `service` and compares endpoints, so each host keeps its own findings. If the imports have neither, the results of the hosts deduplicate against each other and merge into one set of findings.
