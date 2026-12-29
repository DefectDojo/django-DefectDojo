---
title: "Dependency Track"
toc_hide: true
aliases:
  - "/en/connecting_your_tools/parsers/file/dependency_track/"
---
Dependency Track has implemented a DefectDojo integration. Information about
how to configure the integration is documented here:
https://docs.dependencytrack.org/integrations/defectdojo/

Alternatively, the Finding Packaging Format (FPF) from OWASP Dependency Track can be
imported in JSON format. See here for more info on this JSON format:
<https://docs.dependencytrack.org/integrations/file-formats/>

### CVSS and EPSS scores
The parser uses the score calculated from a valid CVSS vector. When the vector
is absent, it imports the reported `cvssV3BaseScore` or `cvssV4Score` instead.
Zero scores and zero EPSS percentiles are kept distinct from missing values.
Non-numeric values and scores outside the expected range (0 to 10 for CVSS,
0 to 1 for EPSS) are left unset.

### Sample Scan Data
Sample Dependency Track scans can be found [here](https://github.com/DefectDojo/django-DefectDojo/tree/master/unittests/scans/dependency_track).

### Default Deduplication Hashcode Fields
By default, DefectDojo identifies duplicate Findings using these [hashcode fields](/triage_findings/finding_deduplication/about_deduplication/):

- component name
- component version
- vulnerability ids
