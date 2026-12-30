---
title: "Github SAST Scan"
toc_hide: true
aliases:
  - "/en/connecting_your_tools/parsers/file/github_sast/"
---
Import findings in JSON format from Github Code Scanning REST API:
<https://docs.github.com/en/rest/code-scanning/code-scanning>

The parser uses each rule's `security_severity_level`. Alerts with a missing
or null security level are imported as `Info`, even when the rule has a
separate diagnostic severity such as `warning`.

### Sample Scan Data
Sample Github SAST scans can be found [here](https://github.com/DefectDojo/django-DefectDojo/tree/master/unittests/scans/github_sast).
