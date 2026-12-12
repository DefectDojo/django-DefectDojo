---
title: "Qualys Scan"
toc_hide: true
aliases:
  - "/en/connecting_your_tools/parsers/file/qualys/"
---
Qualys output files can be imported in API XML format. Qualys output
files can be imported in WebGUI XML format.

A CSV formatted Qualys Scan Report can also be used. Ensure the following values are checked in the Scan Report Template config:

`CVSS Version = CVSSv3`

* Vulnerability Details
  * Threat
  * Impact
* Solution
  * Patches and Workarounds
  * Virtual Patches and Mitigating Controls
* Results

### Host Name and IP Address
The Location's host is the host's DNS name (XML), or its FQDN, else its DNS name (CSV); when neither is reported it is the IP address. When Locations are on and the report gives both a host name and at least one IP address for the host, the Finding's reference to that Location also keeps the other value, in its `relationship_data`:

```json
{"reported_host": {"hostname": "host.example.com", "ip": ["192.0.2.10", "2001:db8::1"]}}
```

The Location itself, and every Finding's deduplication hash, are the same as without it. A reimport updates `reported_host` when the report names a different one, and leaves the reference's other data as it is.

### Sample Scan Data
Sample Qualys Scan scans can be found [here](https://github.com/DefectDojo/django-DefectDojo/tree/master/unittests/scans/qualys).

### Default Deduplication Hashcode Fields
By default, DefectDojo identifies duplicate Findings using these [hashcode fields](/triage_findings/finding_deduplication/about_deduplication/):

- title
- severity
- endpoints
