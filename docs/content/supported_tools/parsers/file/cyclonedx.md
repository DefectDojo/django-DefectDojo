---
title: "CycloneDX"
toc_hide: true
aliases:
  - "/en/connecting_your_tools/parsers/file/cyclonedx/"
---
CycloneDX is a lightweight software bill of materials (SBOM) standard designed for use in application security contexts and supply chain component analysis.

From: https://www.cyclonedx.org/

Example with Anchore Grype:

{{< highlight bash >}}
./grype defectdojo/defectdojo-django:1.13.1 -o cyclonedx > report.xml
{{< /highlight >}}

Example with `cyclonedx-bom` tool:

{{< highlight bash >}}
pip install cyclonedx-bom
cyclonedx-py
{{< /highlight >}}

{{< highlight bash >}}
  Usage:  cyclonedx-py [OPTIONS]
  Options:
    -i <path> - the alternate filename to a frozen requirements.txt
    -o <path> - the bom file to create
    -j        - generate JSON instead of XML
{{< /highlight >}}

### CPE locations (Pro)
With Locations enabled, a finding also carries a [CPE location](/asset_modelling/locations/pro__cpe_locations/) for the `cpe` of the component its vulnerability affects. Components without a vulnerability do not get one.

### VEX Kept Apart From its SBOM
A VEX document kept apart from its SBOM points at components it does not contain, often through
BOM-links (`urn:cdx:<serial>/<version>#<bom-ref>`). By default such a finding imports with an empty
component name and version, titled `None:None | <vulnerability id>`. When the reference, or the bom-ref
inside a BOM-link, is a purl, turn on **CycloneDX: component from a purl reference** in System Settings to take the component name
and version from it. The component name and version are part of the hash code, so turning it on changes
the identity of these findings once: the first reimport after the switch creates them again.

### Sample Scan Data
Sample CycloneDX scans can be found [here](https://github.com/DefectDojo/django-DefectDojo/tree/master/unittests/scans/cyclonedx).

### Default Deduplication Hashcode Fields
By default, DefectDojo identifies duplicate Findings using these [hashcode fields](/triage_findings/finding_deduplication/about_deduplication/):

- vuln id from tool
- component name
- component version
