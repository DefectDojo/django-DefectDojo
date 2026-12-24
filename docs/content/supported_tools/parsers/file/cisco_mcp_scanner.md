---
title: "Cisco MCP Scanner"
description: "Import Cisco MCP Scanner JSON scan results into DefectDojo"
toc_hide: true
---
Import the JSON output of [Cisco MCP Scanner](https://github.com/cisco-ai-defense/mcp-scanner) (`mcp-scanner`),
which checks the tools, prompts, resources and instructions of an MCP server for threats such as
prompt injection.

### File Types
JSON, in any of the layouts the scanner writes:

```
mcp-scanner --analyzers yara --format raw remote --server-url https://mcp.example.com/mcp > report.json
mcp-scanner --analyzers yara --format raw static --tools tools.json > report.json
mcp-scanner --analyzers yara --raw known-configs > report.json
```

The file written by `--output` is accepted too. It has no server URL, so the Findings will not have an endpoint.

Results of `vulnerable-package` scans are rejected. Use the pip-audit parser for those.

### What one Finding represents
The scanner gives one severity and one summary per analyzer for each scanned item, so **one analyzer
result on one item becomes one Finding**. If an analyzer reports several threats on the same tool, they are
listed together in that Finding.

Items an analyzer found safe are not imported. If an analyzer failed on an item, an Info Finding says so,
because that item was not checked. Items the scanner skipped on purpose, such as resources of an unsupported
type, are not imported.

### Field Mapping

| MCP Scanner field | DefectDojo field |
| --- | --- |
| `threat_names`, item name and analyzer | title |
| `severity` | severity |
| `tool_name`, `prompt_name`, `resource_uri` or, for instructions, `server_name` | component_name |
| `server_name` | service |
| `source_file`, or the path of the scanned MCP config file | file_path |
| `server_url`, when it is an HTTP address | endpoint |
| `threat_summary`, `mcp_taxonomies`, `errors` and the item's own text | description |
| analyzer name | tag |

### Severity Mapping
`HIGH`, `MEDIUM`, `LOW` and `INFO` map to the same DefectDojo severity. `UNKNOWN` and any other value map to Info.

### Sample Scan Data
Sample Cisco MCP Scanner scans can be found [here](https://github.com/DefectDojo/django-DefectDojo/tree/master/unittests/scans/cisco_mcp_scanner).

### Default Deduplication Hashcode Fields
By default, DefectDojo identifies duplicate Findings using these [hashcode fields](/triage_findings/finding_deduplication/about_deduplication/):

- title
- component_name
- file_path
- endpoints
