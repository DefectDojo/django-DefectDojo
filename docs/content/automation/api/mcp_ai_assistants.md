---
title: "Connect AI Assistants with MCP"
description: "Use DefectDojo's open source MCP server to work with your findings from Claude and other AI assistants"
weight: 6
---

[defectdojo-mcp](https://github.com/DefectDojo/defectdojo-mcp) is DefectDojo's official open source MCP server, released under the BSD-3-Clause license. MCP (Model Context Protocol) is the standard way for an AI assistant to use outside tools. Once you connect the server, you can ask your assistant about your findings in plain language, and it answers from your own DefectDojo instance.

The server runs on your own machine and talks to DefectDojo through the [REST API](/automation/api/api-v2-docs/). It works with the Open Source edition of DefectDojo, 2.x and 3.x, and with DefectDojo Pro.

## What you can ask

Some examples:

- "Which critical findings are still open on this Asset?"
- "What should we fix first?" The `prioritize_findings` tool ranks open findings by CISA KEV listing, SLA and EPSS.
- "Which findings are past their SLA?" (`list_overdue_findings`)
- "Is there a Jira issue for this finding?" (`get_finding_jira`)
- "Give me a security summary I can share with my team." (`get_security_summary`)

`prioritize_findings`, `list_overdue_findings`, `get_finding_jira` and `get_security_summary` arrive in version 0.2.0 of the server.

If you turn on writes (see [Read-only by default](#read-only-by-default)), you can also ask the assistant to import a scan file, change a finding's status, add a note or accept a risk.

## Install

You can install the server in four ways. The [defectdojo-mcp README](https://github.com/DefectDojo/defectdojo-mcp#readme) has the exact steps for each one.

- **Claude Desktop extension**: a one-click install. Download the `.mcpb` file from the repository's GitHub releases and open it in Claude Desktop. Available from version 0.2.0.
- **Claude Code plugin**: the repository is also a Claude Code plugin marketplace. Add it, then install the `defectdojo-community` plugin. Available from version 0.2.0.
- **uvx**: the server is on PyPI as `defectdojo-mcp-server`. Run it with `uvx defectdojo-mcp-server` from any MCP client that starts local servers.
- **Docker**: run the `ghcr.io/defectdojo/defectdojo-mcp` image.

However you install it, the server needs two settings:

| Setting | What it is |
| --- | --- |
| `DEFECTDOJO_URL` | The address of your DefectDojo instance, for example `https://defectdojo.example.com` |
| `DEFECTDOJO_API_KEY` | The API key of the DefectDojo user the server acts as. See [Security](#security) for which user to choose |

## Read-only by default

Out of the box, the server only reads from DefectDojo. Your assistant can look things up, but it cannot change anything.

To let the assistant make changes, set `DEFECTDOJO_ALLOW_WRITES=true`. This turns on:

- importing scan files;
- changing a finding's status;
- adding notes;
- accepting risks.

Leave writes off unless you need them.

## Security

An AI assistant acts on whatever it reads, so set up the server with care.

- **Use a dedicated API user.** Create a DefectDojo user just for the MCP server, and use that user's API key. The server can never see or change more than that user can, so give it access only to what you want the assistant to see. Don't use a superuser or staff account.
  - In Open Source, add the user to the Authorized Users list of only the Assets or Organizations it needs. See [Open-Source Permissions](/admin/user_management/os__authorized_users/).
  - In Pro, give the user the lowest role that covers what you ask the assistant to do. See [Permissions in DefectDojo](/admin/user_management/about_perms_and_roles/).
- **Scanner output is marked as untrusted.** Finding titles, descriptions and other text from scan reports can contain instructions written to trick an AI assistant (prompt injection). The server wraps this text in markers so the assistant can tell it apart from your own requests.
- **Limit which folders imports can read.** When writes are on, set `DEFECTDOJO_IMPORT_DIRS` to the folders that hold your scan files. File imports can then read only from those folders.

## DefectDojo Pro

DefectDojo Pro has its own [built-in MCP server](/metrics_reports/ai/mcp_server_pro/). It runs inside your Pro instance, so there is nothing to install. It uses each user's own permissions, and an administrator can turn on extra toolsets for reports, dashboards and the Asset Hierarchy.

Pro users can still use the open source server as well.
