---
title: "SonarQube API Import"
description: "Pull SonarQube issues into DefectDojo through a Tool Configuration. Deprecated since 3.2.0; use the SonarQube connector or a file import."
toc_hide: true
aliases:
  - "/en/connecting_your_tools/parsers/api/sonarqube/"
---
> **⚠️ Deprecated: to be removed in DefectDojo 3.6.0.**
>
> The **SonarQube API Import** pull parser, and the **Tool Configuration** setup described below, are deprecated as of **3.2.0** and will be **removed in 3.6.0 (December 2026)**. See the [3.2 upgrade notes](/releases/os_upgrading/3.2/).
>
> **Migrate to:** the [SonarQube connector](/connectors/toolreference/sonarqube/) (DefectDojo Pro), or import a SonarQube report as a [file](../../file/sonarqube) — file import is not affected by this deprecation.

All parsers that use API pull have common basic configuration steps, but with different values. Please, [read these steps](../) first.

## Tool Configuration

In `Tool Configuration`, select `Tool Type` "SonarQube" and `Authentication Type` "API Key".
The URL must be in the format of `https://<sonarqube_host>/api`
Paste your SonarQube API token in the "API Key" field.
By default, the tool will import vulnerability issues
and security hotspots only, but additional filters can be applied using the 
"Extras" field separated by commas (e.g. `BUG,VULNERABILITY,CODE_SMELL`). When using
SonarCloud, you must also specify the Organization ID in the "Extras" field (e.g. 
`OrgID=sonarcloud-organzation-ID`). When also specifying issue type filters, please 
separate the items in the "Extras" field by a vertical bar (e.g. 
`BUG,VULNERABILITY,CODE_SMELL|OrgID=sonarcloud-organzation-ID`)

## Asset-Level Configuration

In `Add API Scan Configuration`
-   `Service key 1` must
    be the SonarQube project key, which can be found by navigating to a specific project and
    selecting the value from the url
    `https://<sonarqube_host>/dashboard?id=key`.
    When you do not provide a SonarQube project key, DefectDojo will
    use the name of the Asset as the project key in SonarQube. If you would like to
    import findings from multiple projects, you can specify multiple keys as
    separated `API Scan Configuration` in the `Product` settings.
-   If using SonarCloud, the organization ID can be used from step 1, but it
    can be overridden by supplying a different organization ID in the `Service key 2` input field.

## Disabling Hotspot Imports

By default, the SonarQube API Import includes both security issues and security hotspots. To import only security issues and exclude hotspots, set the following environment variable on your DefectDojo instance:

```
DD_SONARQUBE_API_PARSER_HOTSPOTS=False
```

For on-premise installations using the dojo-compose-cli:

```bash
dojo-compose-cli environment add --key DD_SONARQUBE_API_PARSER_HOTSPOTS --value "False"
dojo-compose-cli app stop && dojo-compose-cli app start
```

You can instead turn off **SonarQube API hotspots** in System Settings, which needs no restart. The field takes the environment variable's value the first time it is read and then keeps its own (see [Configuration](/get_started/open_source/configuration/#environment-settings-that-system-settings-can-override)).

Note that this setting is instance-wide and affects all SonarQube API imports. There is currently no per-tool-configuration or per-import toggle for hotspots. If you need hotspots for some projects but not others, you will need to build a custom middleware to filter results before importing.

## Multiple SonarQube API Configurations

In the import or re-import dialog, you can select which `API Scan
Configuration` shall be used. If you do not choose
any, DefectDojo will use the `API Scan Configuration` of the Asset if there is
only one defined or the SonarQube `Tool Configuration` if there is only one.

## Multi-Branch Scanning

If using a version of SonarQube with multi-branch scanning, the branch to be scanned can
be supplied in the `branch_tag` field at import/re-import time. If the branch does not exist,
a notification will be generated in the alerts table, indicating that branch to be imported
does not exist. If a branch name is not supplied during import/re-import, the default branch
of the SonarQube project will be used.