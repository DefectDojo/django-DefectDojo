---
title: "DefectDojo API v2"
description: "DefectDojo's API lets you automate tasks, e.g. uploading scan reports in CI/CD pipelines."
draft: false
weight: 2
aliases:
  - /en/api/api-v2-docs
---
DefectDojo\'s API is created using [Django Rest
Framework](http://www.django-rest-framework.org/). The documentation of
each endpoint is available within each DefectDojo installation at
[`/api/v2/oa3/swagger-ui`](https://demo.defectdojo.org/api/v2/oa3/swagger-ui/) and can be accessed from the **API v2 Docs**
link in the user menu. In DefectDojo Pro, the user menu opens from your username at the bottom of the sidebar; in the
Open Source UI, it is in the header.

> **Naming:** The UI labels these objects **Assets** and **Organizations**. The API v2 wire surface keeps the original names — an Asset is `product` and an Organization is `product_type`. Endpoint paths, field names and event names are unchanged.

![image](images/api_v2_1.png)

The documentation is generated using [drf-spectacular](https://drf-spectacular.readthedocs.io/) at [`/api/v2/oa3/swagger-ui/`](https://demo.defectdojo.org/api/v2/oa3/swagger-ui/), and is
interactive. On the top of API v2 docs is a link that generates an OpenAPI v3 spec.

To interact with the documentation, a valid Authorization header value
is needed. Open **API v2 Token** from the same menu (**API v2 Key** in the Open Source UI), or go to `/api/key-v2`,
to see your API Key (`Token <api_key>`), and copy the header value provided.
In DefectDojo Pro the page reads the key again whenever its browser tab comes back into view, so a key replaced in another tab or by an administrator shows up there with an **API Key Changed** notice, rather than a key that no longer works.

![image](images/api_v2_2.png)

Each section allows you to make calls to the API and view the Request
URL, Response Body, Response Code and Response Headers.

![image](images/api_v2_3.png)

If you're logged in to the Defect Dojo web UI, you do not need to provide the authorization token.

## Authentication

The API uses header authentication with API key. The format of the
header should be:

    Authorization: Token <api.key>

For example:

    Authorization: Token c8572a5adf107a693aa6c72584da31f4d1f1dcff

### Service user tokens

In DefectDojo Pro, a [service user](/admin/user_management/pro__service_users/) holds a token that starts with `ddsu_`. It is sent the same way, `Authorization: Token ddsu_<token>`, and can also be exchanged for a one-hour access token with the OAuth 2.0 client credentials grant at `POST /api/v2/oauth/token/`, sent as `Authorization: Bearer <access_token>`.

### Alternative authentication method

If you use [an alternative authentication method](/admin/sso/) for users, you may want to disable DefectDojo API tokens because it could bypass your authentication concept. \
Using of DefectDojo API tokens can be disabled by specifying the environment variable `DD_API_TOKENS_ENABLED` to `False`.
Or only `api/v2/api-token-auth/` endpoint can be disabled by setting `DD_API_TOKEN_AUTH_ENDPOINT_ENABLED` to `False`; the endpoint then answers `404`.
Both are kept in System Settings (`api_tokens_enabled` and `api_token_auth_endpoint_enabled` on `/api/v2/system_settings/`), which take the environment variables' values the first time they are read and then keep their own (see [Configuration](/get_started/open_source/configuration/#environment-settings-that-system-settings-can-override)).

With API tokens disabled, DefectDojo Pro hides the token controls: **API v2 Token** leaves the account menu (an old link to the page shows Not Found), **Force Token Reset** leaves each user's menu, **Reset API Tokens** leaves the Users list's bulk actions, the API Access walkthrough cannot be started, and the **MCP Service** page says that an AI provider cannot connect, because the MCP server signs in with an API token.
With only the `api/v2/api-token-auth/` endpoint disabled, the **API v2 Token** page leaves out the instructions for that endpoint and keeps everything else.

### Token management

DefectDojo provides API endpoints to revoke and set expiry on API tokens programmatically.

#### Revoking a token by key

When a token value is compromised, a superuser or Global Owner can revoke it directly by its key, without needing to know which user it belongs to:

```
POST /api/v2/api-tokens/revoke/
Authorization: Token <api_key>
Content-Type: application/json

{"key": "<token_to_revoke>"}
```

Returns 204 on success. The token is deleted, any per-user expiry override is cleared, and the owner is notified that their token was revoked. The owner will need to generate a new token from the **API v2 Token** page (`/api/key-v2`) or via `POST /api/v2/users/{id}/reset_api_token/` before they can authenticate again.

Returns 404 if no token matches the supplied key, 400 if `key` is missing, and 403 for non-superusers.

#### Token expiry

An optional expiry datetime can be set per user via the `user_contact_infos` endpoint (superuser only):

```
PATCH /api/v2/user_contact_infos/{id}/
Authorization: Token <api_key>
Content-Type: application/json

{"token_expiry": "2026-12-31T23:59:59Z"}
```

Once set, any request using that user's token after the expiry datetime will receive a `403 Forbidden` response with `{"detail": "API token has expired."}`. The user must generate a new token to regain access.

To clear a per-user expiry, set `token_expiry` to `null`. The token then falls back to the instance-wide default described below, so this makes a token permanent only when that default is `0`.

Setting this field is restricted to superusers. It is not editable from the user profile page, and an expired token is rejected rather than deleted, so raising the expiry restores access without forcing a rotation.

#### Default token lifetime

To enforce a maximum token lifetime across all users, set the environment variable:

```
DD_API_TOKEN_DEFAULT_EXPIRY_DAYS=90
```

When set to a value greater than `0`, every token expires that many days after it was created. This is measured from the token's own creation time and is evaluated when the token is used, so it applies to every token on the instance, including ones that already exist and ones obtained through `POST /api/v2/api-token-auth/` or the UI key page. The default is `0`, meaning tokens do not expire unless a per-user expiry is set.

The default is kept in System Settings (`api_token_default_expiry_days`), which takes the environment variable's value the first time it is read and then keeps its own (see [Configuration](/get_started/open_source/configuration/#environment-settings-that-system-settings-can-override)).

A per-user `token_expiry` takes precedence over this default, in either direction: it can pin a shorter life for one user, or grant a longer one.

Resetting or revoking a token clears the per-user override, because that value described the token being replaced. The instance default still applies to the new token, measured from its creation.

**Switching this setting on is retroactive.** Because expiry is evaluated when a token is used rather than recorded when it is issued, raising the value above `0` immediately invalidates every token on the instance that is already older than the window. That includes your own API token and any token driving a CI/CD pipeline.

Plan the change before making it: pick a window, ask token owners to rotate first, then enable the setting. If you do lock yourself out of the API, the UI is unaffected because it uses session authentication, and you can issue a new token from the **API v2 Token** page (`/api/key-v2`).

## Sample Code

Here are two simple Python examples against the `/findings` endpoint. Any user with an API token can run them: the response holds only the findings that user has permission to view.

The first lists findings and prints each one's id and title:

{{< highlight python >}}
import requests

url = 'https://defectdojo.example.com/api/v2/findings/'
headers = {
    'content-type': 'application/json',
    'Authorization': 'Token <Your API Token>',
}
r = requests.get(url, headers=headers, verify=True)  # set verify to False if the SSL certificate is self-signed
r.raise_for_status()

for finding in r.json()['results']:
    print(finding['id'], finding['title'])
{{< /highlight >}}

The output is one line per finding:

{{< highlight text >}}
101 Example SQL Injection
102 Example Cross-Site Scripting
{{< /highlight >}}

The second filters the list to active findings of High severity, using query parameters. Severity values are case-sensitive: use `Critical`, `High`, `Medium`, `Low` or `Info`.

{{< highlight python >}}
import requests

url = 'https://defectdojo.example.com/api/v2/findings/'
headers = {
    'content-type': 'application/json',
    'Authorization': 'Token <Your API Token>',
}
params = {'severity': 'High', 'active': 'true'}
r = requests.get(url, headers=headers, params=params, verify=True)  # set verify to False if the SSL certificate is self-signed
r.raise_for_status()

print(r.json())
{{< /highlight >}}

List endpoints are paginated. The response holds the total `count`, the URLs of the `next` and `previous` pages (`null` when there are none), and the current page of findings in `results`. `prefetch` stays empty unless you ask for related objects with the `prefetch` parameter. Each finding carries every field of the Finding model; the example below is trimmed to a few of them:

{{< highlight json >}}
{
    "count": 2,
    "next": null,
    "previous": null,
    "prefetch": {},
    "results": [
        {
            "id": 101,
            "title": "Example SQL Injection",
            "severity": "High",
            "active": true
        },
        {
            "id": 103,
            "title": "Example Server-Side Request Forgery",
            "severity": "High",
            "active": true
        }
    ]
}
{{< /highlight >}}

A page holds 25 results by default. Set `limit` to change the page size and `offset` to start further in, or follow the `next` URL until it is `null` to read every page.

See [Django Rest Framework\'s documentation on interacting with an
API](https://www.django-rest-framework.org/) for
additional examples and tips.

## Manually calling the API

Tools like Postman can be used for testing the API.

Example for importing a scan result:

-   Verb: POST
-   URI: <http://localhost:8080/api/v2/import-scan/>
-   Headers tab:

    add the authentication header
    :   -   Key: Authorization
        -   Value: Token c8572a5adf107a693aa6c72584da31f4d1f1dcff

-   Body tab

    -   select \"form-data\", click \"bulk edit\". Example for a ZAP scan:

<!-- -->

    engagement:3
    verified:true
    active:true
    lead:1
    tags:test
    scan_type:ZAP Scan
    minimum_severity:Info
    close_old_findings:false

-   Body tab

       -   Click \"Key-value\" edit
       -   Add a \"file\" parameter of type \"file\". This will trigger
            multi-part form data for sending the file content
       -   Browse for the file to upload

-   Click send

## Clients / API Wrappers

| Wrapper                      | Status                   | Notes |
| -----------------------------| ------------------------| ------------------------|
| [Specific python wrapper](https://github.com/DefectDojo/defectdojo_api)      | working (2021-01-21)    | API Wrapper including scripts for continous CI/CD uploading. Is lagging behind a bit on latest API features as we plan to revamp the API wrapper |
| [Openapi python wrapper](https://github.com/alles-klar/defectdojo-api-v2-client)       | | Proof of concept only where we found out the the OpenAPI spec is not perfect yet |
| [Java library](https://github.com/secureCodeBox/defectdojo-client-java)                 | working (2021-08-30)    | Created by the kind people of [SecureCodeBox](https://github.com/secureCodeBox/secureCodeBox) |
| [Image using the Java library](https://github.com/SDA-SE/defectdojo-client) | working (2021-08-30)    | |
| [.Net/C# library](https://www.nuget.org/packages/DefectDojo.Api/)              | working (2021-06-08)    | |
| [dd-import](https://github.com/MaibornWolff/dd-import)                    | working (2021-08-24)    | dd-import is not directly an API wrapper. It offers some convenience functions to make it easier to import findings and language data from CI/CD pipelines. |

Some of the api wrappers contain quite a bit of logic to ease scanning and importing in CI/CD environments. We are in the process of simplifying this by making the DefectDojo API smarter (so api wrappers / script can be dumber).

## API Notes

### Import / Reimport

**Reimport** is actually the easiest way to get started as it will create any entities on the fly if needed and it will automatically detect if it is a first time upload or a re-upload.

## Import
Importing via the API is performed via the [import-scan](https://demo.defectdojo.org/api/v2/doc/) endpoint.

As described in the [Asset Hierarchy](/asset_modelling/os_hierarchy/os__asset_hierarchy/), Test gets created inside an Engagement, inside an Asset, inside an Organization.

An import can be performed by specifying the names of these entities in the API request:


```JSON
{
    "minimum_severity": 'Info',
    "active": True,
    "verified": True,
    "scan_type": 'ZAP Scan',
    "test_title": 'Manual ZAP Scan by John',
    "product_type_name": 'Good Products',
    "product_name": 'My little product',
    "engagement_name": 'Important import',
    "auto_create_context": True,
}
```

When `auto_create_context` is `True`, the Asset, engagement, and environment will be created if needed. Make sure your user has sufficient [permissions](/admin/user_management/about_perms_and_roles/) to do this.

Import and reimport also accept the Asset and Organization names for these fields: `asset_name` for `product_name`, `organization_name` for `product_type_name`, and `close_old_findings_asset_scope` for `close_old_findings_product_scope`. `endpoint_meta_import` accepts `asset_name`. Send either spelling of a field. Sending both with different values returns 400. Responses keep the `product_*` field names.

A classic way of importing a scan is by specifying the ID of the engagement instead:

```JSON
{
    "minimum_severity": 'Info',
    "active": True,
    "verified": True,
    "scan_type": 'ZAP Scan',
    "test_title": 'Manual ZAP Scan by John',
    "engagement": 123,
}
```

## Reimport
ReImporting via the API is performed via the [reimport-scan](https://demo.defectdojo.org/api/v2/doc/) endpoint.

A reimport can be performed by specifying the names of these entities in the API request:


```JSON
{
    "minimum_severity": 'Info',
    "active": True,
    "verified": True,
    "scan_type": 'ZAP Scan',
    "test_title": 'Manual ZAP Scan by John',
    "product_type_name": 'Good Products',
    "product_name": 'My little product',
    "engagement_name": 'Important import',
    "auto_create_context": True,
    "do_not_reactivate": False,
}
```

When `auto_create_context` is `True`, the Organization, Asset and Engagement will be created if they do not already exist. Make sure your user has sufficient [permissions](/admin/user_management/about_perms_and_roles/) to create an Asset/Organization.

When `do_not_reactivate` is `True`, a reimport keeps a closed finding closed when it appears in the report again, instead of reactivating it, and adds a note to that finding saying it was not reactivated. New findings in the report are still created, and findings that are already open are processed as usual. A first import has no existing findings to reactivate, so the option only changes a reimport.

A reimport will automatically select the latest test inside the provided engagement that satisfies the provided `scan_type` and (optionally) provided `test_title`.

Some scan types carry reports from more than one tool, and DefectDojo names the test type after the tool the report declares: a GitLab SAST report from Semgrep becomes a `Semgrep Scan (GitLab SAST Report)` test, and SARIF and Generic Findings Import reports work the same way. For these scan types a reimport by `test_title` only selects a test of the report's tool. Reports from two tools can share a `test_title` in one engagement, and each reimports into its own test. A test whose type is the bare scan type names no tool, and takes a report from any tool.

If no existing Test is found, the reimport endpoint will use the import function to import the provided report into a new Test. This means a (CI/CD) script using the API doesn't need to know if a Test already exists, or if it is a first time upload for this Asset / Engagement.

A classic way of reimporting a scan is by specifying the ID of the test instead:

```JSON
{
    "minimum_severity": 'Info',
    "active": True,
    "verified": True,
    "scan_type": 'ZAP Scan',
    "test": 123,
}
```

## Finding the Findings an import touched (`test_import_id`)

A synchronous import or reimport response includes `test_import_id`: the ID of the Test Import record that request
created. That record lists every Finding the request created, closed, reactivated or left untouched, so a pipeline can
report on exactly what one scan changed:

```
POST /api/v2/reimport-scan/                  -> test_id, test_import_id, statistics, ...
GET  /api/v2/test_imports/{test_import_id}/  -> test_import_finding_action_set: [{"finding": 12, "action": "N"}, ...]
```

The `action` of each entry is `N` (created), `C` (closed), `R` (reactivated) or `U` (untouched).

`test_import_id` is `null` when import history tracking is turned off (`DD_TRACK_IMPORT_HISTORY=False`), because no
Test Import record is created. Reading the newest Test Import of the Test instead is not a safe substitute: when two
imports into the same Test run at the same time, the newest record can belong to the other one.

## Generating Reports

DefectDojo can generate a findings report through the API in **JSON**, **HTML**, **CSV**, or **Excel** format.

A report is generated with a `POST` request to a `generate_report/` action. The findings endpoint reports across your instance, and most other objects expose a per\-object action:

| Endpoint | Scope |
|---|---|
| `POST /api/v2/findings/generate_report/` | Every finding you have permission to view |
| `POST /api/v2/products/{id}/generate_report/` | One Asset |
| `POST /api/v2/engagements/{id}/generate_report/` | One engagement |
| `POST /api/v2/tests/{id}/generate_report/` | One test |
| `POST /api/v2/product_types/{id}/generate_report/` | One Organization |
| `POST /api/v2/endpoints/{id}/generate_report/` | One endpoint |

The Pro object aliases expose the same action: `/api/v2/assets/{id}/generate_report/` and `/api/v2/organizations/{id}/generate_report/`.

### Request options

All fields are optional — posting an empty body (`{}`) returns a JSON report.

| Field | Type | Default | Description |
|---|---|---|---|
| `report_type` | string | `JSON` | One of `JSON`, `HTML`, `CSV`, `Excel`. |
| `include_finding_notes` | boolean | `false` | Include each finding's notes. |
| `include_finding_images` | boolean | `false` | Include images attached to findings. |
| `include_executive_summary` | boolean | `false` | Include an executive summary section. |
| `include_table_of_contents` | boolean | `false` | Include a table of contents. |

An unsupported `report_type` (for example `PDF`) returns `400 Bad Request` with an error on the `report_type` field.

### Example

Generate a CSV report of all findings you can view, and save it to a file:

```bash
curl -X POST \
  -H "Authorization: Token <your-api-token>" \
  -H "Content-Type: application/json" \
  -d '{"report_type": "CSV"}' \
  https://<your-instance>/api/v2/findings/generate_report/ \
  -o findings.csv
```

### Response formats

| `report_type` | Content type | Response |
|---|---|---|
| `JSON` (default) | `application/json` | Report body in the response |
| `HTML` | `text/html` | Rendered report page |
| `CSV` | `text/csv` | File attachment |
| `Excel` | `application/vnd.openxmlformats-officedocument.spreadsheetml.sheet` | `.xlsx` file attachment |

CSV and Excel are returned as file attachments with a `Content-Disposition` header rather than as a JSON body. The filename is derived from the object the report was generated from — for example `product_1_findings.csv` or `test_42_findings.xlsx`. The `/findings/generate_report/` endpoint is not scoped to a single object, so its downloads are named `findings.csv` and `findings.xlsx`.

### Notes and limitations

* The `include_*` options affect the **JSON** and **HTML** reports only. The **CSV** and **Excel** exports always contain the finding rows.
* Report generation requires **view** permission on the objects involved, and a report only ever contains findings you are authorized to see.
* **Standard query\-parameter filters are not applied to this action.** Unlike `GET /api/v2/findings/`, the `generate_report/` action does not apply the finding filters, so a request such as `POST /api/v2/findings/generate_report/?severity=High` still reports on every finding you can view. To narrow a report, generate it from a specific Asset, engagement, or test instead.

## Asynchronous Deletion Behavior

Deletions in DefectDojo (via both the API and UI) are processed **asynchronously** by Celery background workers. When you delete an Engagement, Test, or other object, the API or UI returns a success response immediately, but the actual deletion runs in the background.

This means:
- Objects may still appear in queries for a period of time after deletion is confirmed.
- Cascade deletions (e.g., deleting an Engagement also deletes its Tests and Findings) are processed as a chain of background tasks. Child objects are removed in dependency order: Findings, then Tests, then Engagements.
- For large Engagements with many Findings, this process can take several minutes to complete.

There is no need to build custom scripts to delete objects in dependency order. A single `DELETE` request on an Engagement will cascade to all child objects automatically. Simply allow time for the background tasks to complete.

## API Pagination Limits

DefectDojo Pro enforces a maximum page size of **250** results per API request. Setting `limit` higher than 250 may result in HTTP 502 errors due to query timeouts.

Open Source DefectDojo instances may also experience timeouts with very large page sizes depending on dataset size and server resources.

For large result sets, use pagination with a page size of 50-250 and add short delays between paginated requests to avoid saturating the worker pool.

## Large-Scale Import Best Practices

When importing scan results at scale (e.g., SBOM pipelines with thousands of components), consider the following:

- **Use `background_import=true`** for large payloads. Synchronous imports tie up a uwsgi worker for the duration of the import, which can degrade performance for all users.
- **Target payload sizes under 1 MB per import** where possible. Split large SBOMs into smaller files per Asset or component group.
- **Add delays between consecutive API calls** to avoid worker pool exhaustion, which causes HTTP 502 errors.
- **Use Reimport** (`/api/v2/reimport-scan/`) for recurring scans to update existing findings rather than creating duplicates.

## Background import responses (API: `background_import`)

A background import returns as soon as the uploaded report has been parsed, before any
findings have been written. Its response therefore describes *scheduled* work, and it is
shaped differently from a synchronous one. This applies to `/api/v2/import-scan/` and
`/api/v2/reimport-scan/` whenever `background_import` is `true`, or whenever the
`api_async_import` system setting turns it on for every import.

A background response contains:

- `background_import` — `true`. This is the field to branch on.
- `status` — the lifecycle status of the test at the moment the response was produced:
  `Processing`, `Post Processing - Deduplication`,
  `Post Processing - False Positive History`, `Processed` or `Failed`.
- `findings_parsed` — how many findings were read out of the report. This is a parse
  count, not a created count: deduplication and the import options you supplied decide
  how many findings are actually written.
- `test_id` (and `engagement_id`, `product_id`, `product_type_id`) — the identifiers to
  poll.
- `message` — the same information as `status` and `findings_parsed`, in prose. Prefer
  the structured fields.

It does **not** contain `statistics`, `deduplication_complete` or `test_import_id`.
Those keys are absent rather than zero, because at that point no findings have been
created and reporting zeros would misdescribe the import. A client that reads
`response["statistics"]` unconditionally will fail on a background import — read
`background_import` first, or use `statistics` only on the synchronous path.

To follow a background import to completion, poll the test:

```
POST /api/v2/import-scan/        (background_import=true)  -> test_id, status, findings_parsed
GET  /api/v2/tests/{test_id}/                              -> status, processing
```

Repeat the `GET` until `status` is `Processed` (the import finished, and the test's
finding counts are now meaningful) or `Failed` (the import did not complete). While the
import is running, `processing` is `true` and `status` reports which phase it is in. Use
a few seconds between polls; a large report can spend minutes in post-processing.

A background import whose worker stops before it records a result (the worker was
restarted or ran out of memory, or the queued job was lost) does not stay `Processing`
forever. In DefectDojo Pro the test records when the import must have ended, and a
scheduled check marks it `Failed` once that time has passed, with an `error` that says to
submit the scan again. That time is 24 hours after the request while the job waits in the
queue (`DD_IMPORT_PROCESSING_QUEUE_ALLOWANCE_HOURS`), and the worker time limit
(`DD_CELERY_TASK_TIME_LIMIT`, 12 hours by default) plus 5 minutes once a worker starts it.
A client that sees `Failed` resubmits the scan. Administrators can also clear stuck
imports straight away; see [Diagnostics](/admin/diagnostics/pro__diagnostics/#stuck-imports).

A synchronous import (`background_import` omitted or `false`) is unchanged: it returns
once the findings have been written, includes `statistics`, and does not include `status`
or `findings_parsed`.

## Using the Scan Completion Date (API: `scan_date`) field

DefectDojo offers a plethora of supported scanner reports, but not all of them contain the
information most important to a user. The `scan_date` field is a flexible smart feature that
allows users to set the completion date of the a given scan report, and have it propagate
down to all the findings imported. This field is **not** mandatory, but the default value for
this field is the date of import (whenever the request is processed and a successful response is returned).

Here are the following use cases for using this field:

1. The report **does not** set the date, and `scan_date` is **not** set at import
    - Finding date will be the default value of `scan_date`
2. The report **sets** the date, and the `scan_date` is **not** set at import
    - Finding date will be whatever the report sets
3. The report **does not** set the date, and the `scan_date` is **set** at import
    - Finding date will be whatever the user set for `scan_date`
4. The report **sets** the date, and the `scan_date` is **set** at import
    - Finding date will be whatever the user set for `scan_date`
