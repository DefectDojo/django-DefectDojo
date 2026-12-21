---
title: "Troubleshooting Jira errors (Legacy)"
description: "Fixing issues with a Jira integration"
weight: 2
aliases:
  - /issue_tracking/jira/troubleshooting_jira/
  - /en/share_your_findings/troubleshooting_jira/
---

Here are some common issues with the Jira integration, and ways to address them.

## I can't find any Jira settings in DefectDojo

If there is no Jira menu in the sidebar, no Jira section on the Asset / Engagement forms, and no **Push to Jira** option on Findings, the Jira integration is most likely still disabled in System Settings.  DefectDojo hides every Jira control until it is turned on.

Check **Enable Jira Integration** on the System Settings page:

* Open Source: ⚙️ **Configuration \> System Settings**, then check **Enable JIRA integration**.  If you also check **Enable Jira Web Hook**, a **Jira webhook secret** is required (unless **Disable Jira Web Hook Secret** is checked), so click the 🔄 icon to generate one.  See the [Jira Integration Guide](/connectors/os_jira/os__jira_guide/#step-1-enable-the-jira-integration-in-system-settings).
* Pro: **Settings > System > System Settings**, then check **Enable Jira Integration** under **Jira Integration Settings**.  See the [Jira Integration Guide](/connectors/downstream/pro__jira_guide/#step-1-enable-the-jira-integration-in-system-settings).

If the setting is already enabled and you still can't see the Jira menu, your user may be missing the **View Jira Instance** Configuration Permission, which is also required for the menu to appear.  It can be assigned directly on the User page or through a User Group.  See [About Permissions and Roles](/admin/user_management/about_perms_and_roles/#configuration-permissions).

## DefectDojo cannot reach Jira (or other outbound services) at all

If DefectDojo's Jira integration fails with connection errors that look like "connection refused", "no route to host", or generic TLS handshake failures — and the credentials themselves are valid — your DefectDojo instance may be behind a firewall that requires outbound traffic to go through a forward HTTPS proxy.

For on-prem Pro deployments, set the `HTTPS_PROXY` / `HTTP_PROXY` / `NO_PROXY` environment variables on the deployment.  `dojo-compose-cli` propagates these to the `uwsgi`, `celeryworker`, and Connector containers automatically.  See [Running DefectDojo Behind a Forward HTTPS Proxy](/get_started/pro/onprem/forward_proxy/) for the full configuration walkthrough.

> Note: setting `HTTPS_PROXY` configures **outbound** traffic from DefectDojo only.  It does not affect Jira's ability to deliver **inbound** webhooks to DefectDojo — see [Changes made to Jira issues are not updating Findings in DefectDojo](#changes-made-to-jira-issues-are-not-updating-findings-in-defectdojo) below for that case.

## Unable to setup Jira configuration in DefectDojo due to 404, 401 or 403 errors
Jira Cloud:
- Consult the Jira Cloud REST API documentation on authentication: https://developer.atlassian.com/cloud/jira/software/basic-auth-for-rest-apis/
- Verify on the command line that the provided credentials can access the necessary issues in Jira:

```
curl -D- \
   -u <emailaddress>:<personal_access_token> \
   -X GET \
   -H "Content-Type: application/json" \
   https://<COMPANY>.atlassian.net/rest/api/latest/issue/<JIRA_ISSUE_KEY>/transitions?expand=transitions.fields
```

For example:
```
curl -D- \
   -u defectdojo@example.com:ATATT1234567890abcdefghijklmnopqrstuvwxyz \
   -X GET \
   -H "Content-Type: application/json" \
   https://defectdojo.atlassian.net/rest/api/latest/issue/VULNERABILITY-1/transitions?expand=transitions.fields
```

Jira Data Center or Server:
- Consult the Jira Data Center REST API documentation on authentication:
    - https://developer.atlassian.com/server/jira/platform/basic-authentication/ (username + password)
    - https://confluence.atlassian.com/enterprise/using-personal-access-tokens-1026032365.html (personal access token)
- Verify on the command line that the provided credentials can access the necessary issues in Jira:

```
curl -u username:password -X GET -H "Content-Type: application/json" https://<COMPANY>.atlassian.net/rest/api/latest/issue/<JIRA_ISSUE_KEY>/transitions?expand=transitions.fields
```

For example:
```
curl -u defectdojo@example.com:123456 -X GET -H "Content-Type: application/json" https://defectdojo.atlassian.net/rest/api/latest/issue/VULNERABILITY-1/transitions?expand=transitions.fields
```

When using personal access tokens:
```
curl -H "Authorization: Bearer <personal_access_token>" https://<COMPANY>.atlassian.net/rest/api/latest/issue/<JIRA_ISSUE_KEY>/transitions?expand=transitions.fields
```

For example:
```
curl -H "Authorization: Bearer ATATT1234567890abcdefghijklmnopqrstuvwxyz" https://<COMPANY>.atlassian.net/rest/api/latest/issue/<JIRA_ISSUE_KEY>/transitions?expand=transitions.fields
```

## Jira Service Accounts Are Not Supported

Jira Cloud Service Accounts (created via Atlassian's admin console) use a different API host than standard user accounts and are **not currently supported** by DefectDojo's Jira integration. Attempting to use a Service Account API token or OAuth 2.0 credentials from a Service Account will result in HTTP 403 errors.

To set up the Jira integration, create a standard Jira user account (with a valid email address) and generate an API token from that account. If you want to clearly identify issues created by DefectDojo, create a dedicated user named something like "DefectDojo" and use its API token for the integration.

## I can't find an Epic Name ID for my Space
Certain Spaces in Jira, such as Team-Managed Spaces, do not use Epics and therefore will not have an Epic Name ID.  In this case, set Epic Name ID to 0 in DefectDojo.

## Findings that I 'Push To Jira' do not appear in Jira
Using the 'Push To Jira' workflow triggers an asynchronous process, however an Issue should be created in Jira fairly quickly after 'Push To Jira' is triggered.

* Check your DefectDojo notifications to see if the process was successful.  If the push failed, you will get an error response from Jira in your notifications.

Common reasons issues are not created:
* The Default Issue Type you have selected is not usable with the Jira Space
* Issues in the Space have required attributes that prevent them from being created via DefectDojo (which can be handled via Custom Fields in Jira)


## Error: Product Misconfigured or no permissions in Jira?

This error message can appear when attempting to add a created Jira configuration to an Asset.  DefectDojo will attempt to validate a connection to Jira, and if that connection fails, it will raise this error message.

* Check to see if your Jira credentials are allowed to create issues in the given Jira Space you have selected.
* The "Project Key" field needs to be a valid Jira Space. Jira issues can use many different Keys within a single Space; the easiest way to confirm your Project Key is to look at the URL for that particular Jira Space: generally this will look like `https://xyz.atlassian.net/jira/core/projects/JTV/board`.  In this case `JTV` is the Space Key.

## Changes made to Jira issues are not updating Findings in DefectDojo

* Start by confirming that the DefectDojo webhook receiver is configured correctly and can successfully receive updates.

* Ensure the SSL certificate used by Defect Dojo is trusted by JIRA. For JIRA Cloud you must use [a valid SSL/TLS certificate, signed by a globally trusted certificate authority](https://developer.atlassian.com/cloud/jira/platform/deprecation-notice-registering-webhooks-with-non-secure-urls/)

* If you're trying to push status changes, confirm that Jira transition mappings are set up correctly (Reopen / Close Transition IDs).

* [Test](https://support.atlassian.com/jira/kb/testing-webhooks-in-jira-cloud/) your JIRA webhook using a public endpoint such as Pipedream or Beeceptor:

* Confirm the Finding is actually linked to the Jira issue. If the issue isn't linked to a DefectDojo Finding, the webhook request is still accepted (HTTP `200`) but no Finding is updated.

* Remember that the endpoint **always returns HTTP `200`**, whether or not an update was applied. A `200` on the sender side (a system webhook or a Jira Automation rule) does not confirm the change reached a Finding — check the response body and the DefectDojo logs to see the actual outcome.

* If you're using **Jira Automation** (*Send web request*) instead of a system webhook, check the following:
    * The request **Body** is set to **Custom data** and includes a top-level `webhookEvent` of either `"jira:issue_updated"` or `"comment_created"`. The **Empty** and **Jira issue data** body options omit this field, and DefectDojo ignores any request whose `webhookEvent` it doesn't recognize.
    * `Content-Type: application/json` is set on the request — DefectDojo rejects any other content type.
    * For issue updates, `issue.id` is the **numeric** Jira issue ID (`{{issue.id}}`), not the issue key, and the `resolution` and `updated` fields are both present (`resolution` may be `null`). Missing `resolution`/`updated` causes the request to be silently skipped.
    * For comments, the `comment.self` URL contains the numeric `{{issue.id}}` in its `.../issue/<id>/comment/...` segment, and both `body` and `updateAuthor` are present.
    * If comments aren't appearing, check **loop prevention**: DefectDojo skips a comment when its author matches the Jira account DefectDojo uses to post comments. Run the Automation rule as a different Jira user if you want those comments ingested.
    * Use Automation's payload preview to confirm the smart values resolve as expected — their names can vary between Jira instances.

## Two-way sync: changes from Jira are not reaching Findings

This section is about [two-way sync](/connectors/toolreference/jira/#two-way-sync) for the Jira Downstream Connector, where Jira posts to a Triage Engine [webhook receiver](/automation/triage_engine/webhook_receivers/). The receiver keeps a **receipt** for every delivery it gets, so start from its **Receipts** tab (**Triage Engine > Webhook Receivers**, then the receiver).

**There is no receipt at all.** The delivery never reached the receiver:

* Check that the receiver is enabled, and that the **Inbound Webhooks** feature flag and the Triage Engine are on. While either is off, DefectDojo refuses every delivery with `503` and records nothing.
* Compare the URL in Jira's webhook with the one on the receiver's **Setup** tab, character for character. A URL with a wrong or old token (for example after **Rotate Token**) is answered `404`, exactly like a URL that does not exist, and nothing is recorded. With the webhook gateway in front, that `404` comes from the gateway.
* Jira Cloud only delivers to a URL with a certificate from a globally trusted authority.
* A sender that exceeds the rate limit on receiver URLs is answered `429` and retries later.

**The receipt is Rejected.** The reason says why:

* **Authentication Failed**: the signature did not match. The secret in Jira's webhook must be the secret saved on the receiver. A Jira Data Center version that offers no webhook secret cannot sign: switch the receiver to **URL Token Only**.
* **Body Too Large**: raise `DD_RULES_V2_WEBHOOK_MAX_BODY_BYTES` for the whole deployment (see [Configuration](/automation/triage_engine/configuration/#dd_rules_v2_webhook_max_body_bytes)).
* **Unsupported Content Type** or **Invalid JSON**: the sender must post JSON with `Content-Type: application/json`, which Jira's own webhooks do.

**The receipt says No Listeners.** No enabled rule listens to the receiver. Open its **Rules** tab and enable the rule. If the rule was detached, it is an ordinary rule now: enable it in the rule editor, or choose **Regenerate** on the receiver.

**The receipt says Dispatch Failed.** DefectDojo recorded the delivery but its task queue refused it, usually during a broker outage. DefectDojo tries again every 15 minutes, a limited number of times, and the sender is told to retry. **Replay** on the receipt sends it into the rules again.

**The receipt says Dispatched, but the Finding did not change.** Open the rule's run in **Runs** and look at its trace:

* **Find Findings by a Value** sent the item to **not found**. `no_match` means the issue is not linked to a Finding through this receiver's connection. `other_jira_site` means the issue is linked through the classic Jira integration, but no classic Jira instance's URL matches the Jira site the event came from: set the instance's URL to the site's base URL.
* The Finding is one the receiver's owner cannot edit. Changes are made as the owner.
* The issue's status category is in neither **Closing Status Categories** nor **Reopening Status Categories** on the connector's status mapping, or a grouped Finding would have to reopen while **Also Reopen Finding Groups** is off.
* The event is older than one already applied to the issue, so it was ignored.
* For comments: **Add Jira Comments as Notes** is off, the comment is one DefectDojo posted itself, or its author is in **Also Ignore Comments From**.

**Checking the webhook gateway.** Where the gateway is deployed, the top of the receivers list shows its state:

* **Unreachable**: DefectDojo cannot reach the gateway. Check that the `webhook-gateway` container is running and healthy.
* **Not Started**: the gateway's database schema is missing, because DefectDojo's database user may not create it. A database administrator has to create it; the statements are in [Configuration](/automation/triage_engine/configuration/#database-role-and-schema).
* **Turned Off**: the **Inbound Webhooks** feature flag is off.

A receiver listed as not registered with the gateway yet can be registered from its **Gateway** tab with **Sync Now**, or for every receiver at once with `manage.py reconcile_webhook_gateway`. DefectDojo also does this every ten minutes and whenever a worker starts.

The receiver's **Gateway** tab shows every delivery the gateway captured for it and where each one is in its retries. A delivery DefectDojo could not take is retried for about four and a half hours, then listed under **Dead Letters**. DefectDojo replays dead letters by itself once it or the gateway recovers, and **Replay** sends one again by hand. Deliveries that arrived while the receiver was off are never delivered on their own: replay them from this tab once it is on again.

If every delivery keeps failing and DefectDojo's log says a gateway delivery "carried a signature that does not verify", DefectDojo and the gateway are running with different secrets, usually after `DD_SECRET_KEY` changed and only one side restarted. Restart DefectDojo, its workers and the gateway together (see [Changing the secret key or the gateway secrets](/automation/triage_engine/configuration/#changing-the-secret-key-or-the-gateway-secrets)). The deliveries are retried meanwhile, so nothing is lost if this is fixed within the retry window.

**Notes are not reaching Jira.** Check that **Push Notes as Comments** is on for the issue tracker mapping, that the note is not private, and that the Finding already has a Jira issue. A mapping that cannot post records an integration error saying why, for example a `403` from Jira naming a missing scope, or a go-integrators version that cannot post comments yet.

## Jira Epics aren't being created

`"Field 'customfield_xyz' cannot be set. It is not on the appropriate screen, or unknown."`

DefectDojo's Jira integration needs a customfield value for 'Epic Name'.  However, your Project settings might not actually use 'Epic Name' as a field when creating Epics.  Atlassian made a change in [August 2023](https://community.atlassian.com/t5/Jira-articles/Upcoming-changes-to-epic-fields-in-company-managed-projects/ba-p/1997562) which combined the 'Epic Name' and 'Epic Summary' fields.

Newer Jira Spaces might not use this field when creating Epics by default, which results in this error message.

To correct this issue, you can add the 'Epic Name' field to your Project's issue creation screen:

1. Attempt to create an Epic in Jira manually (through Jira UI).
2. Open the "..." menu
3. Click 'Find Your Field'
4. Type in 'Epic Name'
5. Add Epic Name as a field to this particular screen by following Jira's instructions.

![image](images/epic_name_error.png)

## Configuring JIRA Connection Retries and Timeouts

DefectDojo's JIRA integration includes configurable retry and timeout settings to handle rate limiting and connection issues. These settings are important for maintaining system responsiveness, especially when using Celery workers.

### Available Configuration Variables

The following environment variables control JIRA connection behavior:

- **`DD_JIRA_MAX_RETRIES`** (default: `3`): Maximum number of retry attempts for recoverable errors. The integration will automatically retry on HTTP 429 (Too Many Requests), HTTP 503 (Service Unavailable), and connection errors. See the [JIRA rate limiting documentation](https://developer.atlassian.com/cloud/jira/platform/rate-limiting/) for more information.

- **`DD_JIRA_CONNECT_TIMEOUT`** (default: `10` seconds): Connection timeout for establishing a connection to the JIRA server.

- **`DD_JIRA_READ_TIMEOUT`** (default: `30` seconds): Read timeout for waiting for a response from the JIRA server after the connection is established.

These values, along with `DD_JIRA_SSL_VERIFY`, `DD_JIRA_DESCRIPTION_MAX_LENGTH` and `DD_JIRA_EXTRA_ISSUE_TYPES`, are kept in System Settings. Each field takes the environment variable's value the first time it is read, and from then on only the saved value is used (see [Configuration](/get_started/open_source/configuration/#environment-settings-that-system-settings-can-override)).

**Note on Rate Limiting**: The jira library has a built-in maximum wait time of 60 seconds for rate limiting retries. If JIRA's `Retry-After` header indicates a wait time longer than 60 seconds, the request will fail and not be retried. This is a limitation of the jira library version currently in use.

### Why Conservative Values Matter

**Important**: It is recommended to use conservative (lower) values for these settings. Here's why:

1. **Celery Task Blocking**: JIRA operations in DefectDojo run as asynchronous Celery tasks. When a task is waiting for a retry delay, it blocks that Celery worker from processing other tasks.

2. **Worker Pool Exhaustion**: If multiple JIRA operations are retrying with long delays, you can quickly exhaust your Celery worker pool, causing other tasks (not just JIRA-related) to queue up and wait.

3. **System Responsiveness**: Long retry delays can make the system appear unresponsive, especially during JIRA outages or rate limiting events.

JIRA Rate limiting is new, so please let us know on Slack or GitHub what works best for you.

## Jira and DefectDojo are out of sync

Sometimes Jira is down, or DefectDojo is down, or there was bug in a webhook. In this case, Jira can become out of sync with DefectDojo. If this is the case for lots of issues, manual reconciliation might not be feasible. For this scenario there is the management command 'jira_status_reconciliation'.

As this command requires access to the backend, it is not available to Cloud users of DefectDojo Pro; instead, please contact our Support team for assistance with this issue.

{{< highlight bash >}}
usage: manage.py jira_status_reconciliation [-h] [--mode MODE] [--product PRODUCT] [--engagement ENGAGEMENT] [--dryrun] [--version] [-v {0,1,2,3}]

Reconcile finding status with JIRA issue status, stdout will contain semicolon separated CSV results.
Risk Accepted findings are skipped. Findings created before 1.14.0 are skipped.

optional arguments:
  -h, --help            show this help message and exit
  --mode MODE           - reconcile: (default)reconcile any differences in status between Defect Dojo and JIRA, will look at the latest status change
                        timestamp in both systems to determine which one is the correct status
                        - push_status_to_jira: update JIRA status for all JIRA issues
                        connected to a Defect Dojo finding (will not push summary/description, only status)
                        - import_status_from_jira: update Defect Dojo
                        finding status from JIRA
  --product PRODUCT     Only process findings in this product (name)
  --engagement ENGAGEMENT
                        Only process findings in this product (name)
  --dryrun              Only print actions to be performed, but make no modifications.
  -v {0,1,2,3}, --verbosity {0,1,2,3}
                        Verbosity level; 0=minimal output, 1=normal output, 2=verbose output, 3=very verbose output
{{< /highlight >}}

This can be executed from the uwsgi docker container using:

{{< highlight bash >}}
$ docker compose exec uwsgi /bin/bash -c 'python manage.py jira_status_reconciliation'
{{< /highlight >}}

DEBUG output can be obtains via `-v 3`, but only after increasing the logging to DEBUG level in your settings.dist.py or local_settings.py file

{{< highlight bash >}}
$ docker compose exec uwsgi /bin/bash -c 'python manage.py jira_status_reconciliation -v 3'
{{< /highlight >}}

At the end of the command a semicolon separated CSV summary will be printed. This can be captured by redirecting stdout to a file:

{{< highlight bash >}}
$ docker compose exec uwsgi /bin/bash -c 'python manage.py jira_status_reconciliation > jira_reconciliation.csv'
{{< /highlight >}}
