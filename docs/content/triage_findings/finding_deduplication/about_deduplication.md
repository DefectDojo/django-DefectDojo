---
title: "About Deduplication"
description: "Deduplication fundamentals and key concepts"
weight: 1
aliases:
 - /en/working_with_findings/finding_deduplication/about_deduplication
 - /en/working_with_findings/finding_deduplication/delete_deduplicates
 - /en/working_with_findings/findings_workflows/manage_duplicate_findings
---

DefectDojo is designed to ingest bulk reports from tools, creating one or more Findings based on the content of the report. When using DefectDojo, you’ll most likely be ingesting reports from the same tool on a regular basis, which means that duplicate Findings are highly likely. 

This is where Deduplication comes in, a Smart feature which you can set up to automatically manage duplicate Findings.

For how the matching itself works, including which algorithms can match Findings reported by two different tools, see [How DefectDojo Deduplicates Findings Across Security Tools](/triage_findings/finding_deduplication/deduplication_across_tools/).

## How DefectDojo handles duplicates

1. First, you import **Test 1\.** Your report contains a vulnerability which is recorded as Finding A.
2. **Later, you import Test 2 which contains the same vulnerability. This will be recorded as Finding B, and Finding B will be marked as a duplicate of Finding A.**
3. Later still, you import **Test 3** which also contains that vulnerability. This will be recorded as Finding C, which will be marked as a duplicate of Finding A.

By creating and marking Duplicates in this way, DefectDojo ensures that all the work for the ‘original’ vulnerability is centralized on the original Finding page, without creating separate contexts, or giving your team the impression that there are multiple separate vulnerabilities which need to be addressed.

### Which Finding becomes the original

Deduplication always treats the **earliest-created** Finding in a duplicate chain as the canonical original, so a Finding from an earlier import is never demoted to a duplicate of a newer one: an original that is already established does not change hands.

Within a *single* report, the order the scanner happens to list its findings in does not decide the winner. Findings from one import are created in a stable, content-derived order, so a report that contains several findings colliding on the same deduplication key produces the **same original every time it is imported**. Re-scanning and re-importing the same results will not shuffle which Finding your team has been working on.

By default, these Tests would need to be nested under the same Asset for Deduplication to be applied. If you wish, you can further limit the Deduplication scope to a single Engagement.

DefectDojo Pro can also widen it. A [Dedupe Pool](/triage_findings/finding_deduplication/pro__dedupe_pools/) is a named group of Assets whose Findings deduplicate against each other, so the same vulnerability found in several Assets you deliberately model separately can still resolve to one original.

![Deduplication on Asset and engagement level](images/deduplication.png)

Duplicate Findings are set as Inactive by default. This does not mean the Duplicate Finding itself is Inactive. Rather, this is so that your team only has a single active Finding to work on and remediate, with the implication being that once the original Finding is Mitigated, the Duplicates will also be Mitigated.

In DefectDojo Pro this works differently for Duplicates in another Test or Asset. Once the original Finding is Mitigated, by a Reimport or by hand, each of its open Duplicates in another Test or Asset (in a [Dedupe Pool](/triage_findings/finding_deduplication/pro__dedupe_pools/), for example) is released and deduplicated afresh in its own scope: it becomes a Duplicate of another open Finding, or the new original, which is Active unless it is Risk Accepted, a False Positive or Out of Scope. That Finding still reports the vulnerability, so it stays open until it is Mitigated in its own right. A Duplicate that is already Mitigated stays as it is, and an original closed as False Positive or Out of Scope keeps its Duplicates. Duplicates in the original's own Test follow the Reimport that closed it: the ones the report still has are released, and the others stay with the closed original.

## Reimport Deduplication

Deduplication and Reimport are similar processes, but they use different algorithms to identify Finding matches.

* When you Reimport to a Test, the Reimport process looks at incoming Findings, **compares hash codes, and then discards any matches**. Those matches will never be created as Findings or Finding Duplicates.

However, any Findings that remain after Reimport Deduplication are still subject to Same-Tool Deduplication.  So if you use narrower a scope for Same-Tool Deduplication, you can end up with Duplicates within a Reimport pipeline.

This is also how a [Dedupe Pool](/triage_findings/finding_deduplication/pro__dedupe_pools/) reaches a reimport. The reimport itself only ever matches inside its own Test, but the Findings it creates go through Same-Tool and Cross-Tool Deduplication afterwards, and those are pool-scoped. Pooling an Asset therefore does affect its reimports, by way of what happens to the Findings they produce.

### Example

Here's a tool with a Reimport Deduplication algorithm which is different from the Same-Tool Deduplication algorithm.

| Deduplication Algorithm | Hash Code Fields |
| ----- | ---- |
| Reimport | Title, CWE, Severity, Description, Line Number |
| Same-Tool | Title, CWE, Severity, Description |

Let's say you had a Finding in DefectDojo with a given line number.  You re-scanned your environment and the line number of that vulnerability changed.  You reimport to the same Test.  Here's what will happen during reimport, and deduplication:

* During Reimport, the Finding will not be matched to any Findings that already exist, because the line number is different.  So a new Finding will be created in the Test.
* After Reimport is complete, the Same-Tool Deduplication algorithm will run.  Same-Tool Deduplication does not consider line number in this configuration, so the new Finding will be labelled as a duplicate.

Reimport can completely discard Findings before they are recorded, so Reimport Deduplication settings should be adjusted with caution.

## When are duplicates appropriate?

Duplicates are useful when you’re dealing with shared, but discrete Testing contexts. For example, if your Asset is uploading Test results for two different repositories, which need to be compared, it’s useful to know which vulnerabilities are shared across those repositories.

However, if DefectDojo is creating excess duplicates, this can also be a sign that you need to adjust your pipelines or import processes. 

## What do my duplicates indicate?

* **The same vulnerability, but found in a different context:** this is the appropriate way to use Duplicate Findings. If you have many components which are affected by the same vulnerability, you would likely want to know which components are affected to understand the scope of the problem.  
​
* **The same vulnerability, found in the same context**: better options exist for this case. If the Duplicate Finding does not give you any new context on the vulnerability, or if you find yourself frequently ignoring or deleting your duplicate Findings, this is a sign that your process can be improved. For example, Reimport allows you to effectively manage incoming reports from a CI/CD pipeline. Rather than create a completely new Finding object for each duplicate, Reimport will make a note of the incoming duplicate without creating the Duplicate Finding at all.

## Overview

DefectDojo Open Source supports four deduplication algorithms that can be selected per parser (test type):

- **Unique ID From Tool**: Uses the scanner-provided unique identifier.
- **Hash Code**: Uses a configured set of fields to compute a hash.
- **Unique ID From Tool or Hash Code**: Prefer the tool’s unique ID; fall back to hash when no matching unique ID is found.
- **Legacy**: Historical algorithm with multiple conditions. Matching Configuration offers it for same-tool and reimport matching; it is the fallback when a tool has no other configuration.

**DefectDojo Pro adds more.** [Dedupe Pools](/triage_findings/finding_deduplication/pro__dedupe_pools/) widen the scope of the existing algorithms to a chosen group of Assets, per matching kind, without changing how two Findings are compared. Three additional algorithms instead match across **all Assets** in the instance rather than within a single Asset or Engagement, or across the Asset's pool when it is in one for that matching kind: **Global Component** (by component name and version), **Global Vulnerability ID** (by CVE, GHSA, and similar) and **Global Locations** (by shared URLs or dependencies). All three are off by default and gated behind feature flags (**Settings > Feature Flags**). Pro also lets the Hash Code algorithm treat a Finding's vulnerability IDs and CWEs as **sets**, matching on the exact set, on any shared value (`_partial`), or on one being a subset of the other (`_subset`). See [Deduplication Tuning (Pro)](/triage_findings/finding_deduplication/pro__deduplication_tuning/) for the full list, the set-matching fields, and the rules governing them.

### An alternative to Deduplication: False Positive History

Instances that deliberately do **not** deduplicate can instead use [False Positive History](/triage_findings/finding_deduplication/false_positive_history/), which automatically marks an incoming Finding as a false positive when a matching Finding in the same Asset was already triaged that way. It is **mutually exclusive with Deduplication** (DefectDojo does not allow both to be enabled) and it is still marked experimental.

**In DefectDojo Pro, False Positive History uses the same scope as deduplication.** Three consequences follow, and the first two narrow replication for instances that use engagement-scoped deduplication:

* An Engagement that has deduplication scoped to itself is **excluded** from every other Engagement's false positive history in the same Asset.
* An import into such an Engagement reads **only that Engagement's** history.
* An Asset in a [Dedupe Pool](/triage_findings/finding_deduplication/pro__dedupe_pools/) replicates a false positive across the pool's Assets for same-tool matching, not only within itself.

Previously the search always covered the whole Asset regardless of engagement scoping.

## How endpoints are assessed per algorithm

Endpoints can influence deduplication in different ways depending on the algorithm and configuration.

### Unique ID From Tool

- Deduplication uses `unique_id_from_tool` (or `vuln_id_from_tool`).
- **Endpoints are ignored** for duplicate matching.
- A finding’s hash may still be calculated for other features, but it does not affect deduplication under this algorithm.

### Hash Code

- Deduplication uses a hash computed from fields specified by `HASHCODE_FIELDS_PER_SCANNER` for the given parser.
- The hash also includes fields from `HASH_CODE_FIELDS_ALWAYS` (see Service field section below).
- Endpoints can affect deduplication in two ways:
  - If the scanner’s hash fields include `endpoints`, they are part of the hash and must match accordingly.
- If the scanner’s hash fields do not include `endpoints`, optional endpoint-based matching can be enabled via `DEDUPE_ALGO_ENDPOINT_FIELDS` (OS setting). When configured:
    - Set it to an empty list `[]` to ignore endpoints entirely.
    - Set it to a list of endpoint attributes (e.g. `["host", "port"]`). If at least one endpoint pair between the two findings matches on all listed attributes, deduplication can occur.

### Unique ID From Tool or Hash Code
A finding is a duplicate with another if they have the same unique_id_from_tool OR the same hash_code.

The endpoints also have to match for the findings to be considered duplicates, see the Hash Code algorithm above.

### Legacy (Open Source only)

- Deduplication considers multiple attributes including endpoints.
- Behavior differs for static vs dynamic findings:
  - **Static findings**: The new finding must contain all endpoints of the original. Extra endpoints on the new finding are allowed.
  - **Dynamic findings**: Endpoints must strictly match (commonly by host and port); differing endpoints prevent deduplication.
- If there are no endpoints and both `file_path` and `line` are empty, deduplication typically does not occur.

## Background processing

- Dedupe is triggered on import/reimport and during certain updates run via Celery in the background.

### Import/reimport deduplication execution mode

For import and reimport you can control how deduplication post-processing is dispatched and whether the API response waits for it. Set it per user on the profile page (**Deduplication execution mode**), or override it per request with the `deduplication_execution_mode` field on the import/reimport endpoints (the request value takes precedence over the profile).

- `async` (default): deduplication and the rest of post-processing run in the background and the response returns immediately. Historical behavior; the response is produced before findings are deduplicated.
- `async_wait`: post-processing is still dispatched to the background, but the request waits for deduplication to finish before responding. The `scan_added` notification and the statistics in the response then reflect the deduplicated state (findings that turned out to be duplicates are no longer counted/listed as new). JIRA push, Asset grading and other non-deduplication tasks remain asynchronous and are not awaited. The wait is bounded by `DD_DEDUPLICATION_ASYNC_WAIT_TIMEOUT` (default `60` seconds); if no worker picks up the work in time, the request responds anyway rather than hanging.
- `sync`: import deduplication runs inline in the web request.

The import/reimport response includes a `deduplication_complete` boolean indicating whether deduplication had finished by the time the response was produced (`true` for `sync` and for a completed `async_wait`, `false` for `async`).

This is independent of the global `block_execution` profile flag, which forces **all** of a user's asynchronous tasks (notifications, JIRA push, Asset grading, deduplication, ...) to the foreground. When no execution mode is set, `block_execution=True` falls back to `sync`.

## Service field and its impact

- By default, `HASH_CODE_FIELDS_ALWAYS = ["service"]`, meaning the `service` associated with a finding is appended to the hash for all scanners.
- Practical implications:
  - Two otherwise identical findings with different `service` values will produce different hashes and will not deduplicate under Hash-based paths.
  - During import/reimport, the `Service` field entered in the UI can override the parser-provided service. Changing it can change the hash and therefore affect deduplication outcomes.
  - If you want service to have no impact on deduplication, configure `HASH_CODE_FIELDS_ALWAYS` accordingly (see the OS tuning page). Removing `service` from the always-included list will stop it from affecting hashes.

## Delete Deduplicate Findings

If you have an excessive amount of duplicate Findings which you want to delete, you can set **Delete Deduplicate Findings** as an option in the **System Settings**.

**Delete Deduplicate Findings**, combined with the **Maximum Duplicates** field allows DefectDojo to limit the amount of Duplicate Findings stored. When this field is enabled, DefectDojo will only keep a certain number of Duplicate Findings.

### Which duplicates will be deleted?

The original Finding will never be deleted automatically from DefectDojo, but once the threshold for Maximum Duplicates is crossed, DefectDojo will automatically delete the oldest Duplicate Finding.

For example, let’s say that you had your Maximum Duplicates field set to ‘1’.

1. First, you import **Test 1\.** Your report contains a vulnerability which is recorded as Finding A.
2. **Later, you import Test 2 contains the same vulnerability. This will be recorded as Finding B, and Finding B will be marked as a duplicate of Finding A.**
3. Later still, you import **Test 3** which also contains that vulnerability. This will be recorded as Finding C, which will be marked as a duplicate of Finding A. At this time, Finding B will be deleted from DefectDojo as the threshold for maximum duplicates has been crossed.

### When duplicates are deleted

Excess duplicates are deleted by a background task that runs every minute. Two kinds of duplicate wait for a later run:

- Duplicates in a Test that an import or reimport is working on right now. The import holds a database lock on its Test until it finishes, and the task skips that Test's duplicates while the lock is held. The next run after the import ends deletes them, so a Test that is reimported every few minutes is still cleaned up between reimports.
- A Finding saved in the last minute, so a request that is still writing it (for example a Finding created through the API) can finish first.
- A duplicate that another Finding still points at as its original, while another database transaction (an import, or an edit to that Finding) is writing the Finding that points at it, or holds the Finding it would be re-pointed to. Deleting the duplicate re-points that Finding, and waiting for the writer could deadlock with it, so the duplicate is left for a later run.

Every other excess duplicate is deleted on the next run, as before.

Self-hosted instances can tune this with three environment variables:

- `DD_DUPE_DELETE_GRACE_MINUTES` (default `1`) sets how long after its last save a duplicate waits. `0` turns the wait off.
- `DD_DUPE_DELETE_SKIP_TESTS_UNDER_IMPORT` (default `True`) turns the import lock on. Set it to `False` only if DefectDojo reaches PostgreSQL through a connection pooler in transaction mode (such as PgBouncer with `pool_mode = transaction`), where the lock cannot be held across an import. Without the lock, an import can fail if the task deletes Findings it is still writing.
- `DD_DUPE_DELETE_ABANDONED_IMPORT_LOCK_MINUTES` (default `30`) is a safety valve. If every connection holding a Test's import lock has been idle for this long, no import is running, so the task deletes that Test's duplicates anyway and logs a warning naming the database connections involved. `0` turns the valve off.

Only one run of the task deletes at a time. A run that starts while another is still deleting skips its turn. The marker that enforces this lives in the cache, so it covers every worker process only when `DD_CACHE_URL` points at a shared cache such as Redis or Valkey. Without `DD_CACHE_URL`, each worker process has its own in-memory cache, two processes can run the task at once, and each process logs a warning saying so the first time it runs the task.

### When an Asset is held

An Asset can be **held**: while it is, the task deletes none of that Asset's duplicates, and it goes on deleting every other Asset's as usual. A held Asset never uses up a run's deletions, so one held Asset does not slow down the clean-up of the others.

In DefectDojo Pro, Delete Duplicates holds an Asset by itself when it was about to delete more of that Asset's duplicates than the Asset's own imports created recently. Deleting duplicates is normally about as much as importing adds, so a run that would remove more usually means deduplication matched Findings that are not the same, and deleting them would lose real Findings. DefectDojo Pro also leaves out a duplicate whose identity no longer matches its original's: it shares neither the same-tool hash, the cross-tool hash, nor the tool's own ID. A duplicate found by the **Legacy** algorithm is never left out for that reason, because Legacy matches share no hash by design. When an Asset is held, DefectDojo Pro sends one notification that names the Asset and links to it.

A hold stays in place until a superuser clears it. It does not lift after a time, or when a cache is cleared or a server restarts. To clear it:

- In DefectDojo Pro, open the Asset: its page shows **Delete Duplicates Paused**, with a **Resume Delete Duplicates** button for superusers.
- Through the API, send `POST /api/v2/assets/{id}/clear_dupe_delete_hold/` (or `POST /api/v2/products/{id}/clear_dupe_delete_hold/`). The `dupe_delete_held_at` field on the Asset shows when it was held, and is empty when it is not.

Review the Asset's duplicates before you resume. Once the hold is cleared, the duplicates that were held are deleted by the next runs.

Turning **Delete Deduplicate Findings** on, or lowering **Maximum Duplicates**, can hold every Asset whose backlog of excess duplicates is larger than its recent imports: that backlog is deleted all at once, which is what a hold is there to catch. To find the held Assets, list them through the API with `GET /api/v2/assets/?dupe_delete_held=true` (or `GET /api/v2/products/?dupe_delete_held=true`), then resume each one once you have checked it.

### Applying this setting

Applying **Delete Deduplicate Findings** will begin a deletion process immediately. This setting can be applied on the **System Settings** page. See Enabling Deduplication for more information.

## Troubleshooting Deduplication

Sometimes, Deduplication does not work as expected.  Here are some examples of ways that Deduplication might not be working correctly, along with possible solutions.

| What you see | Most likely cause | What to tune |
| --- | --- | --- |
| Reimport closes an old Finding and creates a new one when only the line number changed | Reimport matching uses unstable fields (for example, line number) | <strong>Reimport Deduplication</strong> (prefer stable IDs or stable hash fields) |
| Multiple Findings are created in the same Test that you believe should be duplicates | Deduplication matching is not configured for that tool or scope | <strong>Same Tool Deduplication</strong> (and consider “Delete Deduplicate Findings” behavior) |
| Duplicates are created across different tools | Cross-tool matching is disabled or too strict | <strong>Cross Tool Deduplication (Pro only)</strong> (hash-based matching) |
| The same SCA dependency imported into multiple Assets creates separate Findings instead of duplicates | Deduplication is scoped per Asset by default | <strong>Global Component Deduplication (Pro only)</strong> ([enable for your SCA tools](/triage_findings/finding_deduplication/pro__global_component_deduplication/)), or, under the Locations data model, <strong>Global Locations Deduplication (Pro only)</strong> ([match on shared location](/triage_findings/finding_deduplication/pro__global_locations_deduplication/)) |
| The same URL / web Finding imported into multiple Assets creates separate Findings instead of duplicates | Deduplication is scoped per Asset by default, and Global Component matches only components | <strong>Global Locations Deduplication (Pro only)</strong> ([match DAST/URL Findings across Assets](/triage_findings/finding_deduplication/pro__global_locations_deduplication/)) |
| The same vulnerability in a handful of related Assets creates separate Findings, but you do not want instance-wide matching | Deduplication is scoped per Asset by default, and the global algorithms are all-or-nothing | <strong>Dedupe Pools (Pro only)</strong> ([group just those Assets](/triage_findings/finding_deduplication/pro__dedupe_pools/)) |
| Excess duplicates of the same Finding are being created, across Tests | Asset Hierarchy is not set up correctly | [Consider Reimport for continual testing](/triage_findings/finding_deduplication/avoid_excess_duplicates/) |

When automatic deduplication misses Findings that you believe belong together, you can link them by hand from the View Finding page. See Similar Findings for how to discover related Findings and mark them as duplicates manually ([Open Source](/triage_findings/finding_deduplication/os__similar_findings/) | [Pro](/triage_findings/finding_deduplication/pro__similar_findings/)).
