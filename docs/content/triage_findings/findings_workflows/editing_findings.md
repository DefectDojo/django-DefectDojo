---
title: "Editing Findings"
description: "Change a Finding’s Status, or add more metadata as you resolve an issue"
weight: 2
aliases:
  - /en/working_with_findings/findings_workflows/editing_findings
---
If you want to add notes or update the language on a Finding to be more relevant to the current situation, you can do so through the Edit Finding form.

## Open the Edit Finding Form

You can update a Finding by opening the **⚙️ Gear** **Menu** in the top and clicking **Edit Finding.**

![image](images/Editing_Findings.png)

This will open the **Edit Finding** form, where you can edit the metadata, change the Finding’s Status and add additional information.

![image](images/Editing_Findings_2.png)

### Edit Finding Form: Fields

* **"Test" cannot be edited here:** Findings always have to be associated with a Test object. The **Test** field on this form is read-only, and the Engagement containing a Test can be moved to another Asset. In the DefectDojo Pro UI you can also move or copy a Finding to another Test — in the same Engagement, another Engagement, or another Asset — with **Move or Copy Finding** in its ⋮ menu; see [Move or Copy](/triage_findings/findings_workflows/pro__bulk_edit_findings/#move-or-copy). Changing `test` in an API update of a Finding has no effect; automations use `POST /api/v2/findings/{id}/move/` instead.  
​
* **Found By** is the scan tool which discovered this Finding. Note that you can add additional scan tools beyond the tool associated with the Test.  
​
* **Title** is created from the scan report, but you can edit this title to be more meaningful if you need to. Note that this may affect Deduplication, as Deduplication generally uses the titles of Findings to identify duplicates.  
​
* **Date** is meant to represent the date the Finding was uncovered by the scanner \- not necessarily the date the Finding was imported into DefectDojo. This date is pulled from the scan report, but you can update this date to be more accurate if you need to (for example, if working with historical data, or if using a scanning tool which does not log discovery dates).  
​
* **Description** is the description of a Finding provided by the scan tool. You can add or remove information from the Finding Description if you wish. Screenshots can be pasted or dropped straight into the Description and the other markdown fields (Mitigation, Impact, Steps to Reproduce, Severity Justification, References); see [The Markdown Editor](/navigation/pro__markdown_editor/).  
​
* **Severity** is calculated based on several factors. At a base level, this will be the Severity reported by a tool, but a Finding’s Severity can be affected by EPSS changes. You can also manually adjust the Finding’s Severity to an appropriate level.  
​
* **Tags** are generic text labels that you can use to organize your Findings via Filters \- or they can simply be used as shorthand to identify a specific Finding.  
​
* **Active / Verified** are the primary Finding statuses used by a tool. Active Findings are Findings that are currently active in your network and have been reported by a tool. Verified means that this Finding has been confirmed to exist by a team member.  
​
* **SAST / DAST** are labels used to organize your Findings into the context they were discovered in. Generally, this label is populated based on the scanning tool used, but you can adjust this to a more accurate level (for example, if the Finding was found by both a SAST and a DAST tool).  
​
* **Threat Intelligence** (a collapsed panel under **Optional Fields**) holds the EPSS Score and EPSS Percentile, a read-only **CISA KEV** status, the **Vendor Reported Exploited** and **Vendor Reported Ransomware** checkboxes, plus **Exploit Maturity** and **Reachability**. These are normally written by the [EPSS / KEV sync](/triage_findings/finding_scoring/epss_kev/) and the [Threat Intelligence](/asset_modelling/pro_hierarchy/threat_intelligence/) and [Reachability](/triage_findings/finding_scoring/reachability/) features, which run nightly, after each import, when a Finding is created or its vulnerability IDs change, and on demand from the Vulnerability Explorer.
  * **CISA KEV** shows whether the CISA KEV catalog lists the vulnerability, and when it was added. Only the KEV sync sets it, so it cannot be edited here. To record that a scanner, a colleague or your own analysis says a vulnerability is exploited, tick **Vendor Reported Exploited** or **Vendor Reported Ransomware** instead. Ticking records a claim with the source `manual`, which no scanner or enrichment overwrites, and unticking clears it. See [Findings](/asset_modelling/engagements_tests/pro__findings/#metadata).
  * The EPSS values, **Exploit Maturity** and **Reachability** can be set by hand, which matters when no scanner or feed supplies them, but treat a hand-entered value as provisional on any Finding that references a CVE: the next sync replaces the EPSS values and **Exploit Maturity** with the feed's values. A Finding without a CVE is never enriched, so it keeps whatever you enter. Hand-set values feed the priority and risk calculation exactly as synced values do: a manual **Exploit Maturity** of *Active in the wild* applies the actively-exploited floor, and a manual **Reachability** applies the reachable floor.
  * **Exploit Maturity** is a dropdown: *None*, *Proof-of-Concept*, *Weaponized*, or *Active in the wild*. Leaving it blank means "no value", which is distinct from *None*.
  * **Reachability** sets a manual reachability verdict when no scanner reports one. It is recorded as a *manual* verdict source rather than replacing the resolved value outright: a stronger scanner verdict still supersedes it in the **Resolved** value shown beneath the field, and a manual verdict is never removed by the reachability staleness sweep. Choose *No manual override* to clear it.
  * A Rules Engine rule that should react to an exploited flag a person set needs a condition on **Vendor Reported Exploited**, because **KEV: Known Exploited** only ever reflects the CISA catalog; the FedRAMP "route unrated findings for impact review" template keys on **Exploit Maturity**, which can now be either fed by the threat-intelligence feed or set by hand here.

### Editing the Mitigated Date and Mitigated By

By default, a Finding's **Mitigated Date** and **Mitigated By** values are **not editable**. These fields are hidden from both the Edit Finding form and the Close Finding dialog, and the Mitigated Date is always set automatically to the moment the Finding is closed. Attempting to set or backdate these values through the API is rejected for the same reason.

Editing can be turned on with the `DD_EDITABLE_MITIGATED_DATA` server setting. When it is enabled, the **Mitigated Date** and **Mitigated By** fields appear in the Edit Finding form and the Close Finding dialog, and can also be set through the API — but only for users with **superuser** status. In other words, editing requires *both* the setting to be enabled *and* the acting user to be a superuser.

* **Why it's off by default:** allowing a mitigation to be backdated can misrepresent SLA compliance — a Finding that was actually remediated *outside* its SLA window could be recorded as though it had been mitigated *within* SLA. Enabling the setting is forward-looking only; it does **not** change the Mitigated Date or age of any existing Findings.
* **Everything stays auditable:** every change to a Finding, including edits to the Mitigated Date and Mitigated By, is captured in the Finding's history log — who made the change, when, and the previous and new values.
* **Applying the setting:** `DD_EDITABLE_MITIGATED_DATA` is a server-level environment variable (see [Configuration](/get_started/open_source/configuration/)). Changing it requires a service restart to take effect. A superuser can instead set **Editable mitigated data** in System Settings, which needs no restart. The field takes the variable's value the first time it is read and then keeps its own (see [Configuration](/get_started/open_source/configuration/#environment-settings-that-system-settings-can-override)).
* **DefectDojo Cloud / Pro:** this setting cannot be changed from the UI. Contact DefectDojo Support to have it enabled for your instance.

## Change a Field in Place

In DefectDojo Pro, a few fields can be changed on the Finding page itself, without opening the Edit Finding form: the **Title** and **Tags** in the page header, and **Severity**, **Assignees**, **Planned Remediation Date** and **Description** wherever the page layout shows them (a field tile or a row of the details table).

* An editable value is highlighted when you hover over it. Click the value (or Tab to it and press **Enter**) to open a small editor under it, with the value already in it.
* **Enter**, or clicking anywhere else, keeps the change and closes the editor. **Esc** puts the value back. In the Description, **Enter** starts a new line, and **Ctrl+Enter** (**Cmd+Enter** on a Mac) keeps the change. A value that breaks a rule (such as an empty Title) keeps the editor open with the reason.
* A kept change is not saved yet: the field shows the new value marked **Unsaved**, and you can change several fields this way.
* A card at the bottom of the page names every changed field. **Save Changes** saves them all in one go, and **Discard** drops them. Leaving the page with unsaved changes asks first.
* A saved change updates the rest of the page with it, such as the SLA and Risk that follow from a new Severity.
* If someone else changed the Finding after you opened the page, nothing is overwritten. DefectDojo shows **Finding Changed**, naming who made the change and when, and offers **Reload** (load the current Finding and discard your changes) or **Keep Editing** (keep them to save later).
* A refused save (for example, a value the server rejects, or a permission removed while the page was open) shows one message with the reason and keeps your changes.

Status is never changed in place. Closing a Finding as Mitigated, False Positive or Out of Scope stays in **Close Finding**, which asks for a note, and the other status changes keep their own forms.

Only users who can edit the Finding can open a value. A field hidden by [Form Configuration](/navigation/pro__form_configuration/) cannot be edited in place either, and a field Form Configuration makes required keeps that rule. Inline editing is controlled by the **Inline Editing** feature flag.

In DefectDojo Pro, a Findings list can also be worked through one Finding at a time from the keyboard: see [Keyboard Triage](/triage_findings/findings_workflows/pro__keyboard_triage/).

## Bulk Edit Findings

Findings can be edited in bulk from a Finding List, which can be found either on the Findings page itself, or from within a Test. 

### Selecting Findings for Bulk Edit

When looking at a table with multiple Findings, such as the ‘Findings From \[tool]’ table on a Test Page or the All Findings list, you can use the checkboxes next to Findings to mark them for Bulk Edit. 

Selecting one or more Findings in this way will open the (hidden) Bulk Edit menu, which contains the following four options:

* **Bulk Update Actions**: apply metadata changes to the selected Findings.
* **Risk Acceptance Actions: create a Full Risk Acceptance to govern the selected Findings, or add the Findings to an existing Full Risk Acceptance**
* **Finding Group Actions: create a Finding Group made up of the selected Findings. Note that Finding Groups can only be created within an individual Test.**
* **Delete: delete the selected Findings. You will need to confirm this action in a new window.**

![image](images/Bulk_Editing_Findings.png)

### Bulk Update Actions

Through the Bulk Update Actions menu, you can apply the following changes to any Findings you have selected:

* Update the **Severity**
* Apply a new **Finding Status**
* Change the Discovery or Planned Remediation Date of the Findings
* Add a **Simple Risk Acceptance,** if the option is enabled at the Asset level
* Apply **Tags** or **Notes** to all of the selected Findings.

![image](images/Bulk_Editing_Findings_2.png)

### Risk Acceptance Actions

This page allows you to add a **Full Risk Acceptance** to the selected Findings. You can either create a new **Full Risk Acceptance** or add the Findings to one that already exists.

![image](images/Bulk_Editing_Findings_3.png)

### Who Is Offered the Risk Acceptance Actions

In DefectDojo Pro, accepting risk and removing a Risk Acceptance are permissions of their own, separate from editing a Finding. They sit in the **Risk Acceptance** row of the [role permission grid](/admin/user_management/pro__custom_rbac_roles/#choosing-permissions): **Add** to accept risk, **Edit** to remove a Finding from its Risk Acceptance. The built-in Writer, Maintainer and Owner roles hold both. Reader and API Importer hold neither. A user who can edit a Finding but lacks these permissions can still change everything else on it.

A permission counts when a role grants it on the Organization or Asset involved, or through a global role. The UI offers each action only to a user who holds the permission it needs:

* **Risk Acceptances page:** **New Risk Acceptance**, in the toolbar and in an empty list, needs **Risk Acceptance > Add** on at least one Organization or Asset. A user who can only view Risk Acceptances still sees the list, each Risk Acceptance and its history, and is offered nothing that changes them.
* **Finding ⋮ menu:** **Add Risk Acceptance** needs **Risk Acceptance > Add** on the Finding's Asset, and **Remove Risk Acceptance** needs **Risk Acceptance > Edit** on it. On a Risk Accepted Finding, **Close Finding** also needs **Risk Acceptance > Edit**, because closing the Finding removes it from its Risk Acceptance.
* **Risk Acceptance button** on a Findings list: it needs **Risk Acceptance > Add** on every selected Finding's Asset. When that permission is what is missing, the message beside the button says so.
* **Bulk Edit:** in **Simple Risk Acceptance Status**, **Accept Risk** needs **Risk Acceptance > Add** and **Unaccept Risk** needs **Risk Acceptance > Edit**, each on at least one Organization or Asset. With neither, the field is not shown.

The bulk update checks every selected Finding again when it runs. A Finding you may edit, but whose Asset does not give you the permission the chosen status needs, keeps its risk acceptance status. The rest of the update still applies to it, and a warning says how many Findings were skipped.

### Finding Group Actions

This page allows you to create a new Finding Group from the Selected Findings, or add them to an existing Finding Group.

However, Finding Groups can only be created within an individual **Test** \- Findings from different Tests, Engagements or Assets cannot be added to the same Finding Group.

![image](images/Bulk_Editing_Findings_4.png)

### Bulk Delete Findings

You can also Delete selected Findings by clicking on the red **Delete** button. A popup window will appear asking you to confirm this decision.

![image](images/Bulk_Editing_Findings_5.png)