---
title: "Managing Records"
description: "Direct the flow of data from your tool into DefectDojo"
aliases:
  - /import_data/pro/connectors/manage_records/
  - /en/connecting_your_tools/connectors/manage_records
---
<span style="background-color:rgba(242, 86, 29, 0.3)">Note: Upstream Connectors are a DefectDojo Pro-only feature.</span>

Once you have run your first Discover operation, you should see a list of Mapped or Unmapped records on the **Manage Records and Operations** page.

Each configured Connector's tile on the **Upstream Connectors** page shows how many of its records still need to be mapped. If any records need attention, the count is highlighted and a **Manage Records \& Operations** button appears directly on the tile. The page is always reachable from the tile's **Manage Configuration > Manage Records \& Operations** menu as well.

## What's a Record?

A Record is a connection between a DefectDojo **Asset** and a **Vendor\-Equivalent\-Product**. You can use your Records list to control the flow of data between your tool and DefectDojo.

Records are created and updated during the **[Discover](../manage_operations/#discover-operations)** operation, which DefectDojo runs daily to look for new Vendor\-Equivalent Products.

![image](images/manage_records.png)

Records have various attributes, including:

* The **State** of the Record
* The **Asset** the Record imports data to
* When the Record was **First and Last Discovered** (by the **Discover** process)
* When the Record mapping was **Finalized** by a user
* A link to the DefectDojo **Asset**

## How Records are Mapped

Each Record needs to have a Mapping assigned. The Mapping tells DefectDojo where to store the scan data from the tool. A Mapped Record assigns the Vendor-Equivalent Product to a DefectDojo Asset, and tells the Connector to start importing scan data to that location (as Engagements and Tests).

You can assign Mappings yourself, or you can have DefectDojo assign them automatically. 

### Auto-Mapping

If you have **Auto-Mapping** enabled, new Records will be Mapped to Assets automatically. Each time DefectDojo **Discovers** a new Record, a matching DefectDojo Asset will be automatically created for each Record**.** That Record will be stored under **Mapped Records** to indicate that it is ready to import data to DefectDojo.

If you don't have Auto-Mapping enabled, you can make your own decisions about where you want data to flow. Each time the Connector finds a new Vendor-Equivalent Product (via **Discover**), it will add a new Record to your **Unmapped Records** list, and you can then manually assign that Record to a new or existing Asset in DefectDojo.

#### How Auto-Mapping chooses the Asset

Auto-Mapping resolves each Record in a fixed order, and stops at the first answer:

1. **The tool's own identifier.** Every Record stores the identifier the tool uses for the
Vendor-Equivalent Product. Once a Connector has mapped that identifier once, it recognises it
on every later Discover — so renaming the project in the tool, or in DefectDojo, no longer
loses the Mapping or creates a duplicate Asset.
2. **The container image repository.** If the Record describes a container image repository,
it maps to the Asset that repository already resolves to, whichever Connector (or person)
recorded it first. Two tools reporting the same repository under different names therefore
share one Asset. See
[Container image repositories](/asset_modelling/engagements_tests/pro__assets/#container-image-repositories-the-oci-namespace).
3. **The name.** If the Connector has not seen the identifier before, it looks for an Asset
whose name matches. When one is found, the Record is mapped to it and the identifier is
recorded, so step 1 answers from then on.
4. **A new Asset.** If nothing matches, DefectDojo creates one.

Steps 2 to 4 record the tool's identifier, and steps 3 and 4 also record the repository, so
step 1 (and, for other tools, step 2) answers from then on. A Record already known by its
identifier stays on its Asset even when its repository resolves elsewhere: DefectDojo shows
that as a repository conflict on both Assets rather than moving its Findings.

Steps 1 and 2 require the **Asset Identity** feature, which is off by default (see
[Turning Asset Identity on and off](/asset_modelling/engagements_tests/pro__assets/#turning-asset-identity-on-and-off)).
While it is off, Auto-Mapping resolves by name alone, which is the historical behaviour. The
tool's identifier is still recorded whenever a Mapping is created or changed, so enabling it
changes nothing about existing Mappings: Records keep the Asset they are on, and later runs follow
the identifier.

Because names are matched globally, two tools that each report something called `payments` map
to the same Asset on first sight. Recording each tool's identifier separately is what stops
that coincidence from becoming permanent — after the first mapping, each Connector follows its
own identifier rather than the shared name.

Remapping a Record by hand always wins. When you change a Record's Mapping yourself, the
tool's identifier moves with it, and the next sync follows your decision.

#### Which Organization a new Asset goes into

When Auto-Mapping (or the **Map** action on an Unmapped Record) creates a new Asset, DefectDojo places it in the
first Organization of this list:

1. **The Organization the Record names.** Some tools report a grouping of their own (a GitHub organization, an
AWS account's organizational unit, a Backstage System). A Connector for such a tool files each Asset in the
Organization named after that grouping.
2. **The Connector's Organization for New Assets.** Set it on the Connector's **Add** or **Edit** form, under
**Enable Auto-Mapping**. It applies to every Record that names no organization of its own, which for tools
such as Semgrep is every Record.
3. **The Connector's default Organization**, named after the tool (for example "Semgrep Connector"). This is
where new Assets go when the setting is empty.

The setting only places Assets the Connector creates from then on. Assets already mapped stay where they are,
and so does an existing Asset a Record is mapped to by name. Choosing an organization requires permission to add
Assets to it. If the organization is deleted, the setting is cleared and new Assets go to the Connector's default
organization again.

To move Assets after they are created instead (for example by their name or a tag), use a Triage Engine rule
that runs [On Asset Event](/automation/triage_engine/node_reference/#on-asset-event) (`created`) and ends in
[Set Organization](/automation/triage_engine/node_reference/#set-organization). A rule moves the Asset, but the
Connector still imports its Findings.

#### How Auto-Mapping chooses the Product

Auto-Mapping resolves each Record in a fixed order, and stops at the first answer:

1. **The tool's own identifier.** Every Record stores the identifier the tool uses for the
Vendor-Equivalent Product. Once a Connector has mapped that identifier once, it recognises it
on every later Discover — so renaming the project in the tool, or in DefectDojo, no longer
loses the Mapping or creates a duplicate Product.
2. **The container image repository.** If the Record describes a container image repository,
it maps to the Product that repository already resolves to, whichever Connector (or person)
recorded it first. Two tools reporting the same repository under different names therefore
share one Product. See
[Container image repositories](/asset_modelling/engagements_tests/pro__assets/#container-image-repositories-the-oci-namespace).
3. **The name.** If the Connector has not seen the identifier before, it looks for a Product
whose name matches. When one is found, the Record is mapped to it and the identifier is
recorded, so step 1 answers from then on.
4. **A new Product.** If nothing matches, DefectDojo creates one.

Steps 2 to 4 record the tool's identifier, and steps 3 and 4 also record the repository, so
step 1 (and, for other tools, step 2) answers from then on. A Record already known by its
identifier stays on its Product even when its repository resolves elsewhere: DefectDojo shows
that as a repository conflict on both Products rather than moving its Findings.

Steps 1 and 2 require the **Asset Identity** feature, which is off by default (see
[Turning Asset Identity on and off](/asset_modelling/engagements_tests/pro__assets/#turning-asset-identity-on-and-off)).
While it is off, Auto-Mapping resolves by name alone, which is the historical behaviour. The
tool's identifier is still recorded whenever a Mapping is created or changed, so enabling it
changes nothing about existing Mappings: Records keep the Product they are on, and later runs follow
the identifier.

Because names are matched globally, two tools that each report something called `payments` map
to the same Product on first sight. Recording each tool's identifier separately is what stops
that coincidence from becoming permanent — after the first mapping, each Connector follows its
own identifier rather than the shared name.

Remapping a Record by hand always wins. When you change a Record's Mapping yourself, the
tool's identifier moves with it, and the next sync follows your decision.

#### Which Product Type a new Product goes into

When Auto-Mapping (or the **Map** action on an Unmapped Record) creates a new Product, DefectDojo places it in the
first Product Type of this list:

1. **The Product Type the Record names.** Some tools report a grouping of their own (a GitHub organization, an
AWS account's organizational unit, a Backstage System). A Connector for such a tool files each Product in the
Product Type named after that grouping.
2. **The Connector's Product Type for New Products.** Set it on the Connector's **Add** or **Edit** form, under
**Enable Auto-Mapping**. It applies to every Record that names no product type of its own, which for tools
such as Semgrep is every Record.
3. **The Connector's default Product Type**, named after the tool (for example "Semgrep Connector"). This is
where new Products go when the setting is empty.

The setting only places Products the Connector creates from then on. Products already mapped stay where they are,
and so does an existing Product a Record is mapped to by name. Choosing a product type requires permission to add
Products to it. If the product type is deleted, the setting is cleared and new Products go to the Connector's default
product type again.

To move Products after they are created instead (for example by their name or a tag), use a Triage Engine rule
that runs [On Asset Event](/automation/triage_engine/node_reference/#on-asset-event) (`created`) and ends in
[Set Organization](/automation/triage_engine/node_reference/#set-organization). A rule moves the Product, but the
Connector still imports its Findings.

#### Mapping - Example Workflow:

David has just finished setting up a connector for his BurpSuite tool, and runs a Discover operation. David has Burp set up to scan 4 different 'Sites', and DefectDojo creates a new Record for each of those Sites.

* If David decides to use Auto-Mapping, DefectDojo will create a new Asset for each Site. From now on, when DefectDojo runs a Synchronize operation, the Connector will import scan data directly from the Site into the Asset (via the Record mapping)  
​
* If David leaves Auto-Mapping off, DefectDojo will still discover those 4 Sites and create Records, but it won't import any data until David creates the Mappings himself.  
​
* David can always change how these mappings are set up later. Maybe he wants to consolidate the output of a few different Burp Sites into a single Asset. Or maybe he's looking to have an Asset which records scan data from a few different tools - including Burp. It's easy for David to change where Burp scan data is stored into DefectDojo by changing the Mapping of these Records, and the Findings Burp has already imported can move along with them (see [What happens to Findings you already imported](#what-happens-to-findings-you-already-imported)).

## Choosing which Records to import

A connector can be told which of the tool's Records to import, instead of handling each Record by hand. Both lists are on the connector's form (**Add Configuration** or **Edit Configuration**), under **Enable Auto-Mapping**:

* **Include Records** (shown while Auto-Mapping is on): the Records to import. With Auto-Mapping on, only a Record that matches this list is mapped automatically. A Record that does not match stays **New** in the Unmapped Records list, where you can still map it by hand. Leave the list empty to include every Record.
* **Exclude Records**: the Records never to import. A matching Record is set to **Ignored** when Discover finds it, so it gets no Asset and imports no Findings. This also applies to Records the tool reports for the first time after you saved the list. Exclude wins over Include.

Each entry is an exact name or a pattern: `*` matches any run of characters and `?` matches one. Matching ignores case, and an entry always matches a name written exactly as it is, even one that holds `[` or `?`. Every entry is checked against the Record's name. An entry written as a URL or a path (it contains `://` or starts with `/`) is also checked against the Record's URL or path (for a Semgrep project, the project URL), so a name pattern such as `*example*` never matches a project just because its URL host holds the word. For example, `org/sandbox-*` excludes every Semgrep project whose name starts with `org/sandbox-`, and `https://github.com/org/archive-*` excludes the projects of the repositories whose URL starts that way.

The lists apply to Records that are not mapped yet:

* Saving the connector sets every **New**, unmapped Record that matches **Exclude Records** to **Ignored**.
* Removing or narrowing an entry undoes it: when you save the connector, every Record the lists had set to **Ignored** that they no longer exclude goes back to **New** (and, with Auto-Mapping on, is mapped if **Include Records** allows it). A Record that someone set to **Ignored** by hand stays **Ignored**.
* A Record that is already mapped keeps its mapping, its state and its Findings when you change either list. To stop importing for it, [Ignore it](#ignoring-a-record).
* An Ignored Record can still be restored by hand (see [Restoring an Ignored Record](#restoring-an-ignored-record)). With Auto-Mapping on, restoring it maps it, and from then on the lists leave it alone. With Auto-Mapping off it goes back to **New**, unmapped, and while it still matches **Exclude Records** it is Ignored again the next time the connector is saved or Discover reports a change to it. To keep it, map it, or take it off the list.

Each list holds up to 1000 entries of up to 512 characters.

## How Records interact with Assets

Once a Record is Mapped, DefectDojo will be ready to import your tool’s scans through a Sync Operation. Connectors can work alongside other DefectDojo import processes or interactive testing.

* Record Mappings are designed to be non-invasive. If you map an Asset to a Record which contains existing Engagements or Findings, those existing Engagements and Findings will not be affected or overwritten by the data sync process.  
​
* Data created by a Connector is stored in an Engagement on the Asset named **Global Connectors - \<label\> - \<Vendor-Equivalent Product\>**. Connectors with different labels keep their data in separate Engagements, and a Connector whose Records bring several Vendor-Equivalent Products to the same Asset gets one Engagement for each. Mappings made before this naming was introduced may use an older Engagement named **Global Connectors - \<label\>**, and syncs keep using it.  
​
* The Record stays linked to its Engagement by ID, not by name. Renaming the Connector's label does not create a new Engagement: syncs keep landing in the existing one under its original name. A new Engagement, named with the current label, is created when the Record is mapped to a different Asset, when its Engagement was deleted, or when the **connectors** tag was removed from that Engagement.

![image](images/manage_records_2.jpg)

This makes it possible to send scan data from multiple Connectors to the same Asset, with each Connector's data kept in its own Engagement as long as the Connectors use different labels.

To learn more about Assets, Engagements and Tests, see our [Asset Hierarchy Overview](/asset_modelling/os_hierarchy/os__asset_hierarchy/).

## Record States - Glossary

Each Record has an associated state to communicate how the Record is working.

A connector's full records list is reached by opening the connector from **Connect > Upstream** — the page is titled **All \<Connector\> Records**. Despite the name, it lists every Record belonging to **that one connector**, not every Record on the instance.

That list can be **filtered by state** from the **State** column, and more than one state can be selected at a time. This is the fastest way to answer the questions that come up most often on a large connector fleet — *what is waiting for me to map?* (**New**) and *what has stopped reporting?* (**Missing** or **Error**) — without reading through every Record.

Not every state applies to every connector. **Stale** is set by the findings-import pipeline, so it only occurs on connectors that import findings; **Asset Connectors** never enter it, and it is not offered as a filter option for them.

### New

A New Record is an Unmapped Record which DefectDojo has Discovered. It can be Mapped to an Asset or Ignored. To Map a new Record to an Asset, see [Change the Mapping of a Record](#change-the-mapping-of-a-record).

### Good

'Good' indicates that a Record is Mapped and operating correctly. Future Discover Operations check to see if the underlying Vendor-Equivalent Product still exists, to ensure that the Sync operation will run correctly.

### Ignored

'Ignored' Records have been successfully Discovered, but a DefectDojo user has decided not to map the data to an Asset.

## Warning States: Stale or Missing

If the connection between tool and DefectDojo changes, the state of a Record will change to let you know.

### Stale

A Mapping is moved to ‘Stale’ when a related Asset, Engagement or Test has been deleted from DefectDojo. The mapping still exists, but there isn’t anywhere in DefectDojo for the Tool’s data to import to.

Stale records can be remapped to an existing Asset, or Ignored if the scan data is no longer relevant.

### Missing

If a Record has been Mapped, but the source data (or Vendor\-Equivalent Product) is not being detected by DefectDojo, the Record will be labeled as **Missing**. 

DefectDojo Connectors will adapt to name changes, directory changes and other data shifts, so this is possibly because the related Vendor\-Equivalent Product was deleted from the Tool you’re using.

If you intended to remove the Vendor Equivalent Product from your tool, you can Delete a Missing Record. If not, you'll need to troubleshoot the problem within the Tool so that the source data can be Discovered correctly.

### Error

**Error** indicates that DefectDojo could not process the Record. It is available on every connector type, and can be selected in the **State** filter alongside the states above, which makes it the quickest way to check whether anything on a connector needs attention after a run.

## Edit Records: Remap, Ignore or Delete

Records can be Edited, Ignored or Deleted from the **Manage Records \& Operations Page.**

Although Mapped and Unmapped records are located in separate tables, they can both be edited in the same way.

From the Records table, open a Record's **⋮** menu, next to its **State**. From there, you can select **Edit Record** or **Delete Record**.

![image](images/edit_ignore_delete_records.png)

### Change the Mapping of a Record

Clicking **Edit Record** will open a window which allows you to change the destination Asset in DefectDojo. You can either select an existing Asset from the drop\-down menu, or you can type in the name of a new Asset you wish to create.

![image](images/edit_ignore_delete_records_2.png)

The scan data associated with a Record can be directed to flow into a different Asset by changing the mapping. 

Select, or type in the name of a new Asset from the drop\-down menu to the right.

#### What happens to Findings you already imported

When a Record that is already Mapped (state **Good**) is pointed at a different Asset, the **Edit Record** window asks what should happen to the Findings that Record has already imported. You can reorganize your Assets at any time: neither option leaves the old Findings open on the old Asset, and neither imports a duplicate set on the next sync.

* **Move** (selected by default): the Record's Connector Tests move to the new Asset's **Global Connectors** Engagement, and their Findings move with them. Notes, files, history, Finding Groups, Risk Acceptances and Endpoints or Locations go along, and the next sync updates the same Test, so existing Findings are matched rather than created again. SLA dates and Priority are recalculated for the new Asset. If the Connector tracks branches, each branch's Test moves too. The old Asset keeps nothing from this Record: its now-empty Connector Engagement is removed, unless someone added notes, files or a Risk Acceptance to it.
* **Start Fresh**: the Record's existing Tests stay on the old Asset as history, and their open Findings are closed with a note saying the Record was re-mapped, so they no longer count toward that Asset. The next sync imports a new set of Findings into the new Asset.

The choice only appears when you change the Asset of a Mapped Record. Mapping a New Record for the first time has no existing Findings to move or close.

Re-mapping moves Findings out of one Asset and into another, so it requires permission to edit both the current and the new Asset, in addition to permission to edit Connectors.

If Auto-Mapping ever points a Record at a different Asset, it uses **Move**.

To re-map a Record through the API, send `remap_findings` with `POST /api/v2/connector_records/{id}/assign_product/`. Accepted values are `move` (the default when omitted) and `start_fresh`, for example:

```json
{
  "product_name": "Payments API",
  "remap_findings": "start_fresh"
}
```

#### Edit the State of a Record

The State of a Record can be changed from this menu as well. Records can be switched from Good to Ignored (or vice versa) by choosing an option from the **State** dropdown list.

### Ignoring a Record

If you wish to ‘switch off’ one of the records or disregard the data it’s sending to DefectDojo, you can choose to ‘Ignore’ the record. An ‘Ignored’ record will move to the Unmapped Records list and will not push any new data to DefectDojo. 

You can Ignore a Mapped Record (which will remove the mapping), or a New Record (from the unmapped Records list).

#### Restoring an Ignored Record

If you would like to remove the Ignored status from a record, you can change it back to New with the same State dropdown menu. 

* If Auto\-Map Records is enabled, the Record will return to its original mapping once the Discover operation runs again.  
* If Auto\-Map Records is not enabled, DefectDojo will not automatically restore a previous mapping, so you’ll need to set up the mapping for this Record again.

### Delete a Record

You can also Delete Records, which will remove them from the Unmapped or Mapped Records table. 

Keep in mind that the Discover function will always import all records from a tool \- meaning that even if a Record is deleted from DefectDojo, it will become re\-discovered later (and will return to the list of Records to be mapped again).

* If you plan on removing the underlying Vendor\-Equivalent Product from your scan tool, then Deleting the Record is a good option. Otherwise, the next Discover operation will see that the associated data is missing, and this Record will change state to 'Missing'.  
​
* However, if the underlying Vendor\-Equivalent Product still exists, it will be Discovered again on a future Discover operation. To prevent this behaviour, you can instead Ignore the Record.

#### Does this affect any imported data?

No. All Findings, Tests and Engagements created by a sync record will remain in DefectDojo even after a Record is deleted. Deleting a record or a configuration will only remove the data\-flow process, and won’t delete any vulnerability data from DefectDojo or your tool.
