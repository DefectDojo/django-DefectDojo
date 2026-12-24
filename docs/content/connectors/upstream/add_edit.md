---
title: "Add or Edit Upstream Connectors"
description: "Connect to a supported security tool"
aliases:
  - /import_data/pro/connectors/add_edit_connectors/
  - /en/connecting_your_tools/connectors/add_edit_connectors
---
<span style="background-color:rgba(242, 86, 29, 0.3)">Note: Upstream Connectors are a DefectDojo Pro-only feature.</span>

The process for adding and configuring an Upstream Connector is similar, regardless of the tool you’re trying to connect. However, certain tools may require you to create API keys or complete additional steps.

Before you begin this process, we recommend checking our [Tool-Specific Reference](../../toolreference/upstream/) to find the API resources for the tool you're trying to connect.

1. If you haven't already, start by **switching to the Pro UI** in DefectDojo.
2. From the left\-side menu, open **Connect > Upstream**.
​
![image](images/add_edit_connectors.png)

3. Choose a new Connector you want to add to DefectDojo in **Available Connectors**, and click the **Add Configuration** button on the tool's tile. You can use the **Search connectors** box to filter each section by tool name, or the **All / Asset / Finding** toggle in the page header to filter by connector type.  
​  
You can also edit an existing Connector under the **Configured Connectors** header. Click **Manage Configuration > Edit Configuration** for the Configured Connector you want to Edit.  
​
![image](images/add_edit_connectors_2.png)

4. You will need an accessible **Location URL** for the tool, along with an API **Secret** key. The location of the API key will depend on the tool you are trying to configure. See our [Tool\-Specific Reference](../../toolreference/upstream/) for more details.  
​
5. Set a **Label** for this connection to help you identify it in DefectDojo. The label is cosmetic: you can rename it later from **Edit Configuration** without affecting the Records, Engagements or Tests the connector has already created. Each connector type can only use a given label once.  
​
6. Schedule the Connector's automatic discovery and sync under the **Discovery Configuration** and **Synchronization Configuration** sections. For each, pick a **Frequency** (every 6, 12, or 24 hours) and a **Time**. At *Every 24 hours* the connector runs once a day at that time; at *Every 6 hours* or *Every 12 hours* the time sets when the first run of the day happens, and the connector repeats from there. Times are shown in your browser's local timezone. You can change any of this later.  
​
   Under **Synchronization Configuration**, **Long Synchronization Warning (Minutes)** is optional and empty by default. Enter a number of minutes to get a **Connector Health Warning** when a scheduled Sync takes longer than that, measured from its start until the import of its last record finishes. Leave it empty to turn the warning off. See [Connector Health Notifications](/admin/notifications/about_notifications/#connector-health-notifications-pro).  
​
7. Select whether you wish to **Enable Auto\-Mapping**. Enable Auto\-Mapping will create a new Asset in DefectDojo to store the data from this connector. Auto\-Mapping can be turned on or off at any time.  
​
   Optionally, limit which Records the connector imports with **Include Records** and **Exclude Records** (for example, which Semgrep projects). See [Choosing which Records to import](../manage_records/#choosing-which-records-to-import).  
​
8. Click **Submit.**

![image](images/add_edit_connectors_3.png)

## Checking that the connector can see your data

When you submit, DefectDojo asks the tool what those credentials can actually see, and tells you the answer. If the account you connected has not been granted access to any projects, hosts, or repositories, or otherwise reports no data for your credentials, DefectDojo saves the connector and shows a No Data Visible warning. A new account that is actually empty is a valid setup, and the connector will start importing as soon as data appears. If data is present but fails to be recognized, check your tool's account permissions.

## If the connector changed while you were editing it

**Edit Configuration** saves every setting on the page together. If the connector was changed after you opened it, your save is refused with **This connection was changed since the page loaded**. That happens when someone else saved the same connector, when you saved it from another browser tab, or when a hierarchy suggestion was applied to it (Advisor > Hierarchy can change where the connector places its Assets). Nothing you entered is written, so the other change is not overwritten. Reload the page to see the connector as it is now, make your change again, and click **Submit**.

## Next Steps

* Now that you've added a connector, you can confirm everything is set up correctly by running a [Discover](../manage_operations/#discover-operations) operation.
