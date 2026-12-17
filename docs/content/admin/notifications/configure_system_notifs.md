---
title: "Set System-Wide Notifications"
description: "How to configure Personal & System notifications"
aliases:
  - "/en/notifications/configure_system_notifs/"
  - /en/customize_dojo/notifications/configure_system_notifs
---

<span style="background-color:rgba(242, 86, 29, 0.3)">Note: In DefectDojo Pro, notification settings live in the Pro UI as three separate pages rather than one page with a Scope drop-down: **Settings \> Notifications \> Personal Notifications**, **System Notifications** and **Notification Template**. Only superusers can change System Notifications and the Notification Template. A user whose Global Role carries the **Notifications** View configuration permission can open both read-only. Notification Webhooks moved alongside them, under **Settings \> Notifications \> Notification Webhooks**.</span>
DefectDojo has two different kinds of notifications: **Personal** (sent to a single account) and **System** (which are sent to all users).

In the Pro UI, System Notifications are configured from **Settings > Notifications > System Notifications**, and Personal Notifications from **Settings > Notifications > Personal Notifications**. In the Classic UI, both are configured from the same page: **⚙️Configuration \> Notifications** in the sidebar.

![image](images/Configure_System_&_Personal_Notifications.png)

## Configure System notifications (Classic UI)

**You will need Superuser access to change System\-wide notifications.**

1. Start from the Notifications page (⚙️ **Configuration \> Notifications** in the sidebar).
2. From the Scope drop down menu, you can select which set of notifications you wish to edit.
3. Select System Notifications.
4. Check the notification delivery method which you wish to use for each type of notification. You can select more than one.

![image](images/Configure_System_&_Personal_Notifications_2.png)

To set destinations for system wide email notifications (Email, Slack or MS Teams), see our [Guide](../email_slack_teams).

## Template Notifications

Superusers also have access to a "Template" form.  The Template Form allows you to set the default Personal Notifications that are enabled for any new user.

## Where System Notifications Are Sent

System notifications will be sent to:
- the single email address specified in System Settings (if enabled)
- any DefectDojo users with accounts and appropriate RBAC permissions
- the System-wide Slack or Teams account.

As with any notification in DefectDojo, System Notifications will only be sent to users that have access to the relevant data.  So even if Asset Notifications are set up System-Wide, users will only receive notifications for the Assets that they have access to view.

This restriction does not apply to System Notifications that are sent to a specific Email or Slack channel.

See our guide on [Role-Based Access Control](../../user_management/about_perms_and_roles/) for more information on RBAC and setting permissions.

However, the connected System Email, Slack and Teams accounts cannot apply RBAC as they are not associated with a specific DefectDojo user.  **All selected system-wide notifications will be sent to these locations, so you should ensure that these channels can only be accessed by specific people in your organization.**

## Notification webhooks a Group owns

Notification webhooks are managed by superusers on **Notification Webhooks**. With Group Ownership on, a webhook can also belong to a Group, so the Group's Triage Engine rules post to it:

* A member whose Role in the Group carries **Integration Edit** creates one for the Group (**Owned By**), and changes or deletes the Group's webhooks. Members whose Role carries **Integration View** see them. The header value is shown only to someone who can change the webhook.
* A Group's webhook receives no personal or system notifications; it is used by the rules that name it.
* A Group's webhook may not post to a private, loopback or link-local address. Creating, editing or transferring one with such an address into a Group is refused, and so is a send to it, unless the instance allows private destinations for the Triage Engine (`DD_RULES_V2_ALLOW_PRIVATE_EGRESS`).
* **Share** shows it to other Groups, and **Transfer** moves it to another Group. Only a superuser moves one to the instance, which makes it a system webhook.
* The **Owner** column shows who owns each webhook. System webhooks read as owned by the instance.

