from django import forms
from django.utils.translation import gettext_lazy as _

from dojo.labels import get_labels
from dojo.system_settings.models import System_Settings

labels = get_labels()


class SystemSettingsForm(forms.ModelForm):
    sections = (
        (_("General"), ("url_prefix", "team_name", "email_from", "read_only_mode", "auditlog_flush_retention_period")),
        (_("Findings"), ("enforce_verified_status*", "false_positive_history", "retroactive_false_positive_history", "enable_similar_findings", "enable_finding_groups", "editable_mitigated_data", "disable_finding_merge", "use_first_seen", "track_import_history", "delete_preview", "enable_endpoint_metadata_import", "filter_string_matching", "enable_cvss*_display")),
        (_("Deduplication"), ("enable_deduplication", "delete_duplicates", "max_dupes", "duplicate_cluster_cascade_delete")),
        (_("SLA"), ("enable_finding_sla", "enable_notify_sla_*", "sla_notify_*")),
        (_("Grading"), ("enable_product_grade", "product_grade_*")),
        (_("Notifications"), ("enable_mail_notifications", "mail_notifications_to", "enable_slack_notifications", "slack_*", "enable_msteams_notifications", "msteams_url", "enable_webhooks_notifications", "webhooks_notifications_timeout", "notification_scan_added_max_findings", "notifications_system_level_trump", "alert_refresh", "disable_alert_counter", "max_alerts_per_user")),
        (_("Jira and GitHub"), ("enable_jira", "enable_jira_web_hook", "disable_jira_webhook_secret", "jira_*", "add_vulnerability_id_to_jira_label", "enable_github")),
        (_("Features"), ("enable_product_tag_inheritance", "enable_benchmark", "enable_questionnaires", "allow_anonymous_survey_repsonse", "enable_checklists", "enable_calendar", "enable_user_profile_editable", "enable_product_tracking_files", "enable_ui_table_based_searching", "engagement_auto_close", "engagement_auto_close_days", "risk_acceptance_*")),
        (_("Passwords and API"), ("minimum_password_length", "maximum_password_length", "*_character_required", "non_common_password_required", "api_*")),
        (_("Disclaimers"), ("disclaimer_*",)),
        (_("Parsers"), ("qualys_*",)),
    )
    jira_webhook_secret = forms.CharField(required=False)

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)

        self.fields["enable_product_tracking_files"].label = labels.SETTINGS_TRACKED_FILES_ENABLE_LABEL
        self.fields["enable_product_tracking_files"].help_text = labels.SETTINGS_TRACKED_FILES_ENABLE_HELP

        self.fields[
            "enforce_verified_status_product_grading"].label = labels.SETTINGS_ASSET_GRADING_ENFORCE_VERIFIED_LABEL
        self.fields[
            "enforce_verified_status_product_grading"].help_text = labels.SETTINGS_ASSET_GRADING_ENFORCE_VERIFIED_HELP

        self.fields["enable_product_grade"].label = labels.SETTINGS_ASSET_GRADING_ENABLE_LABEL
        self.fields["enable_product_grade"].help_text = labels.SETTINGS_ASSET_GRADING_ENABLE_HELP

        self.fields["enable_product_tag_inheritance"].label = labels.SETTINGS_ASSET_TAG_INHERITANCE_ENABLE_LABEL
        self.fields["enable_product_tag_inheritance"].help_text = labels.SETTINGS_ASSET_TAG_INHERITANCE_ENABLE_HELP

    class Meta:
        model = System_Settings
        exclude = ()
