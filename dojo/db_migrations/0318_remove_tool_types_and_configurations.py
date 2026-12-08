from django.db import migrations

REMOVED_MODELS = ("tool_type", "tool_configuration", "tool_product_settings", "tool_product_history")


def delete_tool_product_settings_notes(apps, schema_editor):
    # Notes attached to a Tool Product Setting belong to it alone. Dropping the
    # settings table drops the link, so delete those notes and their edit history
    # first rather than leave them behind with nothing pointing at them.
    tool_product_settings = apps.get_model("dojo", "Tool_Product_Settings")
    notes = apps.get_model("dojo", "Notes")
    note_ids = list(
        tool_product_settings.notes.through.objects.values_list("notes_id", flat=True).distinct(),
    )
    if not note_ids:
        return
    note_history = apps.get_model("dojo", "NoteHistory")
    history_ids = list(
        notes.history.through.objects.filter(notes_id__in=note_ids).values_list("notehistory_id", flat=True),
    )
    notes.objects.filter(id__in=note_ids).delete()
    if history_ids:
        note_history.objects.filter(id__in=history_ids).delete()


def delete_permissions(apps, schema_editor):
    # The view/add/change/delete permissions of the removed models, and with them every grant of one
    # to a user or a group. Django does not delete a permission when its model goes.
    permission = apps.get_model("auth", "Permission")
    permission.objects.filter(content_type__app_label="dojo", content_type__model__in=REMOVED_MODELS).delete()


class Migration(migrations.Migration):

    """
    Remove Tool Types, Tool Configurations and Tool Product Settings.

    Nothing reads them since the API pull parsers and API Scan Configurations went in 0317. The
    tables are dropped in foreign key order, which deletes every row, including the encrypted
    vendor credentials a Tool Configuration held: no data step nulls or copies anything first.
    The data steps delete the notes that were attached to a Tool Product Setting, which would
    otherwise be left with nothing pointing at them, and the models' permissions with every grant
    of them (the Tool Type and Tool Configuration configuration permissions among them). None of
    these models has history tracking, so no trigger changes.
    """

    dependencies = [
        ("auth", "0012_alter_user_first_name_max_length"),
        ("contenttypes", "0002_remove_content_type_name"),
        ("dojo", "0317_remove_api_scan_configuration"),
    ]

    operations = [
        migrations.RunPython(delete_tool_product_settings_notes, migrations.RunPython.noop),
        migrations.RunPython(delete_permissions, migrations.RunPython.noop),
        migrations.DeleteModel(
            name="Tool_Product_History",
        ),
        migrations.DeleteModel(
            name="Tool_Product_Settings",
        ),
        migrations.DeleteModel(
            name="Tool_Configuration",
        ),
        migrations.DeleteModel(
            name="Tool_Type",
        ),
    ]
