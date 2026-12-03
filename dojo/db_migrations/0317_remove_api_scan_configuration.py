import pgtrigger.compiler
import pgtrigger.migrations
from django.db import migrations


class Migration(migrations.Migration):

    """
    Remove API Scan Configurations (Product_API_Scan_Configuration) and Test.api_scan_configuration.

    The API-based pull parsers that read them are gone. The column is dropped from dojo_test and
    dojo_testevent, then the configurations table is deleted. Dropping the column removes every
    test's link with it, so no data step runs first: nulling the column row by row would only fire
    the test history trigger once per linked test. The tests and their findings stay. The test history
    triggers are re-created without the column. The SonarQube API hotspots setting, which only
    that parser read, goes with it.
    """

    dependencies = [
        ("dojo", "0316_system_settings_behaviour_settings"),
    ]

    operations = [
        pgtrigger.migrations.RemoveTrigger(
            model_name="test",
            name="insert_insert",
        ),
        pgtrigger.migrations.RemoveTrigger(
            model_name="test",
            name="update_update",
        ),
        pgtrigger.migrations.RemoveTrigger(
            model_name="test",
            name="delete_delete",
        ),
        migrations.RemoveField(
            model_name="test",
            name="api_scan_configuration",
        ),
        migrations.RemoveField(
            model_name="testevent",
            name="api_scan_configuration",
        ),
        pgtrigger.migrations.AddTrigger(
            model_name="test",
            trigger=pgtrigger.compiler.Trigger(name="insert_insert", sql=pgtrigger.compiler.UpsertTriggerSql(func='INSERT INTO "dojo_testevent" ("archive_batch", "archived_at", "branch_tag", "build_id", "commit_hash", "created", "description", "engagement_id", "environment_id", "id", "lead_id", "percent_complete", "pgh_context_id", "pgh_created_at", "pgh_label", "pgh_obj_id", "scan_type", "target_end", "target_start", "test_type_id", "title", "updated", "version") VALUES (NEW.NEW."archive_batch", NEW."archived_at", NEW."branch_tag", NEW."build_id", NEW."commit_hash", NEW."created", NEW."description", NEW."engagement_id", NEW."environment_id", NEW."id", NEW."lead_id", NEW."percent_complete", _pgh_attach_context(), NOW(), \'insert\', NEW."id", NEW."scan_type", NEW."target_end", NEW."target_start", NEW."test_type_id", NEW."title", NEW."updated", NEW."version"); RETURN NULL;', hash="00a221495a47a4a2d4314ae643d39278c0aa9b5a", operation="INSERT", pgid="pgtrigger_insert_insert_ecfc1", table="dojo_test", when="AFTER")),
        ),
        pgtrigger.migrations.AddTrigger(
            model_name="test",
            trigger=pgtrigger.compiler.Trigger(name="update_update", sql=pgtrigger.compiler.UpsertTriggerSql(condition='WHEN (OLD."archive_batch" IS DISTINCT FROM (NEW."archive_batch") OR OLD."archived_at" IS DISTINCT FROM (NEW."archived_at") OR OLD."branch_tag" IS DISTINCT FROM (NEW."branch_tag") OR OLD."build_id" IS DISTINCT FROM (NEW."build_id") OR OLD."commit_hash" IS DISTINCT FROM (NEW."commit_hash") OR OLD."description" IS DISTINCT FROM (NEW."description") OR OLD."engagement_id" IS DISTINCT FROM (NEW."engagement_id") OR OLD."environment_id" IS DISTINCT FROM (NEW."environment_id") OR OLD."id" IS DISTINCT FROM (NEW."id") OR OLD."lead_id" IS DISTINCT FROM (NEW."lead_id") OR OLD."percent_complete" IS DISTINCT FROM (NEW."percent_complete") OR OLD."scan_type" IS DISTINCT FROM (NEW."scan_type") OR OLD."target_end" IS DISTINCT FROM (NEW."target_end") OR OLD."target_start" IS DISTINCT FROM (NEW."target_start") OR OLD."test_type_id" IS DISTINCT FROM (NEW."test_type_id") OR OLD."title" IS DISTINCT FROM (NEW."title") OR OLD."version" IS DISTINCT FROM (NEW."version"))', func='INSERT INTO "dojo_testevent" ("archive_batch", "archived_at", "branch_tag", "build_id", "commit_hash", "created", "description", "engagement_id", "environment_id", "id", "lead_id", "percent_complete", "pgh_context_id", "pgh_created_at", "pgh_label", "pgh_obj_id", "scan_type", "target_end", "target_start", "test_type_id", "title", "updated", "version") VALUES (NEW.NEW."archive_batch", NEW."archived_at", NEW."branch_tag", NEW."build_id", NEW."commit_hash", NEW."created", NEW."description", NEW."engagement_id", NEW."environment_id", NEW."id", NEW."lead_id", NEW."percent_complete", _pgh_attach_context(), NOW(), \'update\', NEW."id", NEW."scan_type", NEW."target_end", NEW."target_start", NEW."test_type_id", NEW."title", NEW."updated", NEW."version"); RETURN NULL;', hash="cdae7bf480e3db6555d87585fb1675403a9078f7", operation="UPDATE", pgid="pgtrigger_update_update_c40f8", table="dojo_test", when="AFTER")),
        ),
        pgtrigger.migrations.AddTrigger(
            model_name="test",
            trigger=pgtrigger.compiler.Trigger(name="delete_delete", sql=pgtrigger.compiler.UpsertTriggerSql(func='INSERT INTO "dojo_testevent" ("archive_batch", "archived_at", "branch_tag", "build_id", "commit_hash", "created", "description", "engagement_id", "environment_id", "id", "lead_id", "percent_complete", "pgh_context_id", "pgh_created_at", "pgh_label", "pgh_obj_id", "scan_type", "target_end", "target_start", "test_type_id", "title", "updated", "version") VALUES (OLD.OLD."archive_batch", OLD."archived_at", OLD."branch_tag", OLD."build_id", OLD."commit_hash", OLD."created", OLD."description", OLD."engagement_id", OLD."environment_id", OLD."id", OLD."lead_id", OLD."percent_complete", _pgh_attach_context(), NOW(), \'delete\', OLD."id", OLD."scan_type", OLD."target_end", OLD."target_start", OLD."test_type_id", OLD."title", OLD."updated", OLD."version"); RETURN NULL;', hash="cf80af2dc37b33f11b74af49bfa4b2fbea99b5b5", operation="DELETE", pgid="pgtrigger_delete_delete_66d18", table="dojo_test", when="AFTER")),
        ),
        migrations.DeleteModel(
            name="Product_API_Scan_Configuration",
        ),
        migrations.RemoveField(
            model_name="system_settings",
            name="sonarqube_api_parser_hotspots",
        ),
    ]
