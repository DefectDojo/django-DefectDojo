"""
check_migration_safety.py: can a migration be applied while the previous release still runs?

The script is Django-free so it can run as a bare ``python3`` step, so these tests import it by path
and need no Django either: python3 -m unittest unittests.test_migration_safety

Every test writes its own migrations to a temporary directory in three groups: the ones the previous
release has, the ones merged since, and the change under test. The rule tests hand those groups
straight to the check. Only CommandLineTest needs git, to prove the groups are read from a ``master``
line, a ``dev`` line and a feature branch; it is skipped where git is not installed. Nothing reaches a
network or this checkout's own history, except the last class, which reads the real migrations.
"""

from __future__ import annotations

import importlib.util
import io
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

SCRIPT_PATH = Path(__file__).resolve().parents[1] / "scripts" / "check_migration_safety.py"

_spec = importlib.util.spec_from_file_location("check_migration_safety", SCRIPT_PATH)
cms = importlib.util.module_from_spec(_spec)
# Registered before it runs: its dataclasses look their own module up by name.
sys.modules[_spec.name] = cms
_spec.loader.exec_module(cms)

MIGRATIONS = "dojo/db_migrations"
APP = "dojo"
REAL_MIGRATIONS = Path(__file__).resolve().parents[1] / MIGRATIONS

GIT_ENV = {
    "GIT_AUTHOR_NAME": "Test",
    "GIT_AUTHOR_EMAIL": "test@example.com",
    "GIT_COMMITTER_NAME": "Test",
    "GIT_COMMITTER_EMAIL": "test@example.com",
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_CONFIG_NOSYSTEM": "1",
}

# The table every test starts from: the previous release created it, so running code reads and writes it.
WIDGET = """\
migrations.CreateModel(
    name="Widget",
    fields=[
        ("id", models.BigAutoField(primary_key=True)),
        ("name", models.CharField(max_length=50)),
        ("note", models.TextField(null=True)),
    ],
),"""

RETIRE_NOTE = """\
migrations.SeparateDatabaseAndState(
    state_operations=[migrations.RemoveField(model_name="widget", name="note")],
    database_operations=[],
),"""

DROP_NOTE = f'migrations.RunSQL("ALTER TABLE {APP}_widget DROP COLUMN note", migrations.RunSQL.noop),'

NOT_NULL_SIZE = 'migrations.AddField(model_name="widget", name="size", field=models.IntegerField(default=0)),'


def source(parent: str | None, operations: str) -> str:
    """A migration module. ``operations`` is the list's body, or a whole class body when it defines one."""
    dependencies = f'[("{APP}", "{parent}")]' if parent else "[]"
    if "class Migration" in operations:
        return operations.replace("DEPENDENCIES", dependencies)
    return (
        "from django.db import migrations, models\n\n\n"
        "class Migration(migrations.Migration):\n"
        f"    dependencies = {dependencies}\n\n"
        f"    operations = [\n{textwrap.indent(operations, '        ')}\n    ]\n"
    )


class SafetyCase(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.repo = Path(tmp.name).resolve()
        self.directory = self.repo / MIGRATIONS
        self.directory.mkdir(parents=True)
        self.parent: str | None = None
        self.released: set[str] = set()
        self.changed: set[str] = set()

    def write(self, files: dict[str, str]) -> set[str]:
        """Write each migration on top of the last one written."""
        for name, operations in files.items():
            (self.directory / f"{name}.py").write_text(source(self.parent, operations), encoding="utf-8")
            self.parent = name
        return set(files)

    def build(
        self,
        *,
        change: dict[str, str],
        released: dict[str, str] | None = None,
        merged: dict[str, str] | None = None,
    ) -> None:
        """``released`` is what running code was built with, ``merged`` came after it, ``change`` is judged."""
        self.released = self.write({"0001_widget": WIDGET} if released is None else released)
        self.write(merged or {})
        self.changed = self.write(change)

    def reports(self) -> dict[str, cms.Report]:
        found = cms.check(self.directory, self.changed, self.released)
        return {report.migration.name: report for report in found}

    def rules(self, name: str = "0002_change") -> list[str]:
        return [finding.rule for finding in self.reports()[name].findings]


class AddColumnTest(SafetyCase):
    def test_a_nullable_column_is_additive(self) -> None:
        """Old code's INSERT leaves the column out and gets NULL: nothing it does changes."""
        self.build(
            change={
                "0002_change": 'migrations.AddField(model_name="widget", name="size", field=models.IntegerField(null=True)),',
            },
        )
        report = self.reports()["0002_change"]
        self.assertEqual(report.findings, [])
        self.assertEqual(report.verdict, "additive")

    def test_a_not_null_column_without_a_database_default_breaks_old_inserts(self) -> None:
        """Django drops the DEFAULT after filling existing rows, so an INSERT that omits the column fails."""
        self.build(change={"0002_change": NOT_NULL_SIZE})
        report = self.reports()["0002_change"]
        self.assertEqual([finding.rule for finding in report.findings], ["not-null-add"])
        self.assertEqual(report.verdict, "not additive")

    def test_a_database_default_makes_the_same_column_additive(self) -> None:
        """With db_default the database fills the column for an INSERT that has never heard of it."""
        self.build(
            change={
                "0002_change": (
                    'migrations.AddField(model_name="widget", name="size", '
                    "field=models.IntegerField(db_default=0, default=0)),"
                ),
            },
        )
        self.assertEqual(self.rules(), [])

    def test_anything_goes_on_a_table_the_release_does_not_have(self) -> None:
        """A table created since the last release is unknown to running code and holds no rows."""
        gadget = 'migrations.CreateModel(name="Gadget", fields=[("id", models.BigAutoField(primary_key=True))]),'
        self.build(
            merged={"0002_gadget": gadget},
            change={
                "0003_change": (
                    'migrations.AddField(model_name="gadget", name="size", field=models.IntegerField(default=0)),\n'
                    'migrations.AddIndex(model_name="gadget", index=models.Index(fields=["size"], name="gadget_size")),\n'
                    'migrations.RemoveField(model_name="gadget", name="size"),'
                ),
            },
        )
        self.assertEqual(self.rules("0003_change"), [])

    def test_a_many_to_many_field_is_a_new_table(self) -> None:
        self.build(
            change={
                "0002_change": (
                    'migrations.AddField(model_name="widget", name="tags", '
                    f'field=models.ManyToManyField(to="{APP}.widget")),'
                ),
            },
        )
        self.assertEqual(self.rules(), [])

    def test_a_foreign_key_on_an_existing_table_is_a_caution_for_its_index(self) -> None:
        """Nullable, so old code is fine, but Django builds its index while blocking writes."""
        self.build(
            change={
                "0002_change": (
                    'migrations.AddField(model_name="widget", name="parent", field=models.ForeignKey('
                    f'null=True, on_delete=models.CASCADE, to="{APP}.widget")),'
                ),
            },
        )
        report = self.reports()["0002_change"]
        self.assertEqual([finding.rule for finding in report.findings], ["index-not-concurrent"])
        self.assertEqual(report.verdict, "additive, with cautions")
        self.assertTrue(report.scales)


class RemoveAndRenameTest(SafetyCase):
    def test_dropping_a_column_the_release_reads_is_breaking(self) -> None:
        """Django names every column in its SELECTs, so old code's queries on the model fail."""
        self.build(change={"0002_change": 'migrations.RemoveField(model_name="widget", name="note"),'})
        self.assertEqual(self.rules(), ["column-drop"])

    def test_dropping_a_column_added_since_the_release_is_additive(self) -> None:
        self.build(
            merged={
                "0002_size": 'migrations.AddField(model_name="widget", name="size", field=models.IntegerField(null=True)),',
            },
            change={"0003_change": 'migrations.RemoveField(model_name="widget", name="size"),'},
        )
        self.assertEqual(self.rules("0003_change"), [])

    def test_removing_the_field_from_the_model_only_is_additive(self) -> None:
        """The first half of a two-release drop: the column stays, so old code keeps working."""
        self.build(change={"0002_change": RETIRE_NOTE})
        self.assertEqual(self.rules(), [])

    def test_the_drop_passes_once_the_release_that_retired_the_column_has_shipped(self) -> None:
        """The second half of a two-release drop: no running code reads the column any more."""
        self.build(released={"0001_widget": WIDGET, "0002_retire": RETIRE_NOTE}, change={"0003_change": DROP_NOTE})
        report = self.reports()["0003_change"]
        self.assertEqual([finding.rule for finding in report.findings], ["raw-sql"])
        self.assertIn("retired by 0002_retire, which is released", report.findings[0].detail)
        self.assertEqual(report.verdict, "additive, with cautions")

    def test_the_drop_fails_while_both_halves_sit_in_one_release(self) -> None:
        """Retired on dev but not released: the code that still reads the column is the code running."""
        self.build(merged={"0002_retire": RETIRE_NOTE}, change={"0003_change": DROP_NOTE})
        report = self.reports()["0003_change"]
        self.assertEqual([finding.rule for finding in report.findings], ["column-drop", "raw-sql"])
        self.assertIn("0002_retire, which is not released yet", report.findings[0].detail)
        self.assertEqual(report.verdict, "not additive")

    def test_renaming_a_column_is_breaking_unless_only_the_attribute_moves(self) -> None:
        rename = 'migrations.RenameField(model_name="widget", old_name="name", new_name="title"),'
        self.build(change={"0002_change": rename})
        self.assertEqual(self.rules(), ["column-rename"])

    def test_renaming_the_attribute_with_the_column_pinned_is_additive(self) -> None:
        """db_column keeps the old column name, so the database does not change at all."""
        self.build(
            change={
                "0002_change": (
                    'migrations.AlterField(model_name="widget", name="name", '
                    'field=models.CharField(db_column="name", max_length=50)),\n'
                    'migrations.RenameField(model_name="widget", old_name="name", new_name="title"),'
                ),
            },
        )
        self.assertEqual(self.rules(), [])

    def test_dropping_and_renaming_a_table_the_release_queries_are_breaking(self) -> None:
        self.build(
            change={
                "0002_change": 'migrations.RenameModel(old_name="Widget", new_name="Gizmo"),',
                "0003_change": 'migrations.DeleteModel(name="Gizmo"),',
            },
        )
        self.assertEqual(self.rules("0002_change"), ["table-rename"])
        self.assertEqual(self.rules("0003_change"), ["table-drop"])

    def test_renaming_a_model_whose_table_name_is_pinned_is_additive(self) -> None:
        pinned = WIDGET.replace("    ],\n", '    ],\n    options={"db_table": "widgets"},\n')
        self.build(
            released={"0001_widget": pinned},
            change={"0002_change": 'migrations.RenameModel(old_name="Widget", new_name="Gizmo"),'},
        )
        self.assertEqual(self.rules(), [])

    def test_an_unmanaged_model_is_left_alone(self) -> None:
        """Django runs no SQL for an unmanaged model, so nothing reaches the database."""
        unmanaged = WIDGET.replace("    ],\n", '    ],\n    options={"managed": False},\n')
        self.build(
            released={"0001_widget": unmanaged},
            change={"0002_change": 'migrations.RemoveField(model_name="widget", name="note"),'},
        )
        self.assertEqual(self.rules(), [])


class AlterFieldTest(SafetyCase):
    def alter(self, field_name: str, definition: str) -> list[str]:
        self.build(
            change={
                "0002_change": f'migrations.AlterField(model_name="widget", name="{field_name}", field={definition}),',
            },
        )
        return self.rules()

    def test_a_change_django_keeps_out_of_the_database_is_additive(self) -> None:
        """Most AlterFields are choices and help text: reporting them would bury the ones that matter."""
        definition = 'models.CharField(choices=[("a", "A")], help_text="Shown in the list.", max_length=50)'
        self.assertEqual(self.alter("name", definition), [])

    def test_forbidding_null_is_breaking(self) -> None:
        """Old code still believes the column is nullable and can write NULL to it."""
        self.assertEqual(self.alter("note", "models.TextField()"), ["set-not-null"])

    def test_a_shorter_limit_is_breaking(self) -> None:
        self.assertEqual(self.alter("name", "models.CharField(max_length=20)"), ["type-narrowing"])

    def test_a_longer_limit_is_additive(self) -> None:
        self.assertEqual(self.alter("name", "models.CharField(max_length=200)"), [])

    def test_another_field_class_is_a_caution(self) -> None:
        self.assertEqual(self.alter("name", "models.TextField()"), ["type-change"])

    def test_a_keyword_the_check_does_not_model_is_reported_not_passed(self) -> None:
        """Unknown must never read as safe: here the database default old code may rely on goes away."""
        with_default = WIDGET.replace(
            '("note", models.TextField(null=True)),',
            '("note", models.TextField(null=True)),\n        ("size", models.IntegerField(db_default=0)),',
        )
        self.build(
            released={"0001_widget": with_default},
            change={
                "0002_change": 'migrations.AlterField(model_name="widget", name="size", field=models.IntegerField(default=0)),',
            },
        )
        report = self.reports()["0002_change"]
        self.assertEqual([finding.rule for finding in report.findings], ["field-altered"])
        self.assertIn("db_default", report.findings[0].detail)


class OtherOperationsTest(SafetyCase):
    INDEX = 'model_name="widget", index=models.Index(fields=["name"], name="widget_name")'

    def test_a_plain_index_build_is_a_caution(self) -> None:
        self.build(change={"0002_change": f"migrations.AddIndex({self.INDEX}),"})
        self.assertEqual(self.rules(), ["index-not-concurrent"])

    def test_a_concurrent_index_build_is_additive_through_a_local_subclass_too(self) -> None:
        """The re-runnable variants are subclasses defined in the migration file itself."""
        self.build(
            change={
                "0002_change": textwrap.dedent(f"""\
                    from django.contrib.postgres.operations import AddIndexConcurrently
                    from django.db import migrations, models


                    class AddIndexConcurrentlyIfMissing(AddIndexConcurrently):
                        pass


                    class Migration(migrations.Migration):
                        atomic = False
                        dependencies = DEPENDENCIES
                        operations = [
                            AddIndexConcurrently({self.INDEX}),
                            AddIndexConcurrentlyIfMissing({self.INDEX}),
                        ]
                    """),
            },
        )
        self.assertEqual(self.rules(), [])

    def test_a_data_migration_is_a_caution_and_a_noop_is_not(self) -> None:
        """What RunPython does to rows cannot be read from the file, so it is never called additive."""
        self.build(
            change={
                "0002_change": "migrations.RunPython(backfill, migrations.RunPython.noop),",
                "0003_change": "migrations.RunPython(migrations.RunPython.noop, migrations.RunPython.noop),",
            },
        )
        self.assertEqual(self.rules("0002_change"), ["data-migration"])
        self.assertEqual(self.rules("0003_change"), [])

    def test_sql_that_changes_rows_is_a_data_migration(self) -> None:
        self.build(change={"0002_change": f"migrations.RunSQL(\"UPDATE {APP}_widget SET note = ''\"),"})
        self.assertEqual(self.rules(), ["data-migration", "raw-sql"])

    def test_statements_inside_a_function_body_do_not_run_with_the_migration(self) -> None:
        """A trigger function's INSERT runs when the trigger fires, so it is not a row change here."""
        function = (
            "CREATE FUNCTION log_widget() RETURNS trigger AS $$ BEGIN "
            f"INSERT INTO {APP}_widget_log VALUES (NEW.id); RETURN NEW; END $$ LANGUAGE plpgsql;"
        )
        self.build(change={"0002_change": f'migrations.RunSQL("{function}"),'})
        self.assertEqual(self.rules(), ["raw-sql"])

    def sql_rules(self, sql: str) -> list[str]:
        self.build(change={"0002_change": f'migrations.RunSQL("{sql}"),'})
        return self.rules()

    def test_a_do_block_runs_with_the_migration_so_its_statements_are_read(self) -> None:
        """Unlike a function body: read as one, a drop wrapped in DO came out additive."""
        block = f"DO $$ BEGIN ALTER TABLE {APP}_widget DROP COLUMN note; END $$;"
        self.assertEqual(self.sql_rules(block), ["column-drop", "raw-sql"])

    def test_a_statement_behind_a_condition_in_a_do_block_is_read_too(self) -> None:
        block = f"DO LANGUAGE plpgsql $do$ BEGIN IF to_regclass('x') IS NULL THEN DROP TABLE {APP}_widget; END IF; END $do$;"
        self.assertEqual(self.sql_rules(block), ["raw-sql", "table-drop"])

    def test_a_column_dropped_without_the_word_column_is_still_a_drop(self) -> None:
        """PostgreSQL takes ``DROP note`` as it takes ``DROP COLUMN note``."""
        self.assertEqual(self.sql_rules(f"ALTER TABLE {APP}_widget DROP note"), ["column-drop", "raw-sql"])

    def test_dropping_something_that_is_not_a_column_is_not_a_column_drop(self) -> None:
        sql = f"ALTER TABLE {APP}_widget DROP CONSTRAINT widget_name_key, ALTER COLUMN note DROP NOT NULL"
        self.assertEqual(self.sql_rules(sql), ["raw-sql"])

    def test_not_null_is_seen_past_a_comma_inside_the_column_type(self) -> None:
        """Cut at the first comma, ``numeric(10,2) NOT NULL`` lost its NOT NULL."""
        sql = f"ALTER TABLE {APP}_widget ADD COLUMN price numeric(10,2) NOT NULL"
        self.assertEqual(self.sql_rules(sql), ["not-null-add", "raw-sql"])

    def test_each_action_of_one_alter_table_is_judged(self) -> None:
        sql = f"ALTER TABLE {APP}_widget ADD COLUMN price numeric(10,2) NOT NULL DEFAULT 0, DROP note"
        self.assertEqual(self.sql_rules(sql), ["column-drop", "raw-sql"])

    def test_adding_a_column_with_a_default_and_dropping_the_default_is_a_not_null_add(self) -> None:
        """What Django does for an AddField, written by hand: old code's INSERTs then get no value for it."""
        sql = (
            f"ALTER TABLE {APP}_widget ADD COLUMN size integer NOT NULL DEFAULT 0; "
            f"ALTER TABLE {APP}_widget ALTER COLUMN size DROP DEFAULT"
        )
        self.assertEqual(self.sql_rules(sql), ["not-null-add", "raw-sql"])

    def test_dropping_the_default_of_a_nullable_column_the_sql_added_is_additive(self) -> None:
        sql = (
            f"ALTER TABLE {APP}_widget ADD COLUMN size integer DEFAULT 0; "
            f"ALTER TABLE {APP}_widget ALTER COLUMN size DROP DEFAULT"
        )
        self.assertEqual(self.sql_rules(sql), ["raw-sql"])

    def test_dropping_the_default_of_a_column_running_code_names_is_additive(self) -> None:
        """Django names every field it knows in an INSERT, so the release never relied on that default."""
        self.assertEqual(self.sql_rules(f"ALTER TABLE {APP}_widget ALTER COLUMN name DROP DEFAULT"), ["raw-sql"])

    def test_a_squash_beside_the_migrations_it_replaces_is_not_judged(self) -> None:
        """A database that ran the originals never runs the squash, whatever its operations look like."""
        self.build(
            change={
                "0002_squash": textwrap.dedent(f"""\
                    from django.db import migrations


                    class Migration(migrations.Migration):
                        replaces = [("{APP}", "0001_widget")]
                        dependencies = []
                        operations = [
                            migrations.RemoveField(model_name="widget", name="note"),
                        ]
                    """),
            },
        )
        self.assertEqual(self.rules("0002_squash"), [])

    def test_an_operation_the_check_does_not_know_is_reported(self) -> None:
        self.build(change={"0002_change": 'SomethingHandMade(model_name="widget"),'})
        self.assertEqual(self.rules(), ["unknown-operation"])

    def test_operations_built_at_run_time_are_reported_not_passed(self) -> None:
        self.build(
            change={
                "0002_change": textwrap.dedent("""\
                    from django.db import migrations


                    class Migration(migrations.Migration):
                        dependencies = DEPENDENCIES
                        operations = [migrations.RunSQL(statement) for statement in STATEMENTS]
                    """),
            },
        )
        self.assertEqual(self.rules(), ["unreadable"])

    def test_operations_summed_from_lists_in_the_class_are_read(self) -> None:
        """``operations = []`` then ``operations += part`` once read as an empty list, hiding every operation."""
        self.build(
            change={
                "0002_change": textwrap.dedent(f"""\
                    from django.db import migrations, models


                    class Migration(migrations.Migration):
                        dependencies = DEPENDENCIES
                        part = [
                            {NOT_NULL_SIZE}
                        ]
                        operations = []
                        operations += part
                    """),
            },
        )
        self.assertEqual(self.rules(), ["not-null-add"])


class AcknowledgementTest(SafetyCase):
    def test_a_reasoned_acknowledgement_lets_a_breaking_migration_through(self) -> None:
        """Breaking is sometimes the decision. The file has to say so, and why."""
        reason = "only the importer inserts here, and it is stopped for the upgrade"
        self.build(change={"0002_change": f"# migration-safety: ok not-null-add ({reason})\n{NOT_NULL_SIZE}"})
        report = self.reports()["0002_change"]
        self.assertEqual(report.verdict, "not additive, acknowledged")
        self.assertEqual(report.acknowledged, {(9, "not-null-add"): reason})

    def test_an_acknowledgement_covers_the_operation_under_it_and_no_other(self) -> None:
        """A branch is folded into one migration, so a later commit adds its column to the file that has the comment."""
        owner = 'migrations.AddField(model_name="widget", name="owner_code", field=models.CharField(max_length=20)),'
        self.build(
            change={
                "0002_change": f"# migration-safety: ok not-null-add (the importer is stopped)\n{NOT_NULL_SIZE}\n{owner}",
            },
        )
        report = self.reports()["0002_change"]
        self.assertEqual(
            [(finding.subject, report.level(finding)) for finding in report.findings],
            [("AddField widget.size", "acknowledged"), ("AddField widget.owner_code", cms.BREAKING)],
        )
        self.assertEqual(report.verdict, "not additive")

    def test_an_acknowledgement_that_is_not_above_its_operation_covers_nothing_and_says_so(self) -> None:
        nullable = 'migrations.AddField(model_name="widget", name="colour", field=models.TextField(null=True)),'
        self.build(
            change={
                "0002_change": f"# migration-safety: ok not-null-add (somewhere above)\n{nullable}\n{NOT_NULL_SIZE}",
            },
        )
        report = self.reports()["0002_change"]
        self.assertEqual(self.rules(), ["unused-acknowledgement", "not-null-add"])
        self.assertEqual(report.verdict, "not additive")

    def test_an_acknowledgement_after_the_operation_on_its_line_does_not_cover_the_next_one(self) -> None:
        """The next line of code after a trailing comment is the following operation, which it was not written for."""
        owner = 'migrations.AddField(model_name="widget", name="owner_code", field=models.CharField(max_length=20)),'
        self.build(change={"0002_change": f"{NOT_NULL_SIZE}  # migration-safety: ok not-null-add (trailing)\n{owner}"})
        report = self.reports()["0002_change"]
        self.assertEqual(report.acknowledged, {})
        self.assertEqual(self.rules(), ["not-null-add", "unused-acknowledgement", "not-null-add"])

    def test_acknowledging_one_rule_does_not_cover_another(self) -> None:
        self.build(change={"0002_change": f"# migration-safety: ok column-drop (not what this does)\n{NOT_NULL_SIZE}"})
        self.assertEqual(self.reports()["0002_change"].verdict, "not additive")

    def test_an_acknowledgement_without_a_reason_fails(self) -> None:
        self.build(change={"0002_change": f"# migration-safety: ok not-null-add\n{NOT_NULL_SIZE}"})
        self.assertEqual(self.rules(), ["bad-acknowledgement", "not-null-add"])
        self.assertEqual(self.reports()["0002_change"].verdict, "not additive")

    def test_an_acknowledgement_of_a_rule_that_does_not_exist_fails(self) -> None:
        """A typo in the rule would otherwise read as an acknowledgement that covers nothing."""
        self.build(change={"0002_change": f"# migration-safety: ok not-nul-add (a typo)\n{NOT_NULL_SIZE}"})
        self.assertIn("bad-acknowledgement", self.rules())

    def test_one_acknowledgement_covers_every_column_its_statement_drops(self) -> None:
        """One RunSQL is one operation: its findings share a line, and the comment above it is about all of them."""
        drop = f'migrations.RunSQL("ALTER TABLE {APP}_widget DROP COLUMN note, DROP COLUMN name"),'
        self.build(change={"0002_change": f"# migration-safety: ok column-drop (nothing reads either)\n{drop}"})
        self.assertEqual(self.reports()["0002_change"].verdict, "not additive, acknowledged")


class TablesTest(SafetyCase):

    """Which tables a later job should fill before it times the migration: the ones whose size decides the cost."""

    def tables(self, name: str = "0002_change") -> set[str]:
        return self.reports()[name].tables

    def test_an_index_names_the_table_it_is_built_on(self) -> None:
        index = 'migrations.AddIndex(model_name="widget", index=models.Index(fields=["note"], name="widget_note")),'
        self.build(change={"0002_change": index})
        self.assertEqual(self.tables(), {f"{APP}_widget"})

    def test_a_table_with_its_own_name_is_named_by_it(self) -> None:
        """Meta.db_table is what the database calls it, and the name a job has to fill."""
        gadget = (
            'migrations.CreateModel(name="Gadget", fields=[("id", models.BigAutoField(primary_key=True)), '
            '("size", models.IntegerField(null=True))], options={"db_table": "legacy_gadgets"}),'
        )
        index = 'migrations.AddIndex(model_name="gadget", index=models.Index(fields=["size"], name="gadget_size")),'
        self.build(released={"0001_widget": WIDGET, "0002_gadget": gadget}, change={"0003_change": index})
        self.assertEqual(self.tables("0003_change"), {"legacy_gadgets"})

    def test_raw_sql_names_the_tables_it_rewrites_and_indexes(self) -> None:
        sql = (
            f'migrations.RunSQL("UPDATE {APP}_widget SET note = 1; '
            f"CREATE INDEX widget_note ON {APP}_widget (note); "
            'ALTER TABLE other_table ALTER COLUMN size TYPE bigint"),'
        )
        self.build(change={"0002_change": sql})
        self.assertEqual(self.tables(), {f"{APP}_widget", "other_table"})

    def test_a_python_data_migration_names_no_table(self) -> None:
        """What it touches is decided when it runs, so the job falls back to the tables it always fills."""
        self.build(change={"0002_change": "migrations.RunPython(backfill),"})
        self.assertTrue(self.reports()["0002_change"].scales)
        self.assertEqual(self.tables(), set())

    def test_a_change_whose_cost_does_not_grow_with_the_table_names_none(self) -> None:
        """A NOT NULL column with a default breaks old inserts, but adding it is instant at any size."""
        self.build(change={"0002_change": NOT_NULL_SIZE})
        self.assertEqual(self.rules(), ["not-null-add"])
        self.assertEqual(self.tables(), set())

    def test_a_table_created_since_the_release_is_not_named(self) -> None:
        """It holds no rows wherever this is deployed, so there is nothing to fill or to wait for."""
        gadget = (
            'migrations.CreateModel(name="Gadget", fields=[("id", models.BigAutoField(primary_key=True)), '
            '("size", models.IntegerField(null=True))]),'
        )
        index = 'migrations.AddIndex(model_name="gadget", index=models.Index(fields=["size"], name="gadget_size")),'
        self.build(merged={"0002_gadget": gadget}, change={"0003_change": index})
        self.assertEqual(self.tables("0003_change"), set())


class EditedReleasedTest(SafetyCase):
    def test_an_edit_to_a_released_migration_is_a_caution_and_is_not_judged_again(self) -> None:
        """Its operations ran long ago: judging them would report history, not this change."""
        self.build(
            released={"0001_widget": WIDGET, "0002_drop": 'migrations.RemoveField(model_name="widget", name="note"),'},
            change={},
        )
        self.changed = {"0002_drop"}
        self.assertEqual(self.rules("0002_drop"), ["edited-released"])


@unittest.skipUnless(shutil.which("git"), "git is not installed here")
class CommandLineTest(SafetyCase):
    def setUp(self) -> None:
        super().setUp()
        self.git("init", "-q", "-b", "master")

    def git(self, *arguments: str) -> None:
        subprocess.run(
            ["git", *arguments],  # noqa: S607 -- git from PATH, in a throwaway repository
            cwd=self.repo,
            check=True,
            capture_output=True,
            env={**os.environ, **GIT_ENV},
        )

    def commit(self, message: str) -> None:
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", message)

    def build(
        self,
        *,
        change: dict[str, str],
        released: dict[str, str] | None = None,
        merged: dict[str, str] | None = None,
        commit: bool = True,
    ) -> None:
        """The same three groups as a ``master`` line, a ``dev`` line and a feature branch."""
        self.write({"0001_widget": WIDGET} if released is None else released)
        self.commit("released")
        self.git("switch", "-q", "-c", "dev")
        self.write(merged or {})
        self.commit("merged since the release")
        self.git("switch", "-q", "-c", "feature")
        self.write(change)
        if commit:
            self.commit("the change")

    def cli(self, *arguments: str, env: dict[str, str] | None = None) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        argv = ["--dir", str(self.directory), "--base", "dev", "--released", "master", *arguments]
        with mock.patch.dict(os.environ, env or {}), redirect_stdout(out), redirect_stderr(err):
            # A developer's shell may itself be a GitHub runner's: only the variables a test sets count.
            for variable in ("GITHUB_ACTIONS", "GITHUB_OUTPUT", "GITHUB_STEP_SUMMARY"):
                if variable not in (env or {}):
                    os.environ.pop(variable, None)
            code = cms.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_a_breaking_migration_exits_1_and_says_how_to_split_it(self) -> None:
        self.build(change={"0002_change": 'migrations.RemoveField(model_name="widget", name="note"),'})
        code, out, _ = self.cli()
        self.assertEqual(code, 1)
        self.assertIn(f"{APP}.0002_change: NOT ADDITIVE", out)
        self.assertIn("Split it across two releases", out)

    def test_the_release_is_read_from_its_own_line_not_from_the_base(self) -> None:
        """Merged to dev is not released: a table that only dev has is still unknown to running code."""
        gadget = 'migrations.CreateModel(name="Gadget", fields=[("id", models.BigAutoField(primary_key=True))]),'
        self.build(
            merged={"0002_gadget": gadget},
            change={"0003_change": NOT_NULL_SIZE.replace('"widget"', '"gadget"')},
        )
        code, out, _ = self.cli()
        self.assertEqual(code, 0)
        self.assertIn(f"{APP}.0003_change: ADDITIVE", out)
        self.assertNotIn("0002_gadget", out)

    def test_an_acknowledged_migration_exits_0_and_shows_the_reason(self) -> None:
        self.build(
            change={"0002_change": f"# migration-safety: ok not-null-add (the importer is stopped)\n{NOT_NULL_SIZE}"},
        )
        code, out, _ = self.cli()
        self.assertEqual(code, 0)
        self.assertIn("acknowledged: the importer is stopped", out)

    def test_an_advisory_run_reports_the_same_and_exits_0(self) -> None:
        self.build(change={"0002_change": NOT_NULL_SIZE})
        code, out, _ = self.cli("--advisory")
        self.assertEqual(code, 0)
        self.assertIn("NOT ADDITIVE", out)

    def test_cautions_alone_exit_0(self) -> None:
        self.build(change={"0002_change": "migrations.RunPython(backfill),"})
        code, out, _ = self.cli()
        self.assertEqual(code, 0)
        self.assertIn("ADDITIVE, WITH CAUTIONS", out)

    def test_a_change_with_no_migration_exits_0(self) -> None:
        self.build(change={})
        code, out, _ = self.cli()
        self.assertEqual(code, 0)
        self.assertIn("no new or changed migrations", out)

    def test_a_migration_not_committed_yet_is_checked(self) -> None:
        """The local run, before the first commit, is where a split is cheapest to make."""
        self.build(change={"0002_change": NOT_NULL_SIZE}, commit=False)
        self.assertEqual(self.cli()[0], 1)

    def test_an_edited_migration_is_checked_like_a_new_one(self) -> None:
        """Changed means added or edited: an edit to a file the base already has is picked up too."""
        self.build(
            merged={
                "0002_merged": 'migrations.AddField(model_name="widget", name="size", field=models.IntegerField(null=True)),',
            },
            change={},
        )
        (self.directory / "0002_merged.py").write_text(source("0001_widget", NOT_NULL_SIZE), encoding="utf-8")
        self.commit("edit a migration that dev already has")
        code, out, _ = self.cli()
        self.assertEqual(code, 1)
        self.assertIn("not-null-add", out)

    def test_a_missing_release_ref_is_an_error_not_a_pass(self) -> None:
        """Without the release there is nothing to compare with, and exit 0 would read as additive."""
        self.build(change={"0002_change": NOT_NULL_SIZE})
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cms.main(["--dir", str(self.directory), "--base", "dev", "--released", "origin/no-such-line"])
        self.assertEqual(code, 2)
        self.assertIn("origin/no-such-line", err.getvalue())

    def test_a_release_line_without_migrations_is_an_error_not_a_pass(self) -> None:
        """With nothing released every table looks new, so a wrong ref would call every migration additive."""
        self.build(released={}, change={"0001_widget": WIDGET, "0002_change": NOT_NULL_SIZE})
        code, _, err = self.cli()
        self.assertEqual(code, 2)
        self.assertIn("master has no migrations", err)

    def test_the_tables_worth_filling_are_published(self) -> None:
        index = 'migrations.AddIndex(model_name="widget", index=models.Index(fields=["note"], name="widget_note")),'
        self.build(change={"0002_change": index})
        output = self.repo / "output.txt"
        code, _, _ = self.cli(env={"GITHUB_ACTIONS": "true", "GITHUB_OUTPUT": str(output)})
        self.assertEqual(code, 0)
        self.assertIn(f"tables={APP}_widget", output.read_text(encoding="utf-8").splitlines())

    def test_a_named_migration_is_judged_whatever_git_says_changed(self) -> None:
        self.build(merged={"0002_merged": NOT_NULL_SIZE}, change={})
        code, out, _ = self.cli("0002_merged")
        self.assertEqual(code, 1)
        self.assertIn("not-null-add", out)

    def test_on_github_it_annotates_the_line_and_publishes_outputs(self) -> None:
        """The outputs are what a later job reads to decide whether to time the migration on a large database."""
        self.build(change={"0002_change": f"{NOT_NULL_SIZE}\nmigrations.RunPython(backfill),"})
        output, summary = self.repo / "output.txt", self.repo / "summary.md"
        env = {"GITHUB_ACTIONS": "true", "GITHUB_OUTPUT": str(output), "GITHUB_STEP_SUMMARY": str(summary)}
        code, out, _ = self.cli(env=env)
        self.assertEqual(code, 1)
        self.assertIn(f"::error file={MIGRATIONS}/0002_change.py,line=8,title=Migration safety%3A not-null-add::", out)
        self.assertIn(
            f"::warning file={MIGRATIONS}/0002_change.py,line=9,title=Migration safety%3A data-migration::", out,
        )
        self.assertEqual(
            output.read_text(encoding="utf-8").splitlines(),
            ["verdict=not-additive", "scale-sensitive=true", "migrations=0002_change", "tables="],
        )
        self.assertIn(f"| `{APP}.0002_change` | not additive | yes |", summary.read_text(encoding="utf-8"))

    def test_an_advisory_run_on_github_warns_and_calls_nothing_an_error(self) -> None:
        """GitHub shows an error annotation as a failed check on that line, and an advisory run fails nothing."""
        self.build(change={"0002_change": f"{NOT_NULL_SIZE}\nmigrations.RunPython(backfill),"})
        output = self.repo / "output.txt"
        code, out, _ = self.cli("--advisory", env={"GITHUB_ACTIONS": "true", "GITHUB_OUTPUT": str(output)})
        self.assertEqual(code, 0)
        self.assertNotIn("::error", out)
        self.assertIn(
            f"::warning file={MIGRATIONS}/0002_change.py,line=8,title=Migration safety%3A not-null-add::", out,
        )
        self.assertIn(
            f"::notice file={MIGRATIONS}/0002_change.py,line=9,title=Migration safety%3A data-migration::", out,
        )
        # The verdict a later job reads is the same one a failing run would publish.
        self.assertIn("verdict=not-additive", output.read_text(encoding="utf-8").splitlines())

    def test_migrations_another_repository_holds_are_annotated_on_the_file_that_brought_them_in(self) -> None:
        """A pin move: the pull request has no such migration file, so an annotation on its path lands nowhere."""
        self.build(change={"0002_change": NOT_NULL_SIZE})
        pin = self.repo / "oss-pin"
        pin.write_text("# The commit CI builds.\n#\n0123456789abcdef\n", encoding="utf-8")
        code, out, _ = self.cli("--advisory", "--annotate-on", str(pin), env={"GITHUB_ACTIONS": "true"})
        self.assertEqual(code, 0)
        self.assertIn(
            f"::warning file={pin.as_posix()},line=3,title=Migration safety%3A not-null-add::"
            f"{APP}.0002_change, line 8: AddField widget.size. ",
            out,
        )
        self.assertNotIn(f"file={MIGRATIONS}", out)

    def test_an_advisory_run_still_exits_2_when_it_could_not_check(self) -> None:
        """Advisory covers what the check found. A check that did not run has found nothing, and says so."""
        self.build(change={"0002_change": NOT_NULL_SIZE})
        code, _, err = self.cli("--advisory", "--released", "no-such-ref")
        self.assertEqual(code, 2)
        self.assertIn("error:", err)


# The repository's own history: every file is readable, and a real drop is judged as one.
class RealMigrationsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.migrations = cms.load_migrations(REAL_MIGRATIONS)
        cls.order = cms.replay_order(cls.migrations)

    def test_every_real_migration_is_read(self) -> None:
        """A shape the reader cannot follow must come out as a finding, never as an exception."""
        results = cms.analyze(self.migrations, self.migrations, [], APP)
        self.assertEqual(set(results), set(self.migrations))

    def test_the_field_rules_are_reached_on_the_real_history(self) -> None:
        """
        With nothing released every table counts as new, and no AddField, AlterField, RemoveField or
        RenameField is ever judged. Releasing the first two thirds puts the rest through those rules,
        so a shape they cannot follow fails here and not on somebody's pull request.
        """
        cut = len(self.order) * 2 // 3
        results = cms.analyze(self.migrations, self.order[cut:], self.order[:cut], APP)
        self.assertEqual(set(results), set(self.order[cut:]))
        reached = {finding.rule for findings in results.values() for finding in findings}
        self.assertLessEqual({"not-null-add", "index-not-concurrent", "type-change"}, reached)

    def test_retiring_and_dropping_a_column_in_one_migration_is_still_a_drop(self) -> None:
        """0293 removes the field from the model and drops the column together: the release before it read it."""
        name = "0293_remove_usercontactinfo_ui_use_tailwind"
        released = self.order[: self.order.index(name)]
        rules = [finding.rule for finding in cms.analyze(self.migrations, {name}, released, APP)[name]]
        self.assertEqual(rules, ["column-drop", "raw-sql"])


if __name__ == "__main__":
    unittest.main()
