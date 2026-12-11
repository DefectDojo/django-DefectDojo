#!/usr/bin/env python3
"""
Say whether the migrations a change adds can be applied while the previous release still runs.

An upgrade migrates the database first and replaces the running application afterwards, so for
a while the previous release's code runs against the new schema. A migration is *additive* when
that code cannot tell the difference: a new table, a nullable column, a column the database fills
in by itself. It is *not additive* when that code breaks: a column it still selects is dropped or
renamed, or a column it has never heard of refuses its INSERTs.

For every migration a change adds or edits, each operation is reported as one of:

``breaking``  The previous release's code fails against the result. The report says how to split
              the change across releases. The exit status is 1 until the change is reworked or the
              migration acknowledges it (below). With ``--advisory``, which is how CI runs it, it
              is a warning on the migration's line and the exit status stays 0.
``caution``   It cannot be judged from the file (a data migration, hand-written SQL), or it costs
              time and locks in proportion to the table (a plain index build, a type change).
              Reported, never fatal.

"The previous release" is a git ref (``--released``, default ``origin/master``). A table or column
that no migration on that ref created is unknown to running code, so anything may be done to it.
A column that a released migration already removed from the model, leaving it in the database, can
be dropped, because no running code reads it any more. That is what lets a change split over two
releases pass on its second half, and what fails it while both halves sit in one release.

To acknowledge a breaking operation, when breaking it is the decision, put a comment on the line
above it that names the rule and gives a reason::

    # migration-safety: ok not-null-add (only the nightly task inserts here, and it retries)
    migrations.AddField(model_name="widget", name="size", field=models.IntegerField(default=0)),

It covers that operation and no other: a second one the same rule reports needs a comment of its own.

Standalone, like check_migration_leaves.py: ``ast`` and ``git`` only, no Django and no database.
The file is the same in the open source and the Pro repository, and finds whichever migrations
directory the checkout has.

Usage::

    python3 scripts/check_migration_safety.py                  # this branch against origin/dev
    python3 scripts/check_migration_safety.py --base HEAD^1    # CI, on a pull request's merge commit
    python3 scripts/check_migration_safety.py --advisory       # warn only: exit 0 whatever is found
    python3 scripts/check_migration_safety.py 0373_drop_x      # these migrations, whatever git says

    # A pin move: migrations another checkout holds, reported on the line of this repository's pin.
    python3 scripts/check_migration_safety.py --dir dev/open_source/dojo/db_migrations --annotate-on .github/oss-pin
"""

from __future__ import annotations

import argparse
import ast
import io
import os
import re
import subprocess
import sys
import tokenize
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, NamedTuple

if TYPE_CHECKING:
    from collections.abc import Iterable, Sequence

REPO_ROOT = Path(__file__).resolve().parents[1]
# The Pro plugin's migrations, then open source's. A checkout has one of them.
MIGRATION_DIR_CANDIDATES = (REPO_ROOT / "dojo-pro" / "pro" / "migrations", REPO_ROOT / "dojo" / "db_migrations")

BREAKING = "breaking"
CAUTION = "caution"


class Rule(NamedTuple):
    level: str
    # The cost grows with the table, so the migration is worth timing on a large database.
    scales: bool
    advice: str


RULES = {
    "column-drop": Rule(
        BREAKING,
        scales=False,
        advice=(
            "Running code names this column in every query on the model, so those queries fail once it is gone. "
            "Split it across two releases. Release 1: remove the field from the model and keep the column, with "
            "SeparateDatabaseAndState(state_operations=[RemoveField(...)], database_operations=[]). If the column "
            "is NOT NULL with no database default, make it nullable in that migration so the new code can still "
            "insert. Release 2: drop the column with RunSQL."
        ),
    ),
    "table-drop": Rule(
        BREAKING,
        scales=False,
        advice=(
            "Running code still queries this table. Split it across two releases. Release 1: delete the model and "
            "keep the table, with SeparateDatabaseAndState(state_operations=[DeleteModel(...)], "
            "database_operations=[]). Release 2: drop the table with RunSQL."
        ),
    ),
    "column-rename": Rule(
        BREAKING,
        scales=False,
        advice=(
            "Running code still uses the old column name. Rename only the attribute and keep the column (set "
            "db_column to the old name: no database change), or split it across three releases: add the new "
            "column and write both, then backfill and read the new one, then drop the old one."
        ),
    ),
    "table-rename": Rule(
        BREAKING,
        scales=False,
        advice=(
            "Running code still queries the old table name. Keep the table name with Meta.db_table (no database "
            "change), or split it across releases: create the new table and write both, move the reads, then "
            "drop the old one."
        ),
    ),
    "not-null-add": Rule(
        BREAKING,
        scales=False,
        advice=(
            "Running code inserts rows without naming this column, and Django removes the column's DEFAULT once "
            "the existing rows are filled, so those inserts fail with a NOT NULL violation until the old code is "
            "gone. Give the field db_default= next to default= (the database then fills it for the old code), or "
            "add it with null=True now and tighten it in a later release."
        ),
    ),
    "set-not-null": Rule(
        BREAKING,
        scales=True,
        advice=(
            "Running code can still write NULL to this column. Split it across two releases. Release 1: stop "
            "writing NULL and backfill the existing rows. Release 2: this change."
        ),
    ),
    "type-narrowing": Rule(
        BREAKING,
        scales=True,
        advice=(
            "Running code can still write values longer than the new limit, and those writes then fail. Split it "
            "across two releases. Release 1: enforce the new limit in code. Release 2: narrow the column."
        ),
    ),
    "bad-acknowledgement": Rule(
        BREAKING,
        scales=False,
        advice=(
            "Write it as `# migration-safety: ok <rule>[, <rule>] (<reason>)` on the line above the operation "
            "it is about, with a rule this check reports and a reason."
        ),
    ),
    "type-change": Rule(
        CAUTION,
        scales=True,
        advice=(
            "The column type may change. PostgreSQL can rewrite the whole table under an exclusive lock, and "
            "running code has to be able to read and write the new type. Check the SQL with sqlmigrate."
        ),
    ),
    "index-not-concurrent": Rule(
        CAUTION,
        scales=True,
        advice=(
            "Builds an index while blocking writes to a table that already holds rows. On a large table use "
            "AddIndexConcurrently in a migration with atomic = False."
        ),
    ),
    "constraint-add": Rule(
        CAUTION,
        scales=True,
        advice=(
            "Checks every existing row under a lock, and running code is not written to respect it yet: a write "
            "that breaks the constraint fails. Confirm the existing rows and the running code already comply, or "
            "add it NOT VALID and validate it in a later migration (AddConstraintNotValid, ValidateConstraint)."
        ),
    ),
    "data-migration": Rule(
        CAUTION,
        scales=True,
        advice=(
            "Runs against existing rows during the upgrade, so its run time grows with the table. A static check "
            "cannot judge it: confirm it leaves every row readable by running code, and time it on a large "
            "database."
        ),
    ),
    "raw-sql": Rule(
        CAUTION,
        scales=True,
        advice=(
            "Hand-written SQL is read by pattern only (drops, renames, type changes, plain index builds, row "
            "changes). Review the rest by hand."
        ),
    ),
    "field-altered": Rule(
        CAUTION,
        scales=True,
        advice="A field attribute this check does not model changed. Check the SQL with sqlmigrate.",
    ),
    "unknown-operation": Rule(
        CAUTION,
        scales=True,
        advice="This check does not know the operation, so it was not judged. Review it by hand.",
    ),
    "unreadable": Rule(
        CAUTION,
        scales=True,
        advice="This is built when the migration runs, so it could not be read and was not judged.",
    ),
    "edited-released": Rule(
        CAUTION,
        scales=False,
        advice=(
            "This migration is already released. A database that applied it never runs it again, so the edit "
            "reaches new installs only, and the two then differ. Put the change in a new migration."
        ),
    ),
    "unused-acknowledgement": Rule(
        CAUTION,
        scales=False,
        advice=(
            "An acknowledgement covers one operation: the one that starts on the next line of code, when it "
            "reports that rule. This one covers nothing. Put it on a line of its own directly above the "
            "operation, or delete it."
        ),
    ),
}
# The rules about the comments themselves: there is nothing in them to acknowledge.
NOT_ACKNOWLEDGEABLE = frozenset({"bad-acknowledgement", "unused-acknowledgement"})

# Positional parameters, in order, of the operations this check reads arguments from.
OPERATION_ARGS = {
    "CreateModel": ("name", "fields", "options", "bases", "managers"),
    "DeleteModel": ("name",),
    "RenameModel": ("old_name", "new_name"),
    "AlterModelTable": ("name", "table"),
    "AlterModelOptions": ("name", "options"),
    "AlterUniqueTogether": ("name", "unique_together"),
    "AlterIndexTogether": ("name", "index_together"),
    "AddField": ("model_name", "name", "field"),
    "RemoveField": ("model_name", "name"),
    "AlterField": ("model_name", "name", "field"),
    "RenameField": ("model_name", "old_name", "new_name"),
    "AddIndex": ("model_name", "index"),
    "AddConstraint": ("model_name", "constraint"),
    "RunSQL": ("sql", "reverse_sql", "state_operations"),
    "RunPython": ("code", "reverse_code"),
    "SeparateDatabaseAndState": ("database_operations", "state_operations"),
}
# Operations whose first argument is the model, under the keyword ``name``.
MODEL_OPERATIONS = frozenset(
    {"CreateModel", "DeleteModel", "AlterModelTable", "AlterModelOptions", "AlterUniqueTogether", "AlterIndexTogether"},
)
# Nothing running code depends on goes away, and no existing row is checked or rewritten.
ADDITIVE_OPERATIONS = frozenset(
    {
        "CreateModel",
        "AlterModelOptions",
        "AlterModelManagers",
        "AlterModelTableComment",
        "RemoveIndex",
        "RemoveIndexConcurrently",
        "RenameIndex",
        "RemoveConstraint",
        "AddIndexConcurrently",
        "AddConstraintNotValid",
        "ValidateConstraint",
        "AddTrigger",
        "RemoveTrigger",
        "CreateExtension",
        "BloomExtension",
        "BtreeGinExtension",
        "BtreeGistExtension",
        "CITextExtension",
        "CryptoExtension",
        "HStoreExtension",
        "TrigramExtension",
        "UnaccentExtension",
        "CreateCollation",
    },
)
KNOWN_OPERATIONS = ADDITIVE_OPERATIONS | frozenset(OPERATION_ARGS)

# Field keywords Django changes without touching the database.
NO_DATABASE_EFFECT = frozenset(
    {
        "auto_now",
        "auto_now_add",
        "blank",
        "choices",
        "db_comment",
        "decoder",
        "default",
        "editable",
        "encoder",
        "error_messages",
        "help_text",
        "limit_choices_to",
        "on_delete",
        "related_name",
        "related_query_name",
        "serialize",
        "storage",
        "upload_to",
        "validators",
        "verbose_name",
    },
)
# Field keywords judge_alter reads one by one. A change to any other keyword is a "field-altered".
JUDGED_KEYWORDS = frozenset({"max_length", "max_digits", "decimal_places", "null", "unique", "db_index", "db_column"})
EMPTY_TOGETHER = frozenset({"None", "set()", "()", "[]", "{}"})

STATE_ONLY, DATABASE_ONLY, BOTH = "state", "database", "both"

ACKNOWLEDGEMENT = re.compile(r"#\s*migration-safety:\s*(.*)$")
ACKNOWLEDGEMENT_BODY = re.compile(r"ok\s+([a-z-]+(?:\s*,\s*[a-z-]+)*)\s*\((.*\S.*)\)\s*$")

IDENTIFIER = r'(?:"?\w+"?\.)?"?(\w+)"?'
SQL_COMMENT = re.compile(r"--[^\n]*|/\*.*?\*/", re.DOTALL)
DOLLAR_QUOTED = re.compile(r"\$(\w*)\$(.*?)\$\1\$", re.DOTALL)
# What sits in front of a DO block's body, back to the start of its statement.
DO_BLOCK = re.compile(r"(?:^|;)\s*DO\s+(?:LANGUAGE\s+\w+\s+)?$", re.IGNORECASE)
# Where a statement this check reads starts, past the BEGIN, IF ... THEN or LOOP a DO block puts in front.
SQL_COMMAND = re.compile(
    r"\b(?:ALTER\s+TABLE|DROP\s+TABLE|CREATE\s+(?:UNIQUE\s+)?INDEX|UPDATE|DELETE|INSERT|TRUNCATE|MERGE)\b",
    re.IGNORECASE,
)
NOT_A_COLUMN = frozenset({"CONSTRAINT", "PRIMARY", "UNIQUE", "CHECK", "FOREIGN", "EXCLUDE"})


# git could not answer: a ref is missing, or the directory is not in a repository.
class GitError(Exception):
    pass


class Finding(NamedTuple):
    rule: str
    line: int
    # What it is about, e.g. "AddField finding.widget_count".
    subject: str
    # Anything particular to this occurrence.
    detail: str = ""
    # The table it works on, when the operation names one. A later job fills it before timing the migration.
    table: str = ""


@dataclass
class Field:
    # The class as the migration writes it, e.g. "models.CharField".
    cls: str
    # keyword -> its source text: enough to tell two definitions apart.
    kwargs: dict[str, str]
    # Running code knows the column: a released migration added it.
    released: bool

    def flag(self, keyword: str) -> bool:
        return self.kwargs.get(keyword) == "True"

    @property
    def _kind(self) -> str:
        return self.cls.rsplit(".", 1)[-1]

    @property
    def is_relation(self) -> bool:
        return self._kind in {"ForeignKey", "OneToOneField"}

    @property
    def has_no_column(self) -> bool:
        """A many-to-many relation lives in a table of its own (tagulous's TagField is one)."""
        return self._kind in {"ManyToManyField", "TagField"}

    def column(self, name: str) -> str:
        explicit = self.kwargs.get("db_column")
        if explicit:
            try:
                return str(ast.literal_eval(explicit))
            except (ValueError, SyntaxError):
                return explicit
        return f"{name}_id" if self.is_relation else name


@dataclass
class Model:
    # Running code knows the table: a released migration created it.
    released: bool
    # Meta.db_table, when the model sets it.
    table: str | None = None
    # Unmanaged or a proxy: Django leaves the database alone for it.
    untouched: bool = False
    fields: dict[str, Field] = field(default_factory=dict)


# The models as the migrations read so far leave them, and what they retired on the way.
@dataclass
class State:
    app_label: str
    models: dict[str, Model] = field(default_factory=dict)
    # (table, column) -> (migration, released): removed from the model, left in the database.
    retired_columns: dict[tuple[str, str], tuple[str, bool]] = field(default_factory=dict)
    retired_tables: dict[str, tuple[str, bool]] = field(default_factory=dict)

    def table(self, name: str, model: Model | None) -> str:
        return (model.table if model else None) or f"{self.app_label}_{name}"

    def by_table(self, table: str) -> Model | None:
        return next((model for name, model in self.models.items() if self.table(name, model) == table), None)

    def column_in_use(self, table: str, column: str) -> tuple[bool, str]:
        """Whether running code reads or writes the column, and how that is known."""
        model = self.by_table(table)
        if model is not None:
            if not model.released:
                return False, "its table was created since the last release"
            for name, candidate in model.fields.items():
                if candidate.column(name) == column:
                    return candidate.released, "" if candidate.released else "added since the last release"
        retired = self.retired_columns.get((table, column))
        if retired is not None:
            return _retirement(retired)
        return True, "no model field maps to it, so it is assumed to be in use"

    def inserts_name(self, table: str, column: str) -> bool:
        """Whether running code names the column when it inserts: a field it was built with maps to it."""
        model = self.by_table(table)
        return model is not None and any(
            candidate.released and candidate.column(name) == column for name, candidate in model.fields.items()
        )

    def table_in_use(self, table: str) -> tuple[bool, str]:
        """Whether running code queries the table, and how that is known."""
        model = self.by_table(table)
        if model is not None:
            return model.released, "" if model.released else "created since the last release"
        retired = self.retired_tables.get(table)
        if retired is not None:
            return _retirement(retired)
        return True, "no model maps to it, so it is assumed to be in use"


def _retirement(retired: tuple[str, bool]) -> tuple[bool, str]:
    migration, released = retired
    if released:
        return False, f"retired by {migration}, which is released"
    return True, (
        f"retired by {migration}, which is not released yet: hold this until a release that contains it has shipped"
    )


@dataclass
class Migration:
    name: str
    path: Path
    source: str
    # Same-app parents only: the order the state is replayed in.
    dependencies: tuple[str, ...]
    replaces: tuple[str, ...]
    # None when the list is built at run time.
    operations: list[ast.expr] | None
    operations_line: int
    # Module-level NAME = <expression>, for SQL and names kept in a constant.
    constants: dict[str, ast.expr]
    # Operation classes the file defines itself -> the class each one extends.
    local_bases: dict[str, str]

    def kind(self, call: ast.Call) -> str:
        """The operation's class name, followed through the file's own subclasses to Django's."""
        name = _tail(call.func)
        for _ in range(8):
            if name in KNOWN_OPERATIONS or name not in self.local_bases:
                break
            name = self.local_bases[name]
        return name

    def text(self, node: ast.expr | None, depth: int = 0) -> str | None:
        """The string a node evaluates to, when that can be read without running anything."""
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        if isinstance(node, ast.Name) and node.id in self.constants and depth < 8:
            return self.text(self.constants[node.id], depth + 1)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left, right = self.text(node.left, depth + 1), self.text(node.right, depth + 1)
            return None if left is None or right is None else left + right
        return None

    def name_of(self, node: ast.expr | None) -> str | None:
        text = self.text(node)
        return None if text is None else text.lower()

    def sql(self, node: ast.expr | None, depth: int = 0) -> str | None:
        """RunSQL's ``sql``: a string, or a list of strings and ``(sql, params)`` pairs."""
        if isinstance(node, ast.Name) and node.id in self.constants and depth < 8:
            return self.sql(self.constants[node.id], depth + 1)
        if isinstance(node, (ast.List, ast.Tuple)):
            parts = [
                self.text(element.elts[0] if isinstance(element, (ast.List, ast.Tuple)) and element.elts else element)
                for element in node.elts
            ]
            return None if any(part is None for part in parts) else ";\n".join(parts)
        return self.text(node)


def _tail(node: ast.expr) -> str:
    """``migrations.AddField`` -> ``AddField``."""
    if isinstance(node, ast.Attribute):
        return node.attr
    return getattr(node, "id", "")


def _flatten(node: ast.expr | None, names: dict[str, ast.expr] | None = None, depth: int = 0) -> list[ast.expr] | None:
    """
    A list's elements, through ``[...] + [...]`` and names bound to lists; None when it is built at run time.

    ``names`` are the assignments a bare name may refer to (the Migration class's own, then the module's).
    """
    if isinstance(node, (ast.List, ast.Tuple)):
        return list(node.elts)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _flatten(node.left, names, depth + 1), _flatten(node.right, names, depth + 1)
        return None if left is None or right is None else left + right
    if isinstance(node, ast.Name) and names and node.id in names and depth < 32:
        return _flatten(names[node.id], names, depth + 1)
    return None


def _class_assignments(body: Iterable[ast.stmt]) -> tuple[dict[str, ast.expr], dict[str, int]]:
    """
    What each name in the Migration class ends up bound to, and the line that bound it.

    ``operations = []`` followed by ``operations += part`` is read as the sum; anything else done to a
    list (``operations.extend(...)``) leaves it bound to that call, which no reader can follow.
    """
    bound: dict[str, ast.expr] = {}
    lines: dict[str, int] = {}
    for statement in body:
        if isinstance(statement, ast.Assign):
            for target in statement.targets:
                if isinstance(target, ast.Name):
                    bound[target.id], lines[target.id] = statement.value, statement.lineno
        elif isinstance(statement, ast.AugAssign) and isinstance(statement.target, ast.Name):
            name = statement.target.id
            summed = isinstance(statement.op, ast.Add) and name in bound
            bound[name] = (
                ast.BinOp(left=bound[name], op=ast.Add(), right=statement.value) if summed else statement.value
            )
        elif isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Call):
            owner = getattr(statement.value.func, "value", None)
            if isinstance(owner, ast.Name) and owner.id in bound:
                bound[owner.id] = statement.value
    return bound, lines


def _references(node: ast.expr | None, app_label: str) -> tuple[str, ...]:
    """The same-app names in a ``[("app", "name"), ...]`` literal."""
    names = []
    for element in _flatten(node) or []:
        if isinstance(element, ast.Tuple) and len(element.elts) == 2:
            app, name = element.elts
            if isinstance(app, ast.Constant) and isinstance(name, ast.Constant) and app.value == app_label:
                names.append(str(name.value))
    return tuple(names)


def parse_migration(path: Path, app_label: str) -> Migration:
    source = path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(path))
    constants: dict[str, ast.expr] = {}
    local_bases: dict[str, str] = {}
    attributes: dict[str, ast.expr] = {}
    lines: dict[str, int] = {}
    for node in tree.body:
        if isinstance(node, ast.Assign):
            constants.update({target.id: node.value for target in node.targets if isinstance(target, ast.Name)})
        elif isinstance(node, ast.ClassDef) and node.name == "Migration":
            attributes, lines = _class_assignments(node.body)
        elif isinstance(node, ast.ClassDef) and node.bases:
            local_bases[node.name] = _tail(node.bases[0])
    return Migration(
        name=path.stem,
        path=path,
        source=source,
        dependencies=_references(attributes.get("dependencies"), app_label),
        replaces=_references(attributes.get("replaces"), app_label),
        operations=_flatten(attributes.get("operations"), {**constants, **attributes}),
        operations_line=lines.get("operations", 1),
        constants=constants,
        local_bases=local_bases,
    )


def load_migrations(directory: Path) -> dict[str, Migration]:
    app_label = directory.parent.name
    return {
        path.stem: parse_migration(path, app_label)
        for path in sorted(directory.glob("*.py"))
        if path.name != "__init__.py"
    }


def replay_order(migrations: dict[str, Migration]) -> list[str]:
    """Parents before children. A cycle is the graph check's to report: here it is only broken."""
    waiting = {name: {parent for parent in m.dependencies if parent in migrations} for name, m in migrations.items()}
    ordered: list[str] = []
    while waiting:
        ready = sorted(name for name, parents in waiting.items() if not parents) or sorted(waiting)[:1]
        for name in ready:
            del waiting[name]
        for parents in waiting.values():
            parents.difference_update(ready)
        ordered.extend(ready)
    return ordered


def _arguments(call: ast.Call, kind: str) -> dict[str, ast.expr]:
    arguments = dict(zip(OPERATION_ARGS.get(kind, ()), call.args, strict=False))
    arguments.update({keyword.arg: keyword.value for keyword in call.keywords if keyword.arg})
    return arguments


def _read_field(node: ast.expr | None, *, released: bool) -> Field | None:
    if not isinstance(node, ast.Call):
        return None
    kwargs = {keyword.arg: ast.unparse(keyword.value) for keyword in node.keywords if keyword.arg}
    return Field(cls=ast.unparse(node.func), kwargs=kwargs, released=released)


def _options(node: ast.expr | None) -> dict[str, ast.expr]:
    if not isinstance(node, ast.Dict):
        return {}
    return {
        key.value: value for key, value in zip(node.keys, node.values, strict=True) if isinstance(key, ast.Constant)
    }


def _is_false(node: ast.expr | None) -> bool:
    return isinstance(node, ast.Constant) and node.value is False


def _is_true(node: ast.expr | None) -> bool:
    return isinstance(node, ast.Constant) and node.value is True


def apply_to_state(
    kind: str,
    arguments: dict[str, ast.expr],
    state: State,
    migration: Migration,
    *,
    released: bool,
    state_only: bool,
) -> None:
    """Record what the operation does to the models. What it does to the database is judge()'s."""
    model_key = "name" if kind in MODEL_OPERATIONS or kind == "DeleteModel" else "model_name"
    model_name = migration.name_of(arguments.get(model_key))
    if kind == "RenameModel":
        old, new = migration.name_of(arguments.get("old_name")), migration.name_of(arguments.get("new_name"))
        if old in state.models and new:
            state.models[new] = state.models.pop(old)
        return
    if model_name is None:
        return
    if kind == "CreateModel":
        options = _options(arguments.get("options"))
        model = Model(
            released=released,
            table=migration.text(options.get("db_table")),
            untouched=_is_false(options.get("managed")) or _is_true(options.get("proxy")),
        )
        for entry in _flatten(arguments.get("fields")) or []:
            if isinstance(entry, ast.Tuple) and len(entry.elts) == 2:
                name, definition = migration.text(entry.elts[0]), _read_field(entry.elts[1], released=released)
                if name and definition:
                    model.fields[name] = definition
        state.models[model_name] = model
        return
    model = state.models.get(model_name)
    if model is None:
        return
    if kind == "DeleteModel":
        if state_only:
            state.retired_tables[state.table(model_name, model)] = (migration.name, released)
        del state.models[model_name]
    elif kind == "AlterModelTable":
        model.table = migration.text(arguments.get("table"))
    elif kind == "AlterModelOptions":
        options = _options(arguments.get("options"))
        if "managed" in options:
            model.untouched = _is_false(options["managed"])
    elif kind == "AddField":
        name, definition = migration.text(arguments.get("name")), _read_field(arguments.get("field"), released=released)
        if name and definition:
            model.fields[name] = definition
    elif kind == "RemoveField":
        name = migration.text(arguments.get("name"))
        removed = model.fields.pop(name, None) if name else None
        if removed is not None and state_only:
            key = (state.table(model_name, model), removed.column(name))
            state.retired_columns[key] = (migration.name, released)
    elif kind == "AlterField":
        name = migration.text(arguments.get("name"))
        before = model.fields.get(name) if name else None
        definition = _read_field(arguments.get("field"), released=before.released if before else released)
        if name and definition:
            model.fields[name] = definition
    elif kind == "RenameField":
        old, new = migration.text(arguments.get("old_name")), migration.text(arguments.get("new_name"))
        if old in model.fields and new:
            model.fields[new] = model.fields.pop(old)


def judge_alter(before: Field | None, after: Field, name: str, line: int, subject: str) -> list[Finding]:
    """What an AlterField changes in the database, read from the two definitions."""
    if before is None:
        return [Finding("field-altered", line, subject, "its earlier definition was not found")]
    findings = []
    changed = {
        keyword
        for keyword in before.kwargs.keys() | after.kwargs.keys()
        if before.kwargs.get(keyword) != after.kwargs.get(keyword)
    } - NO_DATABASE_EFFECT
    if before.cls != after.cls:
        findings.append(Finding("type-change", line, subject, f"{before.cls} becomes {after.cls}"))
    elif "max_length" in changed:
        old, new = before.kwargs.get("max_length", ""), after.kwargs.get("max_length", "")
        if not (old.isdigit() and new.isdigit()):
            findings.append(
                Finding("type-change", line, subject, f"max_length {old or 'unset'} becomes {new or 'unset'}"),
            )
        elif int(new) < int(old) and before.released:
            findings.append(Finding("type-narrowing", line, subject, f"max_length {old} becomes {new}"))
        # A longer varchar is a catalog change: no rewrite, and every value running code writes still fits.
    if changed & {"max_digits", "decimal_places"}:
        findings.append(Finding("type-change", line, subject, "the numeric precision changes"))
    if before.flag("null") and not after.flag("null") and before.released:
        findings.append(Finding("set-not-null", line, subject))
    if after.flag("unique") and not before.flag("unique"):
        findings.append(Finding("constraint-add", line, subject, "the column becomes unique"))
    if after.flag("db_index") and not before.flag("db_index"):
        findings.append(Finding("index-not-concurrent", line, subject, "the column gets an index"))
    # Naming the column it already has (db_column="<the current name>") changes nothing.
    if before.column(name) != after.column(name) and before.released:
        findings.append(Finding("column-rename", line, subject, f"{before.column(name)} becomes {after.column(name)}"))
    unjudged = sorted(changed - JUDGED_KEYWORDS)
    if unjudged:
        findings.append(Finding("field-altered", line, subject, f"changed: {', '.join(unjudged)}"))
    return findings


def sql_statements(sql: str) -> list[str]:
    """
    The statements that run when the migration does, each on one line.

    A dollar-quoted body is a ``DO`` block, a function body or a string. Only the ``DO`` block runs
    with the migration, so its statements are kept, each from its SQL command on. The other two are
    dropped: a function's statements run when it is called.
    """
    text = SQL_COMMENT.sub(" ", sql)

    def body(quoted: re.Match[str]) -> str:
        if not DO_BLOCK.search(text, 0, quoted.start()):
            return " "
        commands = (SQL_COMMAND.search(part) for part in quoted.group(2).split(";"))
        return ";" + ";".join(found.string[found.start() :] for found in commands if found) + ";"

    return [" ".join(raw.split()) for raw in DOLLAR_QUOTED.sub(body, text).split(";")]


def split_actions(text: str) -> list[str]:
    """ALTER TABLE's actions: split on the commas outside parentheses, so ``numeric(10,2)`` stays whole."""
    actions, depth, start = [], 0, 0
    for index, character in enumerate(text):
        if character == "(":
            depth += 1
        elif character == ")":
            depth -= 1
        elif character == "," and depth <= 0:
            actions.append(text[start:index])
            start = index + 1
    actions.append(text[start:])
    return [action.strip() for action in actions]


def judge_sql(node: ast.expr | None, line: int, state: State, migration: Migration) -> list[Finding]:
    """Hand-written SQL, by pattern: what it drops, renames, retypes, indexes and rewrites."""
    if node is None or ast.unparse(node).endswith("RunSQL.noop"):
        return []
    sql = migration.sql(node)
    if sql is None:
        return [Finding("raw-sql", line, "RunSQL", "the SQL is built when the migration runs and was not read")]
    findings: list[Finding] = []
    safe: list[str] = []

    def judged(rule: str, what: str, verdict: tuple[bool, str], table: str) -> None:
        in_use, why = verdict
        if in_use:
            findings.append(Finding(rule, line, f"RunSQL {what}", why, table))
        else:
            safe.append(f"{what} ({why})")

    # (table, column) -> NOT NULL, for the columns this SQL adds itself.
    added: dict[tuple[str, str], bool] = {}

    for statement in sql_statements(sql):
        upper = statement.upper()
        alter = re.match(rf"ALTER TABLE (?:IF EXISTS )?(?:ONLY )?{IDENTIFIER} ?(.*)", statement, re.IGNORECASE)
        if alter:
            table, rest = alter.group(1).lower(), alter.group(2)
            if re.match(r"RENAME TO\b", rest, re.IGNORECASE):
                judged("table-rename", f"renames {table}", state.table_in_use(table), table)
            elif not re.match(r"RENAME CONSTRAINT\b", rest, re.IGNORECASE):
                renamed = re.match(rf"RENAME (?:COLUMN )?{IDENTIFIER} TO\b", rest, re.IGNORECASE)
                if renamed:
                    column = renamed.group(1).lower()
                    judged("column-rename", f"renames {table}.{column}", state.column_in_use(table, column), table)
            for action in split_actions(rest):
                # PostgreSQL does not require the word COLUMN, in a drop or in an add.
                dropped = re.match(rf"DROP (?:COLUMN )?(?:IF EXISTS )?{IDENTIFIER}", action, re.IGNORECASE)
                if dropped and not re.match(r"DROP CONSTRAINT\b", action, re.IGNORECASE):
                    column = dropped.group(1).lower()
                    judged("column-drop", f"drops {table}.{column}", state.column_in_use(table, column), table)
                if re.match(r"ADD CONSTRAINT\b", action, re.IGNORECASE) and "NOT VALID" not in action.upper():
                    what = f"RunSQL adds a constraint to {table}"
                    findings.append(Finding("constraint-add", line, what, table=table))
                new = re.match(rf"ADD (?:COLUMN )?(?:IF NOT EXISTS )?{IDENTIFIER}(.*)", action, re.IGNORECASE)
                if new and new.group(1).upper() not in NOT_A_COLUMN:
                    column, definition = new.group(1).lower(), new.group(2).upper()
                    added[table, column] = "NOT NULL" in definition
                    if "NOT NULL" in definition and "DEFAULT" not in definition:
                        judged("not-null-add", f"adds {table}.{column}", state.table_in_use(table), table)
                altered = re.match(rf"ALTER (?:COLUMN )?{IDENTIFIER} (.*)", action, re.IGNORECASE)
                if altered is None:
                    continue
                column, change = altered.group(1).lower(), altered.group(2).upper()
                if re.match(r"(?:SET DATA )?TYPE\b", change):
                    findings.append(Finding("type-change", line, f"RunSQL retypes {table}.{column}", table=table))
                elif change.startswith("SET NOT NULL"):
                    added[table, column] = True
                    what = f"sets {table}.{column} NOT NULL"
                    judged("set-not-null", what, state.column_in_use(table, column), table)
                elif change.startswith("DROP DEFAULT") and added.get((table, column), True):
                    # What Django does after an AddField, written by hand: the column keeps NOT NULL and
                    # loses the value that satisfied it. Only code that names the column can still insert.
                    if not state.inserts_name(table, column):
                        what = f"drops the DEFAULT of {table}.{column}"
                        judged("not-null-add", what, state.table_in_use(table), table)
            continue
        dropped = re.match(r"DROP TABLE (?:IF EXISTS )?(.+?)(?: CASCADE| RESTRICT)?$", statement, re.IGNORECASE)
        if dropped:
            for name in dropped.group(1).split(","):
                table = re.sub(r'^.*\.|"', "", name.strip()).lower()
                judged("table-drop", f"drops {table}", state.table_in_use(table), table)
        elif re.match(r"CREATE (?:UNIQUE )?INDEX\b", upper) and "CONCURRENTLY" not in upper:
            indexed = re.search(rf"\bON (?:ONLY )?{IDENTIFIER}", statement, re.IGNORECASE)
            table = indexed.group(1).lower() if indexed else ""
            findings.append(Finding("index-not-concurrent", line, "RunSQL builds an index", table=table))
        elif re.match(r"(UPDATE|DELETE|INSERT|TRUNCATE|MERGE)\b", upper) or (
            upper.startswith("WITH ") and re.search(r"\b(UPDATE|DELETE FROM|INSERT INTO)\b", upper)
        ):
            written = re.search(
                rf"\b(?:UPDATE|DELETE FROM|INSERT INTO) (?:ONLY )?{IDENTIFIER}",
                statement,
                re.IGNORECASE,
            )
            table = written.group(1).lower() if written else ""
            findings.append(Finding("data-migration", line, "RunSQL changes rows", table=table))
    findings.append(Finding("raw-sql", line, "RunSQL", "; ".join(safe)))
    return findings


def _model_argument(kind: str) -> str:
    return "old_name" if kind == "RenameModel" else "name" if kind in MODEL_OPERATIONS else "model_name"


def operation_table(kind: str, arguments: dict[str, ast.expr], state: State, migration: Migration) -> str:
    """The table a model or field operation works on, by the name it has before the operation runs."""
    if kind not in OPERATION_ARGS or kind in {"RunSQL", "RunPython", "SeparateDatabaseAndState"}:
        return ""
    model_name = migration.name_of(arguments.get(_model_argument(kind)))
    return state.table(model_name, state.models.get(model_name)) if model_name else ""


def judge(
    kind: str,
    arguments: dict[str, ast.expr],
    call: ast.Call,
    state: State,
    migration: Migration,
) -> list[Finding]:
    """What the operation does to a database that the previous release's code is still using."""
    line = call.lineno
    if kind in ADDITIVE_OPERATIONS:
        return []
    if kind == "RunPython":
        code = ast.unparse(arguments["code"]) if "code" in arguments else "?"
        return [] if code.endswith("RunPython.noop") else [Finding("data-migration", line, f"RunPython({code})")]
    if kind == "RunSQL":
        return judge_sql(arguments.get("sql"), line, state, migration)
    if kind not in OPERATION_ARGS:
        return [Finding("unknown-operation", line, ast.unparse(call.func))]

    model_name = migration.name_of(arguments.get(_model_argument(kind)))
    if model_name is None:
        return [Finding("unreadable", line, f"{kind}: the model name")]
    model = state.models.get(model_name)
    if model is not None and (model.untouched or not model.released):
        # Running code never touches the table, and it holds no rows yet (or Django leaves it alone).
        return []
    table = state.table(model_name, model)

    if kind == "DeleteModel":
        return [Finding("table-drop", line, f"DeleteModel {model_name}")]
    if kind == "RenameModel":
        pinned = model is not None and model.table is not None
        return [] if pinned else [Finding("table-rename", line, f"RenameModel {model_name}")]
    if kind == "AlterModelTable":
        unchanged = (migration.text(arguments.get("table")) or f"{state.app_label}_{model_name}") == table
        return [] if unchanged else [Finding("table-rename", line, f"AlterModelTable {model_name}")]
    if kind in {"AlterUniqueTogether", "AlterIndexTogether"}:
        value = arguments.get("unique_together" if kind == "AlterUniqueTogether" else "index_together")
        if value is None or ast.unparse(value) in EMPTY_TOGETHER:
            return []
        rule = "constraint-add" if kind == "AlterUniqueTogether" else "index-not-concurrent"
        return [Finding(rule, line, f"{kind} {model_name}")]
    if kind == "AddIndex":
        return [Finding("index-not-concurrent", line, f"AddIndex {model_name}")]
    if kind == "AddConstraint":
        return [Finding("constraint-add", line, f"AddConstraint {model_name}")]

    field_name = migration.text(arguments.get("old_name" if kind == "RenameField" else "name"))
    if field_name is None:
        return [Finding("unreadable", line, f"{kind} {model_name}: the field name")]
    subject = f"{kind} {model_name}.{field_name}"
    existing = model.fields.get(field_name) if model else None

    if kind == "RemoveField":
        if existing is not None:
            return [Finding("column-drop", line, subject)] if existing.released else []
        for column in (field_name, f"{field_name}_id"):
            if (table, column) in state.retired_columns:
                in_use, why = state.column_in_use(table, column)
                return [Finding("column-drop", line, subject, why)] if in_use else []
        return [Finding("column-drop", line, subject, "the field was not found, so it is assumed to be in use")]
    if kind == "RenameField":
        if existing is not None and (not existing.released or "db_column" in existing.kwargs):
            # Unknown to running code, or the column name is pinned and only the attribute moves.
            return []
        return [Finding("column-rename", line, subject)]

    definition = _read_field(arguments.get("field"), released=True)
    if definition is None:
        return [Finding("unreadable", line, f"{subject}: the field definition")]
    if kind == "AlterField":
        return judge_alter(existing, definition, field_name, line, subject)
    # AddField
    if definition.has_no_column:
        return []
    findings = []
    if not definition.flag("null") and "db_default" not in definition.kwargs and not definition.flag("primary_key"):
        findings.append(Finding("not-null-add", line, subject))
    indexed = definition.is_relation and definition.kwargs.get("db_index") != "False"
    if indexed or definition.flag("db_index") or definition.flag("unique"):
        findings.append(Finding("index-not-concurrent", line, subject, "the new column gets an index"))
    return findings


def _walk(
    operations: Iterable[ast.expr],
    mode: str,
    state: State,
    migration: Migration,
    findings: list[Finding] | None,
    *,
    released: bool,
) -> None:
    """Judge each operation against the state before it, then apply it, in the file's order."""
    for node in operations:
        if not isinstance(node, ast.Call):
            if findings is not None:
                findings.append(Finding("unreadable", node.lineno, ast.unparse(node)[:80]))
            continue
        kind = migration.kind(node)
        arguments = _arguments(node, kind)
        if kind == "SeparateDatabaseAndState":
            for key, inner in (("database_operations", DATABASE_ONLY), ("state_operations", STATE_ONLY)):
                value = arguments.get(key)
                listed = _flatten(value) if value is not None else []
                _walk([value] if listed is None else listed, inner, state, migration, findings, released=released)
            continue
        if mode != STATE_ONLY and findings is not None:
            table = operation_table(kind, arguments, state, migration)
            judged = judge(kind, arguments, node, state, migration)
            findings.extend(found._replace(table=found.table or table) for found in judged)
        if kind == "RunSQL":
            listed = _flatten(arguments.get("state_operations")) or []
            _walk(listed, STATE_ONLY, state, migration, findings, released=released)
        elif mode != DATABASE_ONLY:
            apply_to_state(kind, arguments, state, migration, released=released, state_only=mode == STATE_ONLY)


def analyze(
    migrations: dict[str, Migration],
    targets: Iterable[str],
    released: Iterable[str],
    app_label: str,
) -> dict[str, list[Finding]]:
    """
    Findings for each target migration, in replay order.

    ``released`` names the migrations the running code was built with. Every other migration is
    read too, for the state it leaves, but only the targets are judged.
    """
    targets, released = set(targets), set(released)
    state = State(app_label)
    results: dict[str, list[Finding]] = {}
    for name in replay_order(migrations):
        migration = migrations[name]
        if migration.replaces and any(replaced in migrations for replaced in migration.replaces):
            # A squash next to what it replaces. The originals are the ones replayed, and a database that
            # ran them never runs the squash, so there is nothing in it for running code to meet.
            if name in targets:
                results[name] = []
            continue
        is_released = name in released
        findings: list[Finding] | None = None
        if name in targets:
            findings = results.setdefault(name, [])
            if is_released:
                findings.append(Finding("edited-released", 1, name))
                findings = None
        if migration.operations is None:
            if findings is not None:
                findings.append(Finding("unreadable", migration.operations_line, "operations"))
            continue
        _walk(migration.operations, BOTH, state, migration, findings, released=is_released)
    return {name: sorted(set(found), key=lambda f: (f.line, f.rule, f.subject)) for name, found in results.items()}


def acknowledgements(
    source: str,
    findings: Iterable[Finding],
) -> tuple[dict[tuple[int, str], str], list[Finding]]:
    """
    What a migration's comments acknowledge, as ``(line, rule) -> reason``, and the comments that acknowledge nothing.

    A comment covers the operation that starts on the next line of code, and only the rules it names.
    Anywhere-in-the-file would let a comment written for one column cover the next one a later commit
    adds to the same migration.
    """
    reported = {(finding.line, finding.rule) for finding in findings}
    acknowledged: dict[tuple[int, str], str] = {}
    problems: list[Finding] = []
    # (the comment's line, its text, its rules, its reason), until the code they sit above is reached.
    waiting: list[tuple[int, str, list[str], str]] = []

    def settle(line: int | None) -> None:
        for comment_line, comment, rules, reason in waiting:
            covered = [rule for rule in rules if (line, rule) in reported]
            acknowledged.update({(line, rule): reason for rule in covered})
            if not covered:
                why = f"no operation on the next line of code reports {', '.join(rules)}"
                problems.append(Finding("unused-acknowledgement", comment_line, comment, why))
        waiting.clear()

    for token in tokenize.generate_tokens(io.StringIO(source).readline):
        if token.type in {tokenize.NL, tokenize.NEWLINE, tokenize.INDENT, tokenize.DEDENT}:
            continue
        marker = ACKNOWLEDGEMENT.match(token.string) if token.type == tokenize.COMMENT else None
        if marker is None:
            if token.type != tokenize.COMMENT:
                settle(None if token.type == tokenize.ENDMARKER else token.start[0])
            continue
        comment = token.string.strip()
        body = ACKNOWLEDGEMENT_BODY.match(marker.group(1))
        rules = [rule.strip() for rule in body.group(1).split(",")] if body else []
        unknown = [rule for rule in rules if rule not in RULES or rule in NOT_ACKNOWLEDGEABLE]
        if body is None or unknown:
            why = f"unknown rule: {', '.join(unknown)}" if unknown else "it has no rule or no reason"
            problems.append(Finding("bad-acknowledgement", token.start[0], comment, why))
        elif not token.line.lstrip().startswith("#"):
            # After code on the same line: the next line of code is the operation after the one it means.
            why = "it follows code on its line, so it is not above an operation"
            problems.append(Finding("unused-acknowledgement", token.start[0], comment, why))
        else:
            waiting.append((token.start[0], comment, rules, body.group(2).strip()))
    return acknowledged, problems


class Report(NamedTuple):
    migration: Migration
    findings: list[Finding]
    # (the operation's line, the rule) -> the reason its comment gives.
    acknowledged: dict[tuple[int, str], str]

    def reason(self, finding: Finding) -> str | None:
        return self.acknowledged.get((finding.line, finding.rule))

    def level(self, finding: Finding) -> str:
        level = RULES[finding.rule].level
        return "acknowledged" if level == BREAKING and self.reason(finding) is not None else level

    @property
    def verdict(self) -> str:
        levels = {self.level(finding) for finding in self.findings}
        if BREAKING in levels:
            return "not additive"
        if "acknowledged" in levels:
            return "not additive, acknowledged"
        return "additive, with cautions" if levels else "additive"

    @property
    def scales(self) -> bool:
        return any(RULES[finding.rule].scales for finding in self.findings)

    @property
    def tables(self) -> set[str]:
        """The tables whose size decides how long this migration takes."""
        return {finding.table for finding in self.findings if finding.table and RULES[finding.rule].scales}


def check(directory: Path, targets: Iterable[str], released: Iterable[str]) -> list[Report]:
    migrations = load_migrations(directory)
    reports = []
    for name, findings in analyze(migrations, targets, released, directory.parent.name).items():
        acknowledged, problems = acknowledgements(migrations[name].source, findings)
        reports.append(Report(migrations[name], sorted(findings + problems, key=lambda f: f.line), acknowledged))
    return reports


def _git(repo: Path, *arguments: str) -> str:
    result = subprocess.run(["git", "-C", str(repo), *arguments], capture_output=True, text=True, check=False)  # noqa: S607 -- git from PATH; the arguments are this file's and argparse's
    if result.returncode != 0:
        message = f"git {' '.join(arguments)}: {result.stderr.strip() or result.stdout.strip()}"
        raise GitError(message)
    return result.stdout


def _migration_names(paths: str, relative: str) -> set[str]:
    return {
        Path(path).stem
        for path in paths.splitlines()
        if path.endswith(".py") and Path(path).parent.as_posix() == relative and Path(path).name != "__init__.py"
    }


def changed_migrations(repo: Path, relative: str, base: str) -> set[str]:
    """Migrations added or edited since the branch left ``base``, the working tree included."""
    fork = _git(repo, "merge-base", base, "HEAD").strip()
    tracked = _git(repo, "diff", "--name-only", "--no-renames", "--diff-filter=AM", fork, "--", relative)
    untracked = _git(repo, "ls-files", "--others", "--exclude-standard", "--", relative)
    return _migration_names(tracked + untracked, relative)


def released_migrations(repo: Path, relative: str, ref: str) -> set[str]:
    return _migration_names(_git(repo, "ls-tree", "--name-only", ref, "--", f"{relative}/"), relative)


def _escape(text: str, *, attribute: bool = False) -> str:
    text = text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    return text.replace(":", "%3A").replace(",", "%2C") if attribute else text


def render_text(reports: Sequence[Report], released_ref: str, label: str) -> str:
    lines = [
        f"Migration safety: {len(reports)} migration(s) checked against {released_ref}, the code that keeps running during an upgrade.",
        "",
    ]
    for report in reports:
        lines.append(f"{label}.{report.migration.name}: {report.verdict.upper()}")
        advised: set[str] = set()
        for finding in report.findings:
            detail = f" ({finding.detail})" if finding.detail else ""
            lines.append(f"  line {finding.line}: {report.level(finding)}: {finding.rule}: {finding.subject}{detail}")
            if report.level(finding) == "acknowledged":
                lines.append(f"      acknowledged: {report.reason(finding)}")
            elif finding.rule not in advised:
                advised.add(finding.rule)
                lines.append(f"      {RULES[finding.rule].advice}")
        lines.append("")
    return "\n".join(lines)


def first_line(path: Path) -> int:
    """The first line of a file that is neither blank nor a comment: in a pin file, the pin."""
    if path.is_file():
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            if line.strip() and not line.lstrip().startswith("#"):
                return number
    return 1


def render_annotations(
    reports: Sequence[Report],
    repo: Path,
    *,
    advisory: bool = False,
    label: str = "",
    annotate_on: Path | None = None,
) -> list[str]:
    """
    One GitHub annotation per finding, on the migration's own line in the diff.

    ``annotate_on`` is for migrations another repository holds: the pull request's diff has no such
    file, so each finding goes on the line of the file that brought them in, and names its migration.

    An advisory run fails nothing, so it calls nothing an error: GitHub shows an error annotation
    as a failed check on that line. Each level moves down one instead.
    """
    commands = (
        {BREAKING: "warning", CAUTION: "notice", "acknowledged": "notice"}
        if advisory
        else {BREAKING: "error", CAUTION: "warning", "acknowledged": "notice"}
    )
    annotations = []
    for report in reports:
        own = annotate_on is None
        path = report.migration.path.relative_to(repo) if own else annotate_on
        for finding in report.findings:
            level = report.level(finding)
            detail = f" ({finding.detail})" if finding.detail else ""
            advice = (
                f"Acknowledged: {report.reason(finding)}" if level == "acknowledged" else RULES[finding.rule].advice
            )
            where = f"file={_escape(path.as_posix(), attribute=True)},line={finding.line if own else first_line(path)}"
            source = "" if own else f"{label}.{report.migration.name}, line {finding.line}: "
            title = _escape(f"Migration safety: {finding.rule}", attribute=True)
            message = _escape(f"{source}{finding.subject}{detail}. {advice}")
            annotations.append(f"::{commands[level]} {where},title={title}::{message}")
    return annotations


def render_summary(reports: Sequence[Report], released_ref: str, label: str) -> str:
    lines = [
        "## Migration safety",
        "",
        f"Checked against `{released_ref}`, the code that keeps running while an upgrade migrates the database.",
        "",
        "| Migration | Verdict | Worth timing on a large database |",
        "|---|---|---|",
    ]
    lines.extend(
        f"| `{label}.{report.migration.name}` | {report.verdict} | {'yes' if report.scales else 'no'} |"
        for report in reports
    )
    for report in reports:
        if not report.findings:
            continue
        lines.extend(["", f"### `{label}.{report.migration.name}`", ""])
        advised: set[str] = set()
        for finding in report.findings:
            level = report.level(finding)
            detail = f" ({finding.detail})" if finding.detail else ""
            lines.append(f"- **{level}** `{finding.rule}`, line {finding.line}: {finding.subject}{detail}")
            if level == "acknowledged":
                lines.append(f"  - Acknowledged: {report.reason(finding)}")
            elif finding.rule not in advised:
                advised.add(finding.rule)
                lines.append(f"  - {RULES[finding.rule].advice}")
    return "\n".join(lines) + "\n"


def _say(text: str, *, error: bool = False) -> None:
    (sys.stderr if error else sys.stdout).write(text + "\n")


def _append(variable: str, text: str) -> None:
    target = os.environ.get(variable)
    if target:
        with Path(target).open("a", encoding="utf-8") as handle:
            handle.write(text)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n", maxsplit=1)[0])
    parser.add_argument("migrations", nargs="*", help="migration names or files to judge, instead of asking git")
    parser.add_argument(
        "--base",
        default="origin/dev",
        help="the ref this change is compared with (default: %(default)s)",
    )
    parser.add_argument(
        "--released",
        default="origin/master",
        help="the ref the running code was built from (default: %(default)s)",
    )
    parser.add_argument("--dir", type=Path, help="the migrations directory (default: the one this checkout has)")
    parser.add_argument(
        "--advisory",
        action="store_true",
        help="warn, but exit 0 whatever is found (a check that could not run still exits 2)",
    )
    parser.add_argument(
        "--annotate-on",
        type=Path,
        metavar="FILE",
        help=(
            "on GitHub, put the annotations on this file's first line that is not a comment, not on the "
            "migrations: for migrations another repository holds, the file whose change brought them in"
        ),
    )
    options = parser.parse_args(argv)

    directory = options.dir or next((path for path in MIGRATION_DIR_CANDIDATES if path.is_dir()), None)
    if directory is None or not directory.is_dir():
        looked = options.dir or ", ".join(map(str, MIGRATION_DIR_CANDIDATES))
        _say(f"error: no migrations directory (looked for {looked})", error=True)
        return 2
    directory = directory.resolve()
    label = directory.parent.name
    try:
        repo = Path(_git(directory, "rev-parse", "--show-toplevel").strip()).resolve()
        relative = directory.relative_to(repo).as_posix()
        released = released_migrations(repo, relative, options.released)
        targets = {Path(name).stem for name in options.migrations} or changed_migrations(repo, relative, options.base)
    except GitError as error:
        _say(f"error: {error}", error=True)
        _say(f"Both {options.base} and {options.released} have to be in this clone. Fetch the missing one.", error=True)
        return 2
    if not released:
        # With nothing released every table looks new, and every migration would be called additive.
        _say(f"error: {options.released} has no migrations in {relative}. Is it the release line?", error=True)
        return 2

    reports = check(directory, targets, released) if targets else []
    missing = sorted(targets - {report.migration.name for report in reports})
    if missing:
        _say(f"error: no such migration in {relative}: {', '.join(missing)}", error=True)
        return 2
    if not reports:
        _say("Migration safety: no new or changed migrations.")
        _append("GITHUB_OUTPUT", "verdict=additive\nscale-sensitive=false\nmigrations=\ntables=\n")
        return 0

    _say(render_text(reports, options.released, label))
    if os.environ.get("GITHUB_ACTIONS") == "true":
        annotations = render_annotations(
            reports,
            repo,
            advisory=options.advisory,
            label=label,
            annotate_on=options.annotate_on,
        )
        _say("\n".join(annotations))
    _append("GITHUB_STEP_SUMMARY", render_summary(reports, options.released, label))
    failing = [report for report in reports if report.verdict == "not additive"]
    cautious = any(report.findings for report in reports)
    verdict = "not-additive" if failing else "caution" if cautious else "additive"
    scales = str(any(report.scales for report in reports)).lower()
    names = " ".join(report.migration.name for report in reports)
    tables = " ".join(sorted(set().union(*(report.tables for report in reports))))
    _append("GITHUB_OUTPUT", f"verdict={verdict}\nscale-sensitive={scales}\nmigrations={names}\ntables={tables}\n")

    if failing and options.advisory:
        _say("Advisory run: not additive, reported only.")
    elif failing:
        _say(
            "Not additive. Rework the migration as described above, or acknowledge the decision on the line "
            "above the operation: # migration-safety: ok <rule> (<reason>)",
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
