"""
Bulk tag operations for DefectDojo models.

These deliberately bypass django-tagulous's per-instance TagField API (and its
signal-driven count maintenance) to keep imports and bulk operations fast.
django-tagulous 2.2.x added its own batch-tagging support upstream, but we
keep maintaining this implementation ourselves rather than switching to it,
since it's tailored to DefectDojo's needs (Product tag-inheritance exclusion,
deterministic lock ordering to avoid deadlocks, minimal query counts).
"""

from __future__ import annotations

import functools
import logging
from collections.abc import Iterable

from django.conf import settings
from django.db import connection, connections, models, router, transaction
from django.dispatch import Signal
from django_tagulous.models.managers import TagRelatedManagerMixin
from django_tagulous.utils import parse_tags

from dojo.models import Product  # local import to avoid circulars at import time

logger = logging.getLogger(__name__)

# Sent after bulk_add_tags_to_instances, bulk_remove_tags_from_instances or bulk_add_tag_mapping wrote any through-table
# row. Those helpers send no m2m_changed, so this is how an app hears a tag change they made. Keyword arguments:
# ``instance_ids`` (the pks of the instances the call was given), ``tag_names`` (the names added or removed),
# ``tag_field_name`` and ``action`` ("add" or "remove"). ``sender`` is the model class. bulk_remove_all_tags sends
# nothing: its callers delete the instances.
bulk_tags_changed = Signal()


def _send_bulk_tags_changed(model_class, instances, tag_names, tag_field_name, action) -> None:
    bulk_tags_changed.send(
        sender=model_class,
        instance_ids=sorted({instance.pk for instance in instances}),
        tag_names=[str(name) for name in tag_names],
        tag_field_name=tag_field_name,
        action=action,
    )


# The order in which every writer creates missing tags. A new row holds its unique name until its transaction ends, so
# two callers creating the same names in opposite orders would deadlock on the unique index. Names that differ only in
# case are one tag, so they get one place, and as sorted() is stable the first spelling given is still the one stored.
TAG_NAME_ORDER = str.upper


def _stored_tags(tag_model, names, *, case_sensitive: bool, using: str | None = None) -> list[tuple[str, object]]:
    """Return ``(name as requested, stored tag)`` for every stored tag that matches one of ``names``, oldest first."""
    names = list(names)
    if case_sensitive:
        return [(tag.name, tag) for tag in tag_model.objects.using(using).filter(name__in=names).order_by("pk")]
    # Match each name the way tagulous does (name__iexact: UPPER("name"::text) = UPPER(%s)), which
    # the UPPER(name) index serves; LOWER(name) is served by no index and reads the whole tag table.
    # PostgreSQL upper-cases both sides: Python's str.upper() differs from it for some letters
    # ("ß", and letters newer than the database's Unicode tables), and would match other tags.
    return [
        (tag.requested_name, tag)
        for tag in tag_model.objects.raw(
            "SELECT t.*, requested.name AS requested_name"
            " FROM unnest(%s::text[]) AS requested(name)"
            f" JOIN {connection.ops.quote_name(tag_model._meta.db_table)} t"
            ' ON UPPER(t."name"::text) = UPPER(requested.name)'
            " ORDER BY t.id",
            [names],
            using=using,
        )
    ]


def _create_missing_tags(tag_model, names, *, case_sensitive: bool) -> dict[str, object]:
    """
    Create the tags of ``names``, which were not found, and return each by the name given.

    get_or_create calls model.save(), which lets tagulous generate the slug field. bulk_create bypasses save(), so the
    slug is never set, causing unique constraint failures.
    """
    created = {}
    for name in sorted(names, key=TAG_NAME_ORDER):
        if case_sensitive:
            created[name], _ = tag_model.objects.get_or_create(name=name, defaults={"protected": False})
        else:
            created[name], _ = tag_model.objects.get_or_create(
                name__iexact=name, defaults={"name": name, "protected": False},
            )
    return created


def lock_tag_rows(model_class, tag_field_name: str, *, add, remove) -> None:
    """
    Lock the rows of the tags a caller is about to ``add`` and ``remove``, in ascending id order.

    An add takes its rows in id order, but tagulous' ``remove()`` goes by name, and a remove and an add in one
    transaction can come back to a lower id. Another writer going the other way round then deadlocks (Postgres 40P01).
    The tags to add that do not exist are created first: a writer that only adds creates its missing tags and then
    updates the rows, so holding a row while waiting for a new name would deadlock with it too.

    Outside a transaction each step releases its rows before the next one, and a single row has no order, so neither
    costs a query. FOR NO KEY UPDATE is the lock the count UPDATE takes anyway.
    """
    names = {*add, *remove}
    if len(names) < 2:
        return
    tag_field = model_class._meta.get_field(tag_field_name)
    tag_model = tag_field.related_model
    db = router.db_for_write(tag_model)
    if not connections[db].in_atomic_block:
        return
    case_sensitive = tag_field.tag_options.case_sensitive
    stored = _stored_tags(tag_model, names, case_sensitive=case_sensitive, using=db)
    found = {name for name, _ in stored}
    created = _create_missing_tags(
        tag_model, [name for name in add if name not in found], case_sensitive=case_sensitive,
    )
    list(
        tag_model.objects.using(db)
        .select_for_update(no_key=True)
        .filter(pk__in={tag.pk for _, tag in stored} | {tag.pk for tag in created.values()})
        .order_by("pk")
        .values_list("pk", flat=True),
    )


def bulk_add_tags_to_instances(tag_or_tags, instances, tag_field_name: str = "tags", batch_size: int | None = None) -> int:
    """
    Efficiently add tag(s) to many model instances.

    - tags can be a single string, an iterable of strings or tag objects, or a Tagulous edit string
    - Works with QuerySet or list of instances
    - Does not (yet) enforce TagField max_count
    - Will clear the prefetch cache for the tag_field_name field to avoid stale results

    Returns the number of new relationships created across all provided tags.
    """
    # Resolve batch size from settings if not provided
    if batch_size is None:
        batch_size = getattr(settings, "TAG_BULK_ADD_BATCH_SIZE", 1000)

    # Convert QuerySet to list if needed
    if hasattr(instances, "model"):
        instances = list(instances)

    if not instances:
        return 0

    # Get model class and resolve TagField from first instance
    model_class = instances[0].__class__

    # Explicitly reject Product instances for now. Bulk tagging Products should
    # trigger tag inheritance propagation to child objects, which is normally
    # handled by m2m signals that this utility bypasses. To avoid partial
    # updates or surprising side effects, we disallow Products here. Use the
    # standard `.tags.add(...)` API or a dedicated propagation-aware helper.
    if model_class is Product:
        msg = "bulk_add_tags_to_instances: Product instances are not supported; use Product.tags.add() or a propagation-aware helper"
        raise ValueError(msg)

    try:
        tag_field = model_class._meta.get_field(tag_field_name)
    except Exception:
        msg = f"Model {model_class.__name__} does not have field '{tag_field_name}'"
        raise ValueError(msg)

    if not hasattr(tag_field, "tag_options"):
        msg = f"Field '{tag_field_name}' is not a TagField"
        raise ValueError(msg)

    tag_model = tag_field.related_model
    through_model = tag_field.remote_field.through

    # Normalize tags into a list of tag names
    tag_names = []
    try:
        if isinstance(tag_or_tags, str):
            space_delimiter = getattr(tag_field, "tag_options", None).space_delimiter if hasattr(tag_field, "tag_options") else False
            tag_names = parse_tags(tag_or_tags, space_delimiter=space_delimiter)
        elif isinstance(tag_or_tags, Iterable):
            tag_names = [getattr(t, "name", str(t)) for t in tag_or_tags]
        else:
            tag_names = [str(tag_or_tags)]
    except Exception:
        tag_names = [str(tag_or_tags)]

    total_created = 0

    # Resolve through model field names once
    through_fields = {f.name: f for f in through_model._meta.fields}
    source_field_name = None
    target_field_name = None
    for field_name, field in through_fields.items():
        if hasattr(field, "remote_field") and field.remote_field:
            if field.remote_field.model == model_class:
                source_field_name = field_name
            elif field.remote_field.model == tag_model:
                target_field_name = field_name

    # Query 1: ensure every tag exists, resolving each to its row up front.
    resolved_tags = []
    for single_tag_name in sorted(tag_names, key=TAG_NAME_ORDER):
        if not single_tag_name:
            continue
        if tag_field.tag_options.case_sensitive:
            tag, _ = tag_model.objects.get_or_create(
                name=single_tag_name,
                defaults={"name": single_tag_name, "protected": False},
            )
        else:
            tag, _ = tag_model.objects.get_or_create(
                name__iexact=single_tag_name,
                defaults={"name": single_tag_name, "protected": False},
            )
        resolved_tags.append(tag)

    # Apply the tags in ascending tag-id order. Each tag's batch loop issues a count
    # UPDATE that locks that tag's row (dojo_tagulous_<model>_tags); inside an import
    # the surrounding transaction holds that lock until commit. Two concurrent callers
    # adding an overlapping set of tags would otherwise lock those rows in the order
    # the tags were supplied and could take them in opposite orders, deadlocking
    # (Postgres 40P01). Sorting by tag id makes the lock sequence identical for every
    # caller so the cycle cannot form -- the same reasoning as bulk_remove_all_tags
    # (see #15486), applied to the add path.
    for tag in sorted(resolved_tags, key=lambda resolved_tag: resolved_tag.pk):
        # Process in batches to manage memory
        for i in range(0, len(instances), batch_size):
            batch_instances = instances[i:i + batch_size]

            with transaction.atomic():
                # Query 2: Find existing relationships in this batch
                batch_ids = [instance.pk for instance in batch_instances]
                existing_ids = set(
                    through_model.objects.filter(
                        **{target_field_name: tag.pk},
                    ).filter(
                        **{f"{source_field_name}__in": batch_ids},
                    ).values_list(source_field_name, flat=True),
                )

                # Find new instances that don't have this tag yet
                new_instances = [instance for instance in batch_instances if instance.pk not in existing_ids]

                if new_instances:
                    # Query 3: Bulk create new relationships
                    relationships = []
                    for instance in new_instances:
                        relationship_data = {
                            source_field_name: instance,
                            target_field_name: tag,
                        }
                        relationships.append(through_model(**relationship_data))

                    # Use ignore_conflicts=True to handle race conditions
                    actually_created = through_model.objects.bulk_create(
                        relationships,
                        ignore_conflicts=True,
                    )

                    # Count how many were actually created (Django 4.0+)
                    batch_created = (
                        len(actually_created)
                        if hasattr(actually_created, "__len__")
                        else len(new_instances)
                    )

                    total_created += batch_created

                    # Query 4: Update tag count
                    tag_model.objects.filter(pk=tag.pk).update(
                        count=models.F("count") + batch_created,
                    )

                    # Invalidate Django's prefetch cache for the tag relation on
                    # the affected instances so subsequent access reloads from DB.
                    # This avoids stale results when callers reuse the same
                    # in-memory objects after the bulk operation.
                    # It will result in a refresh from DB if the caller calls instance.tags
                    # In theory we could update the django-tagulous private cache of tags
                    # but that would create a bit of a tight link with tagulous internals.
                    for instance in new_instances:
                        prefetch_cache = getattr(instance, "_prefetched_objects_cache", None)
                        if prefetch_cache is not None:
                            prefetch_cache.pop(tag_field_name, None)

    if total_created:
        _send_bulk_tags_changed(model_class, instances, tag_names, tag_field_name, "add")
    return total_created


def bulk_remove_tags_from_instances(tag_or_tags, instances, tag_field_name: str = "tags", batch_size: int | None = None) -> int:
    """
    Efficiently remove tag(s) from many model instances.

    Symmetric to ``bulk_add_tags_to_instances``:

    - tag_or_tags: a single string, an iterable of strings or tag objects, or a Tagulous edit string.
    - instances: QuerySet or list of model instances of the same class.
    - tag_field_name: name of the TagField on the model (default: ``"tags"``).
    - Decrements ``tag.count`` for every removed (instance, tag) pair.
    - Deletes through-model rows in one DELETE per tag (or batched).
    - Clears Django prefetch caches on the input instances so subsequent access reloads from DB.

    Returns the total number of relationships removed across all provided tags.
    Tags that do not exist or are not currently associated with any instance are silently skipped.
    """
    if batch_size is None:
        batch_size = getattr(settings, "TAG_BULK_ADD_BATCH_SIZE", 1000)

    if hasattr(instances, "model"):
        instances = list(instances)

    if not instances:
        return 0

    model_class = instances[0].__class__

    # Mirror the Product safety check from bulk_add_tags_to_instances. Removing
    # tags from a Product would normally trigger inheritance propagation via
    # m2m_changed signals; this helper bypasses signals, so disallow it.
    if model_class is Product:
        msg = "bulk_remove_tags_from_instances: Product instances are not supported; use Product.tags.remove() or a propagation-aware helper"
        raise ValueError(msg)

    try:
        tag_field = model_class._meta.get_field(tag_field_name)
    except Exception:
        msg = f"Model {model_class.__name__} does not have field '{tag_field_name}'"
        raise ValueError(msg)

    if not hasattr(tag_field, "tag_options"):
        msg = f"Field '{tag_field_name}' is not a TagField"
        raise ValueError(msg)

    tag_model = tag_field.related_model
    through_model = tag_field.remote_field.through

    # Normalize input into a list of tag names (mirrors bulk_add_tags_to_instances).
    tag_names: list[str] = []
    try:
        if isinstance(tag_or_tags, str):
            space_delimiter = getattr(tag_field, "tag_options", None).space_delimiter if hasattr(tag_field, "tag_options") else False
            tag_names = parse_tags(tag_or_tags, space_delimiter=space_delimiter)
        elif isinstance(tag_or_tags, Iterable):
            tag_names = [getattr(t, "name", str(t)) for t in tag_or_tags]
        else:
            tag_names = [str(tag_or_tags)]
    except Exception:
        tag_names = [str(tag_or_tags)]

    # Resolve through-model FK names dynamically (no hard-coding).
    through_fields = {f.name: f for f in through_model._meta.fields}
    source_field_name = None
    target_field_name = None
    for field_name, field in through_fields.items():
        if hasattr(field, "remote_field") and field.remote_field:
            if field.remote_field.model == model_class:
                source_field_name = field_name
            elif field.remote_field.model == tag_model:
                target_field_name = field_name

    total_removed = 0

    for single_tag_name in tag_names:
        if not single_tag_name:
            continue

        # Resolve the tag — skip silently if it doesn't exist (nothing to remove).
        if tag_field.tag_options.case_sensitive:
            tag = tag_model.objects.filter(name=single_tag_name).first()
        else:
            tag = tag_model.objects.filter(name__iexact=single_tag_name).first()
        if tag is None:
            continue

        for i in range(0, len(instances), batch_size):
            batch_instances = instances[i:i + batch_size]
            batch_ids = [instance.pk for instance in batch_instances]

            with transaction.atomic():
                # One DELETE per tag-batch. Returns the deleted-row count.
                deleted_count, _ = through_model.objects.filter(
                    **{target_field_name: tag.pk},
                    **{f"{source_field_name}__in": batch_ids},
                ).delete()

                if deleted_count:
                    total_removed += deleted_count
                    # Decrement the Tagulous-maintained count to avoid drift.
                    tag_model.objects.filter(pk=tag.pk).update(
                        count=models.F("count") - deleted_count,
                    )

                    # Invalidate prefetch caches so callers see the new state.
                    for instance in batch_instances:
                        prefetch_cache = getattr(instance, "_prefetched_objects_cache", None)
                        if prefetch_cache is not None:
                            prefetch_cache.pop(tag_field_name, None)

    if total_removed:
        _send_bulk_tags_changed(model_class, instances, tag_names, tag_field_name, "remove")
    return total_removed


def bulk_add_tag_mapping(
    tag_to_instances: dict[str, list],
    tag_field_name: str = "tags",
    batch_size: int | None = None,
) -> int:
    """
    Add different tags to different sets of instances in ~5 queries regardless of tag count.

    Unlike calling ``bulk_add_tags_to_instances`` once per unique tag — which issues
    O(unique_tags) queries — this function batches all work:

    1. Fetch all existing tag objects in one query.
    2. Bulk-create any missing tag objects (one INSERT + one re-fetch if needed).
    3. Fetch all pre-existing through-model rows for these (instance, tag) pairs in one query.
    4. Bulk-create all new relationships in one query (batched by ``batch_size``).
    5. Update all tag counts in one ``UPDATE`` query, which locks the tag rows in id order.

    Args:
        tag_to_instances: mapping of tag_name -> list of instances that should receive
            that tag.  All instances must be of the same model type.
        tag_field_name: name of the TagField on the model (default: ``"tags"``).
        batch_size: ``bulk_create`` batch size; defaults to ``TAG_BULK_ADD_BATCH_SIZE``
            setting (1000).

    Returns:
        Total number of new tag relationships created.

    """
    from collections import defaultdict  # noqa: PLC0415

    if not tag_to_instances:
        return 0

    if batch_size is None:
        batch_size = getattr(settings, "TAG_BULK_ADD_BATCH_SIZE", 1000)

    all_instances = [inst for insts in tag_to_instances.values() for inst in insts]
    if not all_instances:
        return 0

    model_class = all_instances[0].__class__

    if model_class is Product:
        msg = "bulk_add_tag_mapping: Product instances are not supported; use Product.tags.add() or a propagation-aware helper"
        raise ValueError(msg)

    try:
        tag_field = model_class._meta.get_field(tag_field_name)
    except Exception:
        msg = f"Model {model_class.__name__} does not have field '{tag_field_name}'"
        raise ValueError(msg)

    if not hasattr(tag_field, "tag_options"):
        msg = f"Field '{tag_field_name}' is not a TagField"
        raise ValueError(msg)

    tag_model = tag_field.related_model
    through_model = tag_field.remote_field.through
    case_sensitive = tag_field.tag_options.case_sensitive

    source_field_name = None
    target_field_name = None
    for field in through_model._meta.fields:
        if hasattr(field, "remote_field") and field.remote_field:
            if field.remote_field.model == model_class:
                source_field_name = field.name
            elif field.remote_field.model == tag_model:
                target_field_name = field.name

    all_tag_names = list(tag_to_instances.keys())

    # --- Query 1: fetch existing tag objects, keyed by the name as requested ---
    # Where several stored tags differ only in case, a name resolves to the oldest of them.
    existing_tags: dict[str, object] = {}
    for name, tag in _stored_tags(tag_model, all_tag_names, case_sensitive=case_sensitive):
        existing_tags.setdefault(name, tag)

    # --- Query 2: create missing tag objects ---
    missing_names = [n for n in all_tag_names if n not in existing_tags]
    existing_tags.update(_create_missing_tags(tag_model, missing_names, case_sensitive=case_sensitive))

    # --- Query 3: fetch all pre-existing (instance, tag) through-model rows ---
    all_instance_ids = {inst.pk for inst in all_instances}
    all_tag_pks = {tag.pk for tag in existing_tags.values()}

    existing_pairs: set[tuple] = set(
        through_model.objects.filter(
            **{f"{source_field_name}__in": all_instance_ids},
            **{f"{target_field_name}__in": all_tag_pks},
        ).values_list(source_field_name, target_field_name),
    )

    new_relationships = []
    created_per_tag: dict[int, int] = defaultdict(int)

    for tag_name, instances in tag_to_instances.items():
        tag = existing_tags.get(tag_name)
        if tag is None:
            continue
        for instance in instances:
            pair = (instance.pk, tag.pk)
            if pair not in existing_pairs:
                new_relationships.append(
                    through_model(**{source_field_name: instance, target_field_name: tag}),
                )
                created_per_tag[tag.pk] += 1
                # One instance can reach the same tag twice in one call (a repeated name, or two case
                # variants of it): queue and count the pair once.
                existing_pairs.add(pair)

    if not new_relationships:
        return 0

    # --- Query 4: bulk-create all new relationships (batched for memory) ---
    # Use len(new_relationships) for the count: existing and already-queued pairs were filtered out
    # above, so every entry here is new and unique. bulk_create return value is unreliable with ignore_conflicts.
    total_created = len(new_relationships)
    with transaction.atomic():
        for i in range(0, len(new_relationships), batch_size):
            batch = new_relationships[i : i + batch_size]
            through_model.objects.bulk_create(batch, ignore_conflicts=True)

    # --- Query 5: update all tag counts in one UPDATE ---
    # A bare UPDATE ... WHERE id IN (...) locks the rows in the order its plan reads them: id order
    # for an index scan, but physical order for a sequential or bitmap heap scan (the plan a small
    # tag table gets), and every count update moves a row. Another count writer takes the same rows
    # in ascending id order (bulk_add_tags_to_instances, bulk_remove_all_tags, the importer's test
    # tag write), so two imports sharing tags could each hold a row the other needed and deadlock
    # (Postgres 40P01). The UPDATE therefore reaches its rows through a subquery that locks them
    # ORDER BY id: it only updates a row the subquery has already locked, so the locks are taken in
    # id order whatever plan either part gets, still in one statement (no transaction of its own,
    # no extra query). FOR NO KEY UPDATE is the lock the UPDATE takes anyway, so this changes only
    # when the locks are taken, not which. The ORM cannot say this: it refuses select_for_update
    # outside a transaction even inside a subquery.
    tag_ids = sorted(created_per_tag)
    db = router.db_for_write(tag_model)
    quote = connections[db].ops.quote_name
    table, pk = quote(tag_model._meta.db_table), quote(tag_model._meta.pk.column)
    with connections[db].cursor() as cursor:
        cursor.execute(
            f"UPDATE {table} SET count = {table}.count + delta.n"
            " FROM unnest(%s::int[], %s::int[]) AS delta(id, n)"
            f" WHERE {table}.{pk} = delta.id AND {table}.{pk} IN"
            f" (SELECT {pk} FROM {table} WHERE {pk} = ANY(%s::int[]) ORDER BY {pk} FOR NO KEY UPDATE)",
            [tag_ids, [created_per_tag[tag_id] for tag_id in tag_ids], tag_ids],
        )

    for instance in all_instances:
        prefetch_cache = getattr(instance, "_prefetched_objects_cache", None)
        if prefetch_cache is not None:
            prefetch_cache.pop(tag_field_name, None)

    if total_created:
        _send_bulk_tags_changed(model_class, all_instances, list(tag_to_instances), tag_field_name, "add")
    return total_created


def bulk_apply_parser_tags(findings_with_tags: list) -> None:
    """
    Bulk-apply per-finding parser tags collected during an import loop.

    Delegates to ``bulk_add_tag_mapping`` to process all tags in ~5 queries total,
    regardless of how many unique tag values the parser produced.

    Args:
        findings_with_tags: list of ``(finding, [tag_str, ...])`` pairs accumulated
            during the import loop (only for findings whose parser supplied tags).

    """
    from collections import defaultdict  # noqa: PLC0415

    tag_to_findings: dict = defaultdict(list)
    for finding, tag_list in findings_with_tags:
        for tag in tag_list:
            if tag:
                tag_to_findings[tag].append(finding)

    bulk_add_tag_mapping(tag_to_findings)


def bulk_remove_all_tags(model_class, instance_ids_qs):
    """
    Remove all tags from instances identified by the given ID subquery.

    Auto-discovers all TagFields on the model, decrements tag counts correctly,
    and deletes through-table rows.
    Accepts a QuerySet of IDs (as a subquery) to avoid materializing large ID lists.

    Args:
        model_class: The model class (e.g. Finding, Product).
        instance_ids_qs: A QuerySet producing instance PKs (used as subquery).

    """
    tag_fields = [
        field for field in model_class._meta.get_fields()
        if hasattr(field, "tag_options")
    ]
    # `inherited_tags` first, the order the inheritance sync writes the two in, so a delete and an import that share
    # inherited tags wait for each other instead of deadlocking.
    tag_fields.sort(key=lambda field: field.name != "inherited_tags")

    for tag_field in tag_fields:

        tag_model = tag_field.related_model
        through_model = tag_field.remote_field.through

        # Find the FK column that points to the source model
        source_field_name = None
        target_field_name = None
        for field in through_model._meta.get_fields():
            if hasattr(field, "remote_field") and field.remote_field:
                if field.remote_field.model == model_class:
                    source_field_name = field.name
                elif field.remote_field.model == tag_model:
                    target_field_name = field.name

        if not source_field_name or not target_field_name:
            continue

        # Get affected tag IDs and their counts before deletion.
        # order_by(tag id) is load-bearing, not cosmetic: the loop below locks one tag
        # row per UPDATE, and two callers removing tags from an overlapping tag set
        # would otherwise take those row locks in unrelated orders and deadlock
        # (Postgres 40P01). Sorting makes the lock sequence identical for every caller,
        # so the cycle cannot form. It also pins the GROUP BY to this one column, which
        # a model's default Meta.ordering would otherwise silently widen.
        affected_tags = (
            through_model.objects.filter(**{f"{source_field_name}__in": instance_ids_qs})
            .values(target_field_name)
            .annotate(num=models.Count("id"))
            .order_by(target_field_name)
        )

        # Decrement tag counts. Tag counts are not used in DefectDojo but we
        # maintain them to avoid breaking tagulous's internal bookkeeping.
        for entry in affected_tags:
            tag_model.objects.filter(pk=entry[target_field_name]).update(
                count=models.F("count") - entry["num"],
            )

        # Delete through-table rows
        count, _ = through_model.objects.filter(
            **{f"{source_field_name}__in": instance_ids_qs},
        ).delete()

        if count:
            logger.debug(
                "bulk_remove_all_tags: removed %d %s.%s through-table rows",
                count, model_class.__name__, tag_field.name,
            )


__all__ = ["bulk_add_tag_mapping", "bulk_add_tags_to_instances", "bulk_apply_parser_tags", "bulk_remove_all_tags", "bulk_remove_tags_from_instances", "bulk_tags_changed"]


def install_tag_add_dedupe():
    """
    Stop tagulous ``add()`` from counting a tag the object already links, and make it lock the tags in id order.

    django-tagulous 2.2.3 turns each name into an unsaved tag and drops the ones already
    ``in self.tags``. An unsaved model only equals itself, so a linked name (in any case)
    or a name given twice gets through: no new link is written, but the tag's count still
    goes up. Resolving the names to their rows first lets that check compare by pk.

    ``add()`` then updates the count of one tag after another. In a transaction each row stays locked until the end,
    so two writers that were given the same tags in different orders could deadlock (Postgres 40P01). The names are
    resolved in name order (see TAG_NAME_ORDER), and the rows are updated in id order, as every
    other count writer does (see bulk_add_tags_to_instances).
    """
    original_add = TagRelatedManagerMixin.add
    if getattr(original_add, "_dojo_dedupe", False):
        # Already installed (ready() ran twice, e.g. in tests): do not wrap the wrapper.
        return

    @functools.wraps(original_add)
    def add(self, *objs, **kwargs):
        given = [self.tag_model(name=obj) if isinstance(obj, str) else obj for obj in objs]
        by_name = sorted(range(len(given)), key=lambda index: TAG_NAME_ORDER(given[index].name))
        rows = dict(zip(by_name, self._ensure_tags_in_db([given[index] for index in by_name]), strict=True))
        tags = list(dict.fromkeys(rows[index] for index in range(len(given))))
        original_add(self, *sorted(tags, key=lambda tag: tag.pk), **kwargs)
        # The tags just linked are these very objects, at the end of the manager's list. Back to the order they were
        # given in, which an API answer repeats.
        position = {id(tag): index for index, tag in enumerate(tags)}
        self.tags.sort(key=lambda tag: position.get(id(tag), -1))

    add._dojo_dedupe = True
    TagRelatedManagerMixin.add = add
