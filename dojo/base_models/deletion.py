"""
A delete Collector that asks every relation of a batch whether it has rows in one statement.

Django's Collector visits each reverse relation of a deleted object with its own query: a SELECT for a cascade, or an
UPDATE for SET_NULL, even when the relation has no rows. A Finding has around seventy such relations (open source's
and every plugin's), nearly all of them empty for any one finding, so a single finding delete spent most of its
statements finding nothing.

``EmptyRelationSkippingCollector`` asks the question once. The first time it is asked for a relation of a batch, it
checks every candidate relation of that batch in one ``SELECT EXISTS(...), EXISTS(...), ...``, built from the very
querysets the stock Collector would run, and answers a relation it found empty with ``.none()``, which Django's
Collector never queries: an empty relation costs nothing beyond its share of the one statement, and a relation with
rows is handled exactly as before.

It answers only the relations the stock Collector itself reads while collecting (a cascade, PROTECT, RESTRICT): there
the probe asks what Django would ask, at the moment Django would first ask it, so the outcome is the same. A SET_NULL,
SET or SET_DEFAULT relation and a fast delete are left to Django, which touches them later, in the delete phase: a row
that appears in between (one a pre_delete receiver writes in the same transaction, or a child of a row that is not
locked) is then still updated or deleted, as it always was, instead of failing the commit on its foreign key.
"""

from django.db import connections
from django.db.models.deletion import DO_NOTHING, Collector, get_candidate_relations_to_delete

# A probe replaces one query per relation with one query for all of them: below this many relations it saves nothing.
MIN_RELATIONS_TO_PROBE = 2


class EmptyRelationSkippingCollector(Collector):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        # (model, batch primary keys) -> the (related model, field name) pairs found empty for that batch.
        self._empty_relations = {}

    def related_objects(self, related_model, related_fields, objs):
        queryset = super().related_objects(related_model, related_fields, objs)
        if not objs:
            return queryset
        empty = self._empty_relations_of(objs)
        if all((related_model, field.name) in empty for field in related_fields):
            return queryset.none()
        return queryset

    def _empty_relations_of(self, objs):
        model = type(objs[0])
        key = (model, frozenset(obj.pk for obj in objs))
        if key not in self._empty_relations:
            self._empty_relations[key] = self._probe(model, objs)
        return self._empty_relations[key]

    def _read_while_collecting(self, related_model, field):
        """Whether the stock Collector reads this relation's rows during collect(), rather than in delete()."""
        on_delete = field.remote_field.on_delete
        if on_delete is DO_NOTHING or getattr(on_delete, "lazy_sub_objs", False):
            return False
        return not self.can_fast_delete(related_model, from_field=field)

    def _probe(self, model, objs):
        relations = [
            (related.related_model, related.field)
            for related in get_candidate_relations_to_delete(model._meta)
            if self._read_while_collecting(related.related_model, related.field)
        ]
        if len(relations) < MIN_RELATIONS_TO_PROBE:
            return frozenset()
        clauses, params = [], []
        for related_model, field in relations:
            # The stock queryset, keeping every filter its manager adds; only the rows' existence is read.
            queryset = super().related_objects(related_model, [field], objs).order_by().values("pk")
            sql, sql_params = queryset.query.get_compiler(using=self.using).as_sql()
            clauses.append(f"EXISTS ({sql})")
            params.extend(sql_params)
        with connections[self.using].cursor() as cursor:
            cursor.execute(f"SELECT {', '.join(clauses)}", params)
            found = cursor.fetchone()
        return frozenset(
            (related_model, field.name)
            for (related_model, field), has_rows in zip(relations, found, strict=True)
            if not has_rows
        )
