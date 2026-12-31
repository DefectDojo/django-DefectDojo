import re

from django.apps import apps
from django.conf import settings
from django.db import connection, transaction
from django.db.models.deletion import Collector
from django.test.utils import CaptureQueriesContext
from django.utils import timezone

from dojo.base_models.deletion import EmptyRelationSkippingCollector
from dojo.cicd_infrastructure.models import CICDInfrastructure
from dojo.location.models import LocationFindingReference
from dojo.models import (
    Dojo_User,
    Endpoint,
    Endpoint_Status,
    Engagement,
    Finding,
    Notes,
    Product,
    Product_Type,
    Test,
    Test_Type,
    Vulnerability_Id,
)
from dojo.url.models import URL
from unittests.dojo_test_case import DojoTestCase


def _collected(collector):
    """What a collector would delete or update, as {(kind, model or field): primary keys}, empty entries dropped."""
    found = {}
    for model, instances in collector.data.items():
        found["delete", model._meta.label] = {instance.pk for instance in instances}
    for queryset in collector.fast_deletes:
        key = ("fast delete", queryset.model._meta.label)
        found[key] = found.get(key, set()) | set(queryset.values_list("pk", flat=True))
    for (field, value), groups in collector.field_updates.items():
        key = ("update", f"{field.model._meta.label}.{field.name}", repr(value))
        for group in groups:
            pks = set(group.values_list("pk", flat=True)) if hasattr(group, "values_list") else {o.pk for o in group}
            found[key] = found.get(key, set()) | pks
    return {key: pks for key, pks in found.items() if pks}


class EmptyRelationSkippingCollectorTest(DojoTestCase):

    """A finding delete asks the finding's relations for rows in one statement and skips the empty ones."""

    def setUp(self):
        self.user = Dojo_User.objects.create(username="collector-test-user")
        product = Product.objects.create(
            name="collector product",
            description="x",
            prod_type=Product_Type.objects.create(name="collector type"),
        )
        today = timezone.now()
        engagement = Engagement.objects.create(
            name="collector engagement",
            product=product,
            target_start=today.date(),
            target_end=today.date(),
        )
        self.test = Test.objects.create(
            engagement=engagement,
            test_type=Test_Type.objects.create(name="collector scan"),
            target_start=today,
            target_end=today,
        )

    def _finding(self, *, with_children):
        finding = Finding.objects.create(
            title="collector finding",
            severity="High",
            test=self.test,
            reporter=self.user,
            numerical_severity="S1",
        )
        if with_children:
            for index in range(2):
                finding.notes.add(Notes.objects.create(entry=f"note {index}", author=self.user))
                Vulnerability_Id.objects.create(finding=finding, vulnerability_id=f"CVE-2026-{1000 + index}")
            # Endpoint is deprecated (and refuses to instantiate) under V3_FEATURE_LOCATIONS, where a location
            # reference is the equivalent child row.
            if settings.V3_FEATURE_LOCATIONS:
                URL.get_or_create_from_values(host="host.example.com").location.associate_with_finding(finding)
            else:
                endpoint = Endpoint.objects.create(host="host.example.com", product=self.test.engagement.product)
                finding.endpoints.add(endpoint)
            finding.found_by.add(self.test.test_type)
        return finding

    def _collect(self, collector_class, finding):
        with transaction.atomic():
            collector = collector_class(using="default", origin=finding)
            with CaptureQueriesContext(connection) as ctx:
                collector.collect([Finding.objects.get(pk=finding.pk)])
            collected = _collected(collector)
            transaction.set_rollback(True)
        return collected, [query["sql"] for query in ctx.captured_queries]

    def test_collects_what_the_stock_collector_collects(self):
        finding = self._finding(with_children=True)
        stock, _ = self._collect(Collector, finding)
        probing, _ = self._collect(EmptyRelationSkippingCollector, finding)
        self.assertIn(("delete", "dojo.Vulnerability_Id"), stock, msg="the finding built here has child rows")
        location_child = "dojo.LocationFindingReference" if settings.V3_FEATURE_LOCATIONS else "dojo.Endpoint_Status"
        self.assertTrue(
            any(key[1] == location_child for key in stock),
            msg=f"the finding built here has a {location_child} row: {sorted(stock)}",
        )
        self.assertEqual(probing, stock)

    def test_reads_only_relations_that_have_rows(self):
        finding = self._finding(with_children=False)
        _, stock_queries = self._collect(Collector, finding)
        probing, probing_queries = self._collect(EmptyRelationSkippingCollector, finding)
        # A plugin may give a new finding companion rows (DefectDojo Pro does), so the relations with rows are read
        # from what was collected rather than assumed empty.
        tables_with_rows = {apps.get_model(key[1])._meta.db_table for key in probing if key[0] != "update"}
        reads = [sql for sql in probing_queries if not sql.startswith("SELECT EXISTS")]
        read_tables = {match.group(1) for sql in reads if (match := re.search(r'FROM "([a-z0-9_]+)"', sql))}
        self.assertLessEqual(read_tables, tables_with_rows, msg=f"read a relation with no rows: {reads}")
        self.assertLess(len(probing_queries), len(stock_queries))

    def test_delete_removes_the_child_rows(self):
        finding = self._finding(with_children=True)
        note_ids = list(finding.notes.values_list("id", flat=True))
        if settings.V3_FEATURE_LOCATIONS:
            self.assertTrue(LocationFindingReference.objects.filter(finding_id=finding.pk).exists())
        else:
            self.assertTrue(Endpoint_Status.objects.filter(finding_id=finding.pk).exists())
        finding.delete()
        self.assertFalse(Finding.objects.filter(pk=finding.pk).exists())
        leftovers = {
            "notes": Notes.objects.filter(id__in=note_ids).count(),
            "vulnerability ids": Vulnerability_Id.objects.filter(finding_id=finding.pk).count(),
            "endpoint statuses": Endpoint_Status.objects.filter(finding_id=finding.pk).count(),
            "location references": LocationFindingReference.objects.filter(finding_id=finding.pk).count(),
            "found by": Finding.found_by.through.objects.filter(finding_id=finding.pk).count(),
        }
        self.assertEqual(leftovers, dict.fromkeys(leftovers, 0), msg=f"rows left behind: {leftovers}")

    def test_a_set_null_row_written_after_collecting_is_still_nulled(self):
        # Django sets SET_NULL references in the delete phase, not while collecting: a reference written in between
        # (by a pre_delete receiver in the same transaction, say) must still be nulled, as the stock Collector does,
        # rather than left pointing at a deleted row.
        server = CICDInfrastructure.objects.create(name="build server")
        engagement = self.test.engagement
        with transaction.atomic():
            collector = EmptyRelationSkippingCollector(using="default", origin=server)
            collector.collect([server])
            Engagement.objects.filter(pk=engagement.pk).update(cicd_build_server=server)
            collector.delete()
            with connection.cursor() as cursor:
                cursor.execute("SET CONSTRAINTS ALL IMMEDIATE")
        engagement.refresh_from_db()
        self.assertIsNone(engagement.cicd_build_server_id)
