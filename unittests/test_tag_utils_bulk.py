from operator import itemgetter
from unittest.mock import patch

from django.conf import settings
from django.contrib.auth.models import User
from django.db import connection
from django.test import TestCase
from django.test.utils import CaptureQueriesContext
from django.utils import timezone
from parameterized import parameterized

from dojo.location.models import Location
from dojo.models import Endpoint, Engagement, Finding, Product, Product_Type, Test, Test_Type
from dojo.tags.utils import (
    bulk_add_tag_mapping,
    bulk_add_tags_to_instances,
    bulk_apply_parser_tags,
    bulk_remove_all_tags,
    bulk_remove_tags_from_instances,
    bulk_tags_changed,
)
from dojo.url.models import URL
from unittests.dojo_test_case import DojoAPITestCase, versioned_fixtures


class BulkTagUtilsTest(TestCase):
    LOCATION_CLASS = Location if settings.V3_FEATURE_LOCATIONS else Endpoint

    def setUp(self):
        # Tag model backing Endpoint.tags
        self.tag_model = self._get_tag_model()
        # Ensure endpoints have a product to satisfy tag inheritance signals
        self.product_type = Product_Type.objects.create(name="PT-Bulk-Base")
        self.product = Product.objects.create(name="Bulk Base Product", description="test", prod_type=self.product_type)

    def _get_tag_model(self):
        return self.LOCATION_CLASS.tags.tag_model

    def _make_location(self, hostname, product):
        # TODO: Delete this after the move to Locations
        if not settings.V3_FEATURE_LOCATIONS:
            return Endpoint.objects.create(product=product, host=hostname)
        url = URL.get_or_create_from_values(host=hostname)
        url.location.associate_with_product(product)
        return url.location

    def _make_locations(self, n):
        return [self._make_location(f"host-{i}.example.com", self.product) for i in range(n)]

    def test_bulk_add_tag_to_instances_basic(self):
        instances = self._make_locations(5)

        created_count = bulk_add_tags_to_instances(
            tag_or_tags="bulk-test",
            instances=instances,
        )

        self.assertEqual(created_count, 5)
        for instance in instances:
            instance.refresh_from_db()
            self.assertIn("bulk-test", [t.name for t in instance.tags.all()])

        tag = self.tag_model.objects.get(name="bulk-test")
        self.assertEqual(tag.count, 5)

    def test_bulk_add_tag_to_instances_with_existing(self):
        instances = self._make_locations(5)

        instances[0].tags.add("bulk-test")
        instances[1].tags.add("bulk-test")

        created_count = bulk_add_tags_to_instances(
            tag_or_tags="bulk-test",
            instances=instances,
        )

        self.assertEqual(created_count, 3)
        for instance in instances:
            instance.refresh_from_db()
            self.assertIn("bulk-test", [t.name for t in instance.tags.all()])

        tag = self.tag_model.objects.get(name="bulk-test")
        self.assertEqual(tag.count, 5)

    def test_bulk_add_tag_to_instances_empty_list(self):
        created_count = bulk_add_tags_to_instances(
            tag_or_tags="bulk-test",
            instances=[],
        )
        self.assertEqual(created_count, 0)
        self.assertEqual(self.tag_model.objects.filter(name="bulk-test").count(), 0)

    def test_bulk_add_tag_to_instances_with_queryset(self):
        instances = self._make_locations(5)
        queryset = self.LOCATION_CLASS.objects.all()

        created_count = bulk_add_tags_to_instances(
            tag_or_tags="bulk-test",
            instances=queryset,
        )
        self.assertEqual(created_count, 5)
        for instance in instances:
            instance.refresh_from_db()
            self.assertIn("bulk-test", [t.name for t in instance.tags.all()])

    def test_bulk_add_tag_to_instances_batching(self):
        instances = self._make_locations(25)

        created_count = bulk_add_tags_to_instances(
            tag_or_tags="bulk-test",
            instances=instances,
            batch_size=10,
        )

        self.assertEqual(created_count, 25)
        for instance in instances:
            instance.refresh_from_db()
            self.assertIn("bulk-test", [t.name for t in instance.tags.all()])

        tag = self.tag_model.objects.get(name="bulk-test")
        self.assertEqual(tag.count, 25)

    def test_bulk_add_clears_prefetch_cache_instances_reused(self):
        # Create instances and prefetch their tags into the Django prefetch cache
        created = self._make_locations(3)
        ids = [e.id for e in created]
        instances = list(self.LOCATION_CLASS.objects.filter(id__in=ids).prefetch_related("tags"))

        # Sanity: tags initially empty via prefetch cache
        for instance in instances:
            self.assertEqual(list(instance.tags.all()), [])

        # Bulk add tag using the same in-memory instances
        added = bulk_add_tags_to_instances(tag_or_tags="cache-test", instances=instances)
        self.assertEqual(added, 3)

        # Our bulk add method clears the prefetch cache so this should now reflect the DB state
        for instance in instances:
            names = [t.name for t in instance.tags.all()]
            self.assertIn("cache-test", names)

        # Tag count should reflect total relationships
        self.assertEqual(self.tag_model.objects.get(name="cache-test").count, 3)

    def test_bulk_add_tag_to_instances_case_insensitive(self):
        instances = self._make_locations(3)

        instances[0].tags.add("Bulk-Test")

        created_count = bulk_add_tags_to_instances(
            tag_or_tags="bulk-test",
            instances=instances,
        )

        self.assertEqual(created_count, 2)
        # With force_lowercase on our TagField, there should be one tag
        self.assertEqual(self.tag_model.objects.count(), 1)
        tag = self.tag_model.objects.first()
        self.assertEqual(tag.count, 3)

    def test_bulk_add_tag_to_instances_edit_string_multiple(self):
        instances = self._make_locations(4)

        created_count = bulk_add_tags_to_instances(
            tag_or_tags="alpha, beta",
            instances=instances,
        )

        self.assertEqual(created_count, 8)
        for instance in instances:
            instance.refresh_from_db()
            names = [t.name for t in instance.tags.all()]
            self.assertIn("alpha", names)
            self.assertIn("beta", names)

        self.assertEqual(self.tag_model.objects.get(name="alpha").count, 4)
        self.assertEqual(self.tag_model.objects.get(name="beta").count, 4)

    def test_bulk_add_tag_to_instances_iterable_strings(self):
        instances = self._make_locations(3)

        created_count = bulk_add_tags_to_instances(
            tag_or_tags=["one", "two"],
            instances=instances,
        )

        self.assertEqual(created_count, 6)
        for instance in instances:
            instance.refresh_from_db()
            names = [t.name for t in instance.tags.all()]
            self.assertIn("one", names)
            self.assertIn("two", names)

    def test_bulk_add_tag_to_instances_iterable_tag_objects(self):
        instances = self._make_locations(2)
        # Pre-create tag objects
        t1 = self.tag_model.objects.create(name="obj-a")
        t2 = self.tag_model.objects.create(name="obj-b")

        created_count = bulk_add_tags_to_instances(
            tag_or_tags=[t1, t2],
            instances=instances,
        )

        self.assertEqual(created_count, 4)
        for instance in instances:
            instance.refresh_from_db()
            names = [t.name for t in instance.tags.all()]
            self.assertIn("obj-a", names)
            self.assertIn("obj-b", names)

    def test_bulk_add_tag_to_instances_duplicates_ignored(self):
        instances = self._make_locations(3)

        created_count = bulk_add_tags_to_instances(
            tag_or_tags=["dup", "dup"],
            instances=instances,
        )

        # Only one unique tag applied
        self.assertEqual(created_count, 3)
        self.assertEqual(self.tag_model.objects.count(), 1)
        self.assertEqual(self.tag_model.objects.first().count, 3)

    def test_bulk_add_tag_to_product_rejected(self):
        # Arrange: create product with inheritance enabled and children
        pt = Product_Type.objects.create(name="PT")
        product = Product.objects.create(name="P1", description="test", prod_type=pt, enable_product_tag_inheritance=True)
        eng = Engagement.objects.create(name="E1", product=product, target_start=timezone.now(), target_end=timezone.now())
        tt = Test_Type.objects.create(name="Dummy")
        test = Test.objects.create(title="T1", engagement=eng, test_type=tt, target_start=timezone.now(), target_end=timezone.now())
        loc1 = self._make_location("p.example.com", product)
        loc2 = self._make_location("q.example.com", product)

        # Act & Assert: bulk util should reject Product instances
        with self.assertRaises(ValueError) as cm:
            _ = bulk_add_tags_to_instances(tag_or_tags="p-tag", instances=[product])
        self.assertIn("Product instances are not supported", str(cm.exception))

        # Ensure nothing was tagged as a side-effect
        product.refresh_from_db()
        self.assertNotIn("p-tag", [t.name for t in product.tags.all()])
        for child in (eng, test, loc1, loc2):
            child.refresh_from_db()
            self.assertNotIn("p-tag", [t.name for t in child.tags.all()])
            self.assertNotIn("p-tag", [t.name for t in child.inherited_tags.all()])

    def test_bulk_add_invalid_field_name(self):
        instances = self._make_locations(1)

        with self.assertRaises(ValueError) as cm:
            bulk_add_tags_to_instances(
                tag_or_tags="bulk-test",
                instances=[instances[0]],
                tag_field_name="nonexistent_field",
            )
        self.assertIn("does not have field", str(cm.exception))

    def get_tag_field_name(self):
        # TODO: Delete this after the move to Locations
        if not settings.V3_FEATURE_LOCATIONS:
            return "host"
        return "location_type"

    def test_bulk_add_non_tag_field(self):
        instances = self._make_locations(1)

        with self.assertRaises(ValueError) as cm:
            bulk_add_tags_to_instances(
                tag_or_tags="bulk-test",
                instances=[instances[0]],
                tag_field_name=self.get_tag_field_name(),
            )
        self.assertIn("is not a TagField", str(cm.exception))


class BulkTagMappingTest(TestCase):

    """Tests for bulk_add_tag_mapping — the multi-tag, ~5-query variant."""

    LOCATION_CLASS = Location if settings.V3_FEATURE_LOCATIONS else Endpoint

    def setUp(self):
        self.tag_model = self.LOCATION_CLASS.tags.tag_model
        self.product_type = Product_Type.objects.create(name="PT-Mapping")
        self.product = Product.objects.create(name="Mapping Product", description="test", prod_type=self.product_type)

    def _make_location(self, hostname):
        if not settings.V3_FEATURE_LOCATIONS:
            return Endpoint.objects.create(product=self.product, host=hostname)
        url = URL.get_or_create_from_values(host=hostname)
        url.location.associate_with_product(self.product)
        return url.location

    def _make_locations(self, n):
        return [self._make_location(f"map-host-{i}.example.com") for i in range(n)]

    def test_basic_different_tags_different_instances(self):
        a, b, c = self._make_locations(3)
        created = bulk_add_tag_mapping({"alpha": [a, b], "beta": [b, c], "gamma": [c]})

        self.assertEqual(created, 5)
        a.refresh_from_db()
        b.refresh_from_db()
        c.refresh_from_db()
        self.assertEqual([t.name for t in a.tags.all()], ["alpha"])
        self.assertCountEqual([t.name for t in b.tags.all()], ["alpha", "beta"])
        self.assertCountEqual([t.name for t in c.tags.all()], ["beta", "gamma"])

        self.assertEqual(self.tag_model.objects.get(name="alpha").count, 2)
        self.assertEqual(self.tag_model.objects.get(name="beta").count, 2)
        self.assertEqual(self.tag_model.objects.get(name="gamma").count, 1)

    def test_same_tag_across_all_instances(self):
        instances = self._make_locations(4)
        created = bulk_add_tag_mapping({"shared": instances})

        self.assertEqual(created, 4)
        self.assertEqual(self.tag_model.objects.get(name="shared").count, 4)

    def test_skips_existing_relationships(self):
        a, b, c = self._make_locations(3)
        a.tags.add("existing")
        b.tags.add("existing")

        created = bulk_add_tag_mapping({"existing": [a, b, c]})

        self.assertEqual(created, 1)
        self.assertEqual(self.tag_model.objects.get(name="existing").count, 3)

    def test_empty_dict_returns_zero(self):
        created = bulk_add_tag_mapping({})
        self.assertEqual(created, 0)

    def test_empty_instance_lists_returns_zero(self):
        created = bulk_add_tag_mapping({"tag-a": [], "tag-b": []})
        self.assertEqual(created, 0)
        self.assertEqual(self.tag_model.objects.filter(name__in=["tag-a", "tag-b"]).count(), 0)

    def test_case_insensitive_finds_existing_tag(self):
        # Pre-create tag in lowercase (simulating force_lowercase storage)
        instances = self._make_locations(2)
        instances[0].tags.add("mytag")

        # Requesting "MYTAG" should match the existing "mytag" object
        created = bulk_add_tag_mapping({"MYTAG": [instances[0], instances[1]]})

        self.assertEqual(created, 1)
        self.assertEqual(self.tag_model.objects.count(), 1)

    def test_creates_new_tags_that_dont_exist(self):
        instances = self._make_locations(2)
        created = bulk_add_tag_mapping({"brand-new-a": [instances[0]], "brand-new-b": [instances[1]]})

        self.assertEqual(created, 2)
        self.assertTrue(self.tag_model.objects.filter(name="brand-new-a").exists())
        self.assertTrue(self.tag_model.objects.filter(name="brand-new-b").exists())

    def test_clears_prefetch_cache(self):
        instances = list(self.LOCATION_CLASS.objects.filter(
            pk__in=[loc.pk for loc in self._make_locations(2)],
        ).prefetch_related("tags"))

        for inst in instances:
            self.assertEqual(list(inst.tags.all()), [])

        bulk_add_tag_mapping({"cache-map": instances})

        for inst in instances:
            self.assertIn("cache-map", [t.name for t in inst.tags.all()])

    def test_product_rejected(self):
        pt = Product_Type.objects.create(name="PT-Reject")
        product = Product.objects.create(name="P-Reject", description="x", prod_type=pt)
        with self.assertRaises(ValueError, msg="Product instances are not supported"):
            bulk_add_tag_mapping({"tag": [product]})

    def test_batching_creates_all_relationships(self):
        instances = self._make_locations(15)
        created = bulk_add_tag_mapping({"batch-tag": instances}, batch_size=4)

        self.assertEqual(created, 15)
        self.assertEqual(self.tag_model.objects.get(name="batch-tag").count, 15)


class BulkApplyParserTagsTest(TestCase):

    """Tests for bulk_apply_parser_tags — the import-loop accumulator path."""

    def setUp(self):
        self.tag_model = Finding.tags.tag_model
        self.reporter = User.objects.create_user(username="parser-test-user")
        pt = Product_Type.objects.create(name="PT-Parser")
        product = Product.objects.create(name="Parser Product", description="x", prod_type=pt)
        engagement = Engagement.objects.create(
            name="E-Parser", product=product,
            target_start=timezone.now(), target_end=timezone.now(),
        )
        tt = Test_Type.objects.create(name="Parser Test Type")
        test = Test.objects.create(
            title="T-Parser", engagement=engagement, test_type=tt,
            target_start=timezone.now(), target_end=timezone.now(),
        )
        self.test = test

    def _make_finding(self, title):
        return Finding.objects.create(title=title, severity="Low", test=self.test, reporter=self.reporter)

    def test_applies_tags_correctly(self):
        f1 = self._make_finding("F1")
        f2 = self._make_finding("F2")
        f3 = self._make_finding("F3")

        bulk_apply_parser_tags([
            (f1, ["network", "web"]),
            (f2, ["network"]),
            (f3, ["pci"]),
        ])

        f1.refresh_from_db()
        f2.refresh_from_db()
        f3.refresh_from_db()
        self.assertCountEqual([t.name for t in f1.tags.all()], ["network", "web"])
        self.assertCountEqual([t.name for t in f2.tags.all()], ["network"])
        self.assertCountEqual([t.name for t in f3.tags.all()], ["pci"])

        self.assertEqual(self.tag_model.objects.get(name="network").count, 2)
        self.assertEqual(self.tag_model.objects.get(name="web").count, 1)
        self.assertEqual(self.tag_model.objects.get(name="pci").count, 1)

    def test_empty_list_is_noop(self):
        bulk_apply_parser_tags([])
        self.assertEqual(self.tag_model.objects.count(), 0)

    def test_filters_empty_tag_strings(self):
        f = self._make_finding("F-empty")
        bulk_apply_parser_tags([(f, ["", "valid", ""])])
        f.refresh_from_db()
        self.assertEqual([t.name for t in f.tags.all()], ["valid"])

    def test_dynamic_tags_many_unique_values(self):
        # Simulate a parser that emits one unique tag per finding (e.g. resource name)
        findings = [self._make_finding(f"F-dyn-{i}") for i in range(20)]
        pairs = [(f, [f"resource-{i}"]) for i, f in enumerate(findings)]
        bulk_apply_parser_tags(pairs)

        for i, f in enumerate(findings):
            f.refresh_from_db()
            self.assertEqual([t.name for t in f.tags.all()], [f"resource-{i}"])

        self.assertEqual(self.tag_model.objects.count(), 20)

    # Regression: a finding that listed one tag twice, or in two cases, got one through row but a
    # count of 2 (or 3), because each (finding, tag) pair was counted once per name that resolved to it.
    @parameterized.expand([
        ("exact_duplicate_new_tag", None, ["owasp", "owasp"]),
        ("case_variants_new_tag", None, ["Network", "network", "NETWORK"]),
        ("case_variants_existing_tag", "network", ["Network", "network"]),
    ])
    def test_a_tag_listed_twice_for_one_finding_is_counted_once(self, case, existing_name, tag_list):
        if existing_name:
            self.tag_model.objects.bulk_create([self.tag_model(name=existing_name, slug=existing_name, count=0, protected=False)])
        duplicated = self._make_finding("F-dup")
        other = self._make_finding("F-other")

        bulk_apply_parser_tags([(duplicated, tag_list), (other, [tag_list[0]])])

        tag = self.tag_model.objects.get()
        self.assertEqual([tag.id], list(duplicated.tags.values_list("id", flat=True)))
        self.assertEqual([tag.id], list(other.tags.values_list("id", flat=True)))
        # The stored count matches the through rows: one for each finding.
        self.assertEqual(2, tag.count, msg=case)

    def test_mapping_returns_one_created_relationship_per_pair(self):
        finding = self._make_finding("F-dup-mapping")

        created = bulk_add_tag_mapping({"pci": [finding, finding], "PCI": [finding]})

        self.assertEqual(1, created)
        self.assertEqual(1, self.tag_model.objects.get().count)


# Regression: bulk_add_tag_mapping looked tags up by LOWER(name), which no index serves, so every
# import batch with parser tags read the whole finding tag table.
class BulkTagMappingNameLookupTest(TestCase):

    """
    The tag lookup of an import is served by the UPPER(name) index, and matches names the way tagulous does.

    Tag fields are case-insensitive, so tagulous resolves a tag with ``name__iexact``
    (``UPPER("name"::text) = UPPER(%s)``), which ``dojo.0308``'s ``UPPER(name)`` index serves.
    """

    def setUp(self):
        self.tag_model = Finding.tags.tag_model
        self.tag_table = self.tag_model._meta.db_table
        reporter = User.objects.create_user(username="name-lookup-user")
        product = Product.objects.create(
            name="Name Lookup Product", description="x", prod_type=Product_Type.objects.create(name="PT-Name-Lookup"),
        )
        engagement = Engagement.objects.create(
            name="E-Name-Lookup", product=product, target_start=timezone.now(), target_end=timezone.now(),
        )
        test = Test.objects.create(
            title="T-Name-Lookup", engagement=engagement, test_type=Test_Type.objects.create(name="Name Lookup Type"),
            target_start=timezone.now(), target_end=timezone.now(),
        )
        self.finding = Finding.objects.create(title="F-Name-Lookup", severity="Low", test=test, reporter=reporter)

    def _existing_tag(self, name):
        # bulk_create keeps the name as written (save() would apply the field's force_lowercase).
        return self.tag_model.objects.bulk_create([self.tag_model(name=name, slug=name, count=0, protected=False)])[0]

    def _name_lookups(self, queries):
        """The statements that read the tag table by name (the bulk lookup and any per-name fallback)."""
        table = f'"{self.tag_table}"'
        return [q["sql"] for q in queries if q["sql"].startswith("SELECT") and table in q["sql"] and '"name"' in q["sql"]]

    def test_the_tag_lookup_uses_the_upper_name_index(self):
        # On the few rows of a test database the planner may read the whole table regardless, so the
        # table first gets 5,000 tags and fresh statistics (both rolled back with the test's transaction).
        self.tag_model.objects.bulk_create(
            self.tag_model(name=f"lookup-filler-{n}", slug=f"lookup-filler-{n}", count=0, protected=False)
            for n in range(5000)
        )
        self._existing_tag("shared-01")
        with connection.cursor() as cursor:
            cursor.execute(f'ANALYZE "{self.tag_table}"')

        with CaptureQueriesContext(connection) as ctx:
            bulk_apply_parser_tags([(self.finding, ["Shared-01", "pr-new-1", "run-new-1"])])

        lookup = self._name_lookups(ctx.captured_queries)[0]
        with connection.cursor() as cursor:
            cursor.execute(f"EXPLAIN {lookup}")
            plan = "\n".join(row[0] for row in cursor.fetchall())
        self.assertIn(f"using idx_{self.tag_table.removeprefix('dojo_')}_upper_name", plan, msg=f"{lookup}\n{plan}")
        self.assertNotIn("Seq Scan", plan, msg=f"{lookup}\n{plan}")
        self.assertCountEqual(["shared-01", "pr-new-1", "run-new-1"], [t.name for t in self.finding.tags.all()])

    @parameterized.expand([
        # LOWER and UPPER disagree on the dotless i (U+0131): its UPPER is "I", its LOWER is itself.
        ("dotless_i", "\u0131d-tag", "ID-TAG"),
        # Python upper-cases "ß" to "SS" and PostgreSQL leaves it, so tagulous keeps "straße" apart from "strasse".
        ("sharp_s", "strasse", "straße"),
        ("ascii_case_variant", "Mixed-Case", "mixed-CASE"),
        # U+019B is newer than the database's Unicode tables: Python upper-cases it to U+A7DC, PostgreSQL leaves it.
        ("letter_newer_than_the_database", "\ua7dc-tag", "\u019b-tag"),
    ])
    def test_a_name_resolves_to_the_tag_tagulous_resolves_it_to(self, case, existing_name, requested):
        self._existing_tag(existing_name)
        tagulous_match = list(self.tag_model.objects.filter(name__iexact=requested).values_list("id", flat=True))

        with CaptureQueriesContext(connection) as ctx:
            bulk_apply_parser_tags([(self.finding, [requested])])

        applied = list(self.finding.tags.values_list("id", "name"))
        self.assertEqual(1, len(applied), msg=f"tags applied: {applied}")
        if tagulous_match:
            self.assertEqual(tagulous_match, [applied[0][0]], msg=f"{case}: tagulous resolves {requested!r} to {tagulous_match}, applied {applied}")
            # The tag was found by the bulk lookup itself, not by a per-name get_or_create fallback.
            self.assertEqual(1, len(self._name_lookups(ctx.captured_queries)), msg=ctx.captured_queries)
        else:
            self.assertEqual(2, self.tag_model.objects.count(), msg=f"{case}: tags applied: {applied}")
            self.assertNotEqual(existing_name, applied[0][1])

    def test_stored_case_variants_resolve_to_the_oldest_tag(self):
        # The case-sensitive unique index on name allows rows that differ only in case (older data).
        oldest = self._existing_tag("network")
        self._existing_tag("Network")
        self._existing_tag("NETWORK")

        bulk_apply_parser_tags([(self.finding, ["Network"])])

        self.assertEqual([oldest.id], list(self.finding.tags.values_list("id", flat=True)))
        self.assertEqual(1, self.tag_model.objects.get(id=oldest.id).count)

    def test_case_variants_in_one_batch_share_the_existing_tag(self):
        existing = self._existing_tag("network")
        other = Finding.objects.create(title="F-Name-Lookup-2", severity="Low", test=self.finding.test, reporter=self.finding.reporter)

        with CaptureQueriesContext(connection) as ctx:
            bulk_apply_parser_tags([(self.finding, ["Network"]), (other, ["NETWORK"])])

        for finding in (self.finding, other):
            self.assertEqual([existing.id], list(finding.tags.values_list("id", flat=True)))
        self.assertEqual(1, self.tag_model.objects.count())
        self.assertEqual(2, self.tag_model.objects.get(id=existing.id).count)
        self.assertEqual(1, len(self._name_lookups(ctx.captured_queries)), msg=ctx.captured_queries)


@versioned_fixtures
class BulkTagUtilsInheritanceTest(DojoAPITestCase):
    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        super().setUp()
        self.system_settings(enable_product_tag_inheritance=True)
        self.product_type = Product_Type.objects.create(name="PT-Bulk-Inherit")
        self.product = Product.objects.create(name="Bulk Inherit Product", description="test", prod_type=self.product_type, enable_product_tag_inheritance=True, tags=["inherit", "these", "tags"])

    def _tags_list(self, obj):
        return [t.name for t in obj.tags.all()]

    def _inherited_tags_list(self, obj):
        return [t.name for t in obj.inherited_tags.all()]

    def test_bulk_add_tags_to_findings_does_not_affect_inheritance(self):
        # Arrange: build a minimal tree with engagement/test and two findings
        engagement = Engagement.objects.create(name="E-Bulk", product=self.product, target_start=timezone.now(), target_end=timezone.now())
        # Ensure a Test_Type exists for this scan_type in fixtures; use a common one
        scan_type = "ZAP Scan"
        test = Test.objects.create(title="T-Bulk", engagement=engagement, test_type=Test_Type.objects.get(name=scan_type), target_start=timezone.now(), target_end=timezone.now())

        finding_a = Finding.objects.create(title="F-A", severity="Low", test=test)
        finding_b = Finding.objects.create(title="F-B", severity="Low", test=test)

        # Assert preconditions: inherited tags equal product tags, and tags include inherited
        product_tags = self._tags_list(self.product)
        self.assertEqual(product_tags, self._inherited_tags_list(finding_a))
        self.assertEqual(product_tags, self._inherited_tags_list(finding_b))
        self.assertEqual(product_tags, self._tags_list(finding_a))
        self.assertEqual(product_tags, self._tags_list(finding_b))

        # Act: bulk add a custom tag to both findings
        created = bulk_add_tags_to_instances(tag_or_tags="custom-bulk", instances=[finding_a, finding_b])
        self.assertEqual(created, 2)

        # Reload and verify: inherited tags unchanged; new tag present only in main tags
        for f in (finding_a, finding_b):
            f.refresh_from_db()
            self.assertEqual(product_tags, self._inherited_tags_list(f))
            tags = self._tags_list(f)
            self.assertIn("custom-bulk", tags)
            # Ensure inherited tags did not get polluted by the new tag
            self.assertNotIn("custom-bulk", self._inherited_tags_list(f))


class BulkRemoveAllTagsLockOrderTest(TestCase):

    # Regression: bulk_remove_all_tags decremented tag counts one row per UPDATE in
    # unordered aggregation order, so two concurrent cascade deletes touching an
    # overlapping tag set could take the same row locks in opposite orders and deadlock
    # (Postgres 40P01). The decrements must be issued in a deterministic tag-id order.

    def setUp(self):
        self.product_type = Product_Type.objects.create(name="PT-Lock-Order")
        self.products = [
            Product.objects.create(
                name=f"Lock Order Product {i}", description="test", prod_type=self.product_type,
            )
            for i in range(3)
        ]

    def test_tag_count_decrements_are_issued_in_ascending_tag_id_order(self):
        """
        The decrement UPDATEs must be ordered, because their order is the lock order.

        Tags are attached in an order unrelated to their ids so that "whatever order the
        aggregate happens to return" and "ascending id" cannot coincide by luck.
        """
        for product in self.products:
            product.tags = ["zeta-tag", "alpha-tag", "mid-tag"]
            product.save()

        tag_model = Product.tags.tag_model
        tag_ids_by_name = dict(
            tag_model.objects.filter(
                name__in=["zeta-tag", "alpha-tag", "mid-tag"],
            ).values_list("name", "pk"),
        )
        self.assertEqual(len(tag_ids_by_name), 3, "expected the three tags to exist")

        locked_order = []
        original_filter = tag_model.objects.filter

        def record_filter(*args, **kwargs):
            if "pk" in kwargs:
                locked_order.append(kwargs["pk"])
            return original_filter(*args, **kwargs)

        with patch.object(tag_model.objects, "filter", side_effect=record_filter):
            bulk_remove_all_tags(Product, Product.objects.filter(prod_type=self.product_type))

        self.assertEqual(
            len(locked_order), 3,
            msg=f"expected one decrement per tag, got {locked_order}",
        )
        self.assertEqual(
            locked_order, sorted(locked_order),
            msg="tag rows must be locked in ascending id order so concurrent removals "
                f"cannot deadlock; got {locked_order} "
                f"(tag ids: {sorted(tag_ids_by_name.items(), key=itemgetter(1))})",
        )

    def test_links_are_deleted_before_tag_counts_are_decremented(self):
        """
        The links go before the counts, the order every other tag writer uses.

        bulk_add_tag_mapping, bulk_add_tags_to_instances and bulk_remove_tags_from_instances
        all take the link rows and then the tag rows. A cascade delete that took them the
        other way round held the count row a tag removal needed while that removal held the
        link row the delete needed, and Postgres stopped one of the two (#17474).
        """
        product = self.products[0]
        product.tags = ["order-tag"]
        product.save()

        through_table = Product.tags.through._meta.db_table
        tag_table = Product.tags.tag_model._meta.db_table

        with CaptureQueriesContext(connection) as ctx:
            bulk_remove_all_tags(Product, Product.objects.filter(pk=product.pk))

        statements = [query["sql"] for query in ctx.captured_queries]
        delete_at = next(
            index for index, sql in enumerate(statements)
            if sql.startswith("DELETE") and through_table in sql
        )
        update_at = next(
            index for index, sql in enumerate(statements)
            if sql.startswith("UPDATE") and tag_table in sql
        )
        self.assertLess(
            delete_at, update_at,
            msg="the tag links must be deleted before the tag counts are decremented, "
                f"got: {statements}",
        )


class FindingDeleteTagLockOrderTest(TestCase):

    # Regression: a single-object DELETE /api/v2/findings/{id}/ (Finding.delete())
    # decremented tag counts through tagulous's per-object clear(), which issues one
    # count UPDATE per tag in the manager's own order -- NOT the ascending tag-id order
    # that bulk_remove_all_tags (#15486) and the add path (#15652) use. Because a count
    # UPDATE takes a row lock, two concurrent single-finding deletes touching an
    # overlapping tag set could take those tag-row locks in opposite orders and deadlock
    # (Postgres 40P01, "while updating tuple ... in relation dojo_tagulous_finding_tags").
    # Routing the delete through bulk_remove_all_tags gives every caller one shared lock
    # order, so the cycle cannot form.

    def setUp(self):
        self.reporter = User.objects.create_user(username="finding-del-lock-user")
        product_type = Product_Type.objects.create(name="PT-Finding-Del-Lock")
        product = Product.objects.create(
            name="Finding Del Lock Product", description="test", prod_type=product_type,
        )
        engagement = Engagement.objects.create(
            name="E-Finding-Del-Lock", product=product,
            target_start=timezone.now(), target_end=timezone.now(),
        )
        test_type = Test_Type.objects.create(name="Finding Del Lock Test Type")
        self.test = Test.objects.create(
            title="T-Finding-Del-Lock", engagement=engagement, test_type=test_type,
            target_start=timezone.now(), target_end=timezone.now(),
        )

    def test_finding_delete_decrements_tag_counts_in_ascending_tag_id_order(self):
        """
        The decrement UPDATEs must be ordered, because their order is the lock order.

        Tags are attached in an order unrelated to their ids so that the manager's own
        iteration order and "ascending id" cannot coincide by luck.
        """
        finding = Finding.objects.create(
            title="Finding Del Lock", severity="Low", test=self.test, reporter=self.reporter,
        )
        finding.tags = ["zeta-tag", "alpha-tag", "mid-tag"]
        finding.save()

        tag_model = Finding.tags.tag_model
        our_tag_ids = set(
            tag_model.objects.filter(
                name__in=["zeta-tag", "alpha-tag", "mid-tag"],
            ).values_list("pk", flat=True),
        )
        self.assertEqual(len(our_tag_ids), 3, "expected the three tags to exist")

        locked_order = []
        original_filter = tag_model.objects.filter

        def record_filter(*args, **kwargs):
            # Only the per-tag count UPDATEs (filter(pk=<tag id>).update(...)) take the
            # row locks that can deadlock; ignore any other tag-model lookups.
            if kwargs.get("pk") in our_tag_ids:
                locked_order.append(kwargs["pk"])
            return original_filter(*args, **kwargs)

        with patch.object(tag_model.objects, "filter", side_effect=record_filter):
            finding.delete(product_grading_option=False)

        self.assertEqual(
            len(locked_order), 3,
            msg=f"expected one decrement per tag, got {locked_order}",
        )
        self.assertEqual(
            locked_order, sorted(locked_order),
            msg="tag rows must be locked in ascending id order so concurrent single-finding "
                f"deletes cannot deadlock; got {locked_order} (tag ids: {sorted(our_tag_ids)})",
        )


class BulkAddTagsToInstancesLockOrderTest(TestCase):

    # Regression (import deadlock): bulk_add_tags_to_instances issued the per-tag count
    # UPDATE -- which locks that tag's row in dojo_tagulous_finding_tags and, inside an
    # import, holds it until the surrounding transaction commits -- in caller-supplied
    # tag order. Two concurrent imports adding an overlapping set of tags could take
    # those row locks in opposite orders and deadlock (Postgres 40P01). This is the
    # add-path twin of the bulk_remove_all_tags deadlock fixed in #15486; the count
    # UPDATEs must be issued in a deterministic ascending tag-id order.

    def setUp(self):
        self.tag_model = Finding.tags.tag_model
        self.reporter = User.objects.create_user(username="add-lock-order-user")
        product_type = Product_Type.objects.create(name="PT-Add-Lock-Order")
        product = Product.objects.create(
            name="Add Lock Order Product", description="test", prod_type=product_type,
        )
        engagement = Engagement.objects.create(
            name="E-Add-Lock-Order", product=product,
            target_start=timezone.now(), target_end=timezone.now(),
        )
        test_type = Test_Type.objects.create(name="Add Lock Order Test Type")
        self.test = Test.objects.create(
            title="T-Add-Lock-Order", engagement=engagement, test_type=test_type,
            target_start=timezone.now(), target_end=timezone.now(),
        )

    def _make_finding(self, title):
        return Finding.objects.create(
            title=title, severity="Low", test=self.test, reporter=self.reporter,
        )

    def test_tag_count_increments_are_issued_in_ascending_tag_id_order(self):
        """
        The count UPDATEs must be ordered, because their order is the lock order.

        The three tags are created first, in an order deliberately unrelated to the
        order they are later supplied to bulk_add_tags_to_instances, so that "supplied
        order" and "ascending id" cannot coincide by luck.
        """
        # Create the tags first so their ids are fixed (zeta < alpha < mid by id).
        seed = self._make_finding("F-seed")
        for name in ("zeta-tag", "alpha-tag", "mid-tag"):
            seed.tags.add(name)

        tag_ids_by_name = dict(
            self.tag_model.objects.filter(
                name__in=["zeta-tag", "alpha-tag", "mid-tag"],
            ).values_list("name", "pk"),
        )
        self.assertEqual(len(tag_ids_by_name), 3, "expected the three tags to exist")

        # Fresh findings carrying none of these tags, so every tag produces a new
        # relationship and therefore a count UPDATE.
        findings = [self._make_finding(f"F-add-{i}") for i in range(3)]

        locked_order = []
        original_filter = self.tag_model.objects.filter

        def record_filter(*args, **kwargs):
            if "pk" in kwargs:
                locked_order.append(kwargs["pk"])
            return original_filter(*args, **kwargs)

        # Supplied in an order that is NOT ascending id: alpha, then zeta, then mid.
        supplied = ["alpha-tag", "zeta-tag", "mid-tag"]
        with patch.object(self.tag_model.objects, "filter", side_effect=record_filter):
            bulk_add_tags_to_instances(tag_or_tags=supplied, instances=findings)

        self.assertEqual(
            len(locked_order), 3,
            msg=f"expected one count UPDATE per tag, got {locked_order}",
        )
        self.assertEqual(
            locked_order, sorted(locked_order),
            msg="tag rows must be locked in ascending id order so concurrent imports "
                f"cannot deadlock; got {locked_order} "
                f"(tag ids: {sorted(tag_ids_by_name.items(), key=itemgetter(1))})",
        )


class BulkTagsChangedSignalTest(TestCase):

    """The bulk helpers send no m2m_changed, so they say what they wrote through bulk_tags_changed."""

    def setUp(self):
        product_type = Product_Type.objects.create(name="PT-Bulk-Signal")
        self.product = Product.objects.create(name="Bulk Signal Product", description="test", prod_type=product_type)
        self.instances = [
            BulkTagUtilsTest._make_location(self, f"signal-{i}.example.com", self.product) for i in range(3)
        ]
        self.model_class = type(self.instances[0])
        self.sent = []

        def record(sender, **kwargs):
            kwargs.pop("signal", None)
            self.sent.append((sender, kwargs))

        bulk_tags_changed.connect(record, weak=False, dispatch_uid="test-bulk-tags-changed")
        self.addCleanup(bulk_tags_changed.disconnect, dispatch_uid="test-bulk-tags-changed")

    def _expected(self, tag_names, action):
        return (
            self.model_class,
            {
                "instance_ids": sorted(instance.pk for instance in self.instances),
                "tag_names": tag_names,
                "tag_field_name": "tags",
                "action": action,
            },
        )

    def test_an_add_is_sent_once(self):
        bulk_add_tags_to_instances("signal-a", self.instances)
        self.assertEqual(self.sent, [self._expected(["signal-a"], "add")])

    def test_an_add_that_writes_nothing_sends_nothing(self):
        bulk_add_tags_to_instances("signal-a", self.instances)
        self.sent.clear()
        bulk_add_tags_to_instances("signal-a", self.instances)
        self.assertEqual(self.sent, [])

    def test_a_remove_is_sent(self):
        bulk_add_tags_to_instances("signal-a", self.instances)
        self.sent.clear()
        bulk_remove_tags_from_instances("signal-a", self.instances)
        self.assertEqual(self.sent, [self._expected(["signal-a"], "remove")])

    def test_a_remove_that_writes_nothing_sends_nothing(self):
        bulk_remove_tags_from_instances("signal-absent", self.instances)
        self.assertEqual(self.sent, [])

    def test_a_mapping_is_sent_with_every_name(self):
        bulk_add_tag_mapping({"signal-a": self.instances[:2], "signal-b": self.instances[2:]})
        self.assertEqual(self.sent, [self._expected(["signal-a", "signal-b"], "add")])

    def test_removing_every_tag_sends_nothing(self):
        bulk_add_tags_to_instances("signal-a", self.instances)
        self.sent.clear()
        bulk_remove_all_tags(self.model_class, self.model_class.objects.filter(pk__in=[i.pk for i in self.instances]))
        self.assertEqual(self.sent, [])
