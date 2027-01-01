"""
Concurrency tests for the writes of inherited tags.

Tagulous keeps a reference count on every tag row, and every writer of a tag updates it. An import that creates its
engagement does so in one transaction, so the rows of the inherited tags stay locked until it ends. Written in the
order of a Python set, which differs between processes, two imports for assets with the same tags could each hold a
row the other needed: ``deadlock detected ... in relation "dojo_tagulous_engagement_inherited_tags"``.

These tests use a second real database connection and real commits, as test_importers_test_tags_deadlock.py does.
"""

import threading

from django.db import OperationalError, connection, connections, transaction
from django.db.models import F
from django.test import SimpleTestCase
from django.utils import timezone
from parameterized import parameterized

from dojo.importers.auto_create_context import AutoCreateContextManager
from dojo.models import Engagement, Product
from dojo.tags.inheritance import _sync_inheritance_for_ids, _sync_inherited_tags  # noqa: PLC2701 -- tested directly
from dojo.tags.utils import bulk_add_tag_mapping, bulk_add_tags_to_instances, bulk_remove_all_tags
from unittests.test_importers_test_tags_deadlock import (
    WAIT_TIMEOUT_SECONDS,
    _backend_pid,
    _CommittedTestMixin,
    _is_waiting_on_a_lock,
    _wait_for,
)

TAG_FIELDS = [("inherited_tags",), ("tags",)]


def _tag_model(field_name):
    return Engagement._meta.get_field(field_name).related_model


def _sync_one(engagement, names):
    _sync_inherited_tags(engagement, names)


def _sync_in_bulk(engagement, names):
    _sync_inheritance_for_ids(Engagement, [engagement.pk], target_tag_names=set(names))


def _add(engagement, names):
    engagement.tags.add(*names)


def _add_mapping(engagement, names):
    bulk_add_tag_mapping({name: [engagement] for name in names})


def _add_to_instances(engagement, names):
    bulk_add_tags_to_instances(names, [engagement])


# Regression: a reimport that created its engagement failed with "deadlock detected ... while updating tuple (...) in
# relation dojo_tagulous_engagement_inherited_tags".
class TestInheritedTagsLockOrder(_CommittedTestMixin, SimpleTestCase):

    def setUp(self):
        super().setUp()
        # Runs before the shared cleanup, which deletes the engagements and the product
        self.addCleanup(self._remove_inherited_tags)

    def _remove_inherited_tags(self):
        for engagement in Engagement.objects.filter(product=self.product):
            engagement.inherited_tags.clear()
            engagement.tags.clear()
            engagement.delete()
        self.product.tags.clear()
        for tag_model in (_tag_model("inherited_tags"), _tag_model("tags"), Product.tags.tag_model):
            tag_model.objects.filter(name__startswith=self.suffix).delete()

    def _create_tag_rows(self, *names):
        """Create the tag rows of an engagement in the order given, so their ids ascend in it."""
        for field_name, in TAG_FIELDS:
            for name in names:
                _tag_model(field_name).objects.create(name=name)

    def _product_inherits(self, *names):
        self.product.tags.set(names)
        # Not save(): switched on after the tags are there, so nothing propagates them in the background.
        Product.objects.filter(pk=self.product.pk).update(enable_product_tag_inheritance=True)

    def _run_against_a_writer_in_id_order(self, field_name, first_name, second_name, operation):
        """Run ``operation`` while another transaction takes the two tag rows in ascending id order."""
        tag_model = _tag_model(field_name)
        first, second = (tag_model.objects.get(name=name).pk for name in (first_name, second_name))
        self.assertLess(first, second)
        return self._run_against_a_writer(
            lambda: tag_model.objects.filter(pk=first).update(count=F("count")),
            lambda: tag_model.objects.filter(pk=second).update(count=F("count")),
            operation,
        )

    def _run_against_a_writer(self, first_step, second_step, operation):
        """Run ``operation`` while another transaction takes ``first_step``, waits for it to block, and goes on."""
        main_pid = _backend_pid()
        writer_holds_first = threading.Event()
        errors = []

        def write():
            try:
                with connection.cursor() as cursor:
                    cursor.execute(f"SET lock_timeout = '{WAIT_TIMEOUT_SECONDS}s'")
                with transaction.atomic():
                    first_step()
                    writer_holds_first.set()
                    _wait_for(lambda: _is_waiting_on_a_lock(main_pid), "the operation to wait on a tag row")
                    second_step()
            except BaseException as exc:
                errors.append(exc)
            finally:
                connections.close_all()

        writer = threading.Thread(target=write, daemon=True)
        writer.start()
        self.assertTrue(writer_holds_first.wait(WAIT_TIMEOUT_SECONDS), "the concurrent writer did not start")
        try:
            result = operation()
        except OperationalError as exc:
            self.fail(f"the write of inherited tags lost a lock conflict: {exc}")
        finally:
            writer.join(WAIT_TIMEOUT_SECONDS)
        self.assertFalse(writer.is_alive(), "the concurrent writer did not finish")
        self.assertEqual(errors, [], msg=f"the concurrent writer lost a lock conflict: {errors}")
        return result

    def _assert_tags(self, engagement, names):
        engagement = Engagement.objects.get(pk=engagement.pk)
        for field_name, in TAG_FIELDS:
            tags = {tag.name: tag.count for tag in getattr(engagement, field_name).all()}
            self.assertEqual(dict.fromkeys(names, 1), tags, msg=field_name)

    @parameterized.expand(TAG_FIELDS)
    def test_an_import_that_creates_its_engagement_does_not_deadlock(self, field_name):
        # The order a set of these names has in this process, which is the order they used to be written in. The rows
        # are created the other way round, so that order is never the order of their ids.
        high, low = {self._tag_name("a"), self._tag_name("b")}
        self._create_tag_rows(low, high)
        self._product_inherits(low, high)

        engagement = self._run_against_a_writer_in_id_order(
            field_name, low, high,
            lambda: AutoCreateContextManager().get_or_create_engagement(
                engagement_name=f"Created by the import {self.suffix}",
                product_name=self.product.name,
                product_type_name=self.product_type.name,
                auto_create_context=True,
            ),
        )

        self._assert_tags(engagement, [low, high])

    @parameterized.expand(
        [
            (field_name, case, sync)
            for sync in (_sync_one, _sync_in_bulk)
            for field_name, in TAG_FIELDS
            for case in ("removes_the_lower_id", "removes_the_higher_id")
        ],
    )
    def test_a_sync_that_removes_one_tag_and_adds_another_does_not_deadlock(self, field_name, case, sync):
        low, high = self._tag_name("low"), self._tag_name("high")
        removed, added = (low, high) if case == "removes_the_lower_id" else (high, low)
        self._create_tag_rows(low, high)
        self._other_engagement_with(low, high)
        _sync_inherited_tags(self.engagement, [removed])
        engagement = Engagement.objects.get(pk=self.engagement.pk)

        def in_a_transaction():
            with transaction.atomic():
                sync(engagement, [added])

        self._run_against_a_writer_in_id_order(field_name, low, high, in_a_transaction)

        for name, in TAG_FIELDS:
            self.assertEqual([added], [tag.name for tag in getattr(Engagement.objects.get(pk=engagement.pk), name).all()])
            self.assertEqual(2, _tag_model(name).objects.get(name=added).count)
            self.assertEqual(1, _tag_model(name).objects.get(name=removed).count)

    def _other_engagement_with(self, *names):
        """Another engagement that uses these tags, so no row is deleted when the one under test drops it."""
        other = Engagement.objects.create(
            name=f"Other {self.suffix}", product=self.product, target_start=timezone.now(), target_end=timezone.now(),
        )
        _sync_inherited_tags(other, names)

    @parameterized.expand([(field_name, sync) for sync in (_sync_one, _sync_in_bulk) for field_name, in TAG_FIELDS])
    def test_a_sync_that_removes_a_tag_and_creates_another_does_not_deadlock(self, field_name, sync):
        # A writer that only adds creates the missing tag first and updates the existing one after it.
        shared, new, old = (self._tag_name(label) for label in ("shared", "new", "old"))
        self._other_engagement_with(shared, old)
        _sync_inherited_tags(self.engagement, [old])
        engagement = Engagement.objects.get(pk=self.engagement.pk)
        tag_model = _tag_model(field_name)

        def in_a_transaction():
            with transaction.atomic():
                sync(engagement, [shared, new])

        self._run_against_a_writer(
            lambda: tag_model.objects.create(name=new),
            lambda: tag_model.objects.filter(name=shared).update(count=F("count")),
            in_a_transaction,
        )

        for name, in TAG_FIELDS:
            tags = getattr(Engagement.objects.get(pk=engagement.pk), name).all()
            self.assertEqual({shared: 2, new: 1}, {tag.name: tag.count for tag in tags}, msg=name)
            self.assertEqual(1, _tag_model(name).objects.get(name=old).count)

    @parameterized.expand([(field_name, sync) for sync in (_sync_one, _sync_in_bulk) for field_name, in TAG_FIELDS])
    def test_a_tag_stored_in_another_case_is_locked_too(self, field_name, sync):
        stored, old = self._tag_name("Shared"), self._tag_name("old")
        self._create_tag_rows(stored, old)
        self._other_engagement_with(stored, old)
        _sync_inherited_tags(self.engagement, [old])
        engagement = Engagement.objects.get(pk=self.engagement.pk)

        def in_a_transaction():
            with transaction.atomic():
                sync(engagement, [self._tag_name("shared")])

        self._run_against_a_writer_in_id_order(field_name, stored, old, in_a_transaction)

        for name, in TAG_FIELDS:
            tags = getattr(Engagement.objects.get(pk=engagement.pk), name).all()
            self.assertEqual({stored: 2}, {tag.name: tag.count for tag in tags}, msg=name)

    def test_deleting_the_tags_of_an_object_takes_inherited_tags_first(self):
        # The order every sync writes the two fields in.
        name = self._tag_name("shared")
        self._other_engagement_with(name)
        _sync_inherited_tags(self.engagement, [name])

        def in_a_transaction():
            with transaction.atomic():
                bulk_remove_all_tags(Engagement, Engagement.objects.filter(pk=self.engagement.pk).values("pk"))

        self._run_against_a_writer(
            lambda: _tag_model("inherited_tags").objects.filter(name=name).update(count=F("count")),
            lambda: _tag_model("tags").objects.filter(name=name).update(count=F("count")),
            in_a_transaction,
        )

        for field_name, in TAG_FIELDS:
            self.assertEqual(1, _tag_model(field_name).objects.get(name=name).count, msg=field_name)

    @parameterized.expand([(_add,), (_add_mapping,), (_add_to_instances,)])
    def test_the_first_spelling_given_is_the_one_stored(self, add):
        for first, second in (("critical", "CRITICAL"), ("HIGH", "high")):
            with self.subTest(first=first):
                add(self.engagement, [self._tag_name(first), self._tag_name(second)])
                stored = _tag_model("tags").objects.filter(name__iexact=self._tag_name(first))
                self.assertEqual([(self._tag_name(first), 1)], list(stored.values_list("name", "count")))

    @parameterized.expand([(_add,), (_add_mapping,), (_add_to_instances,)])
    def test_new_tags_are_created_in_one_order_whatever_their_case(self, add):
        # "B" and "b" are one tag, so a caller that gives either must create it after "a".
        add(self.engagement, [self._tag_name("B"), self._tag_name("a")])

        created = _tag_model("tags").objects.filter(name__startswith=self.suffix).order_by("pk")
        self.assertEqual([self._tag_name("a"), self._tag_name("B")], list(created.values_list("name", flat=True)))

    @parameterized.expand([(_sync_one,), (_sync_in_bulk,)])
    def test_new_tags_are_created_in_name_order(self, sync):
        # A new row holds its unique name until the transaction ends, so these too need one order.
        names = [self._tag_name(f"{number:02}") for number in range(12)]

        sync(self.engagement, names)

        for field_name, in TAG_FIELDS:
            created = _tag_model(field_name).objects.filter(name__startswith=self.suffix).order_by("pk")
            self.assertEqual(names, list(created.values_list("name", flat=True)))
