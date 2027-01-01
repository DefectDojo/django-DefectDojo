# Regression: saving an SLA configuration whose severity days changed re-saved every product that uses it, one
# full-row UPDATE (plus every Product receiver) per product, so the request grew with the product count. Setting
# the products' async_updating lock is now one UPDATE.
from unittest.mock import patch

from django.db import connection
from django.test.utils import CaptureQueriesContext

from dojo.models import Product, Product_Type, SLA_Configuration
from dojo.sla_config.helpers import async_update_sla_expiration_dates_sla_config_sync

from .dojo_test_case import DojoTestCase, versioned_fixtures

DISPATCH = "dojo.celery_dispatch.dojo_dispatch_task"


@versioned_fixtures
class SLAConfigurationSaveQueriesTest(DojoTestCase):

    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        self.sla_config = SLA_Configuration.objects.create(name="Save queries", critical=7)
        self.product_type = Product_Type.objects.create(name="SLA save queries")
        self.products = []

    def _add_products(self, count):
        for n in range(len(self.products), count):
            self.products.append(Product.objects.create(
                name=f"SLA save queries {n}",
                description="-",
                prod_type=self.product_type,
                sla_configuration=self.sla_config,
            ))

    def _change_critical(self):
        """Save the configuration with a new critical day count; return the queries and the dispatch mock."""
        # A dispatched update releases these when it finishes; with the dispatch patched out nothing does.
        SLA_Configuration.objects.filter(id=self.sla_config.id).update(async_updating=False)
        Product.objects.filter(sla_configuration=self.sla_config).update(async_updating=False)
        sla_config = SLA_Configuration.objects.get(id=self.sla_config.id)
        sla_config.critical += 1
        with patch(DISPATCH) as dispatch, CaptureQueriesContext(connection) as queries:
            sla_config.save()
        return queries.captured_queries, dispatch

    def test_query_count_does_not_follow_the_product_count(self):
        counts = {}
        for products in (2, 20):
            self._add_products(products)
            queries, _ = self._change_critical()
            counts[products] = len(queries)
        self.assertEqual(counts[2], counts[20], msg=f"SLA configuration save query count follows the product count: {counts}")

    def test_every_product_is_locked_and_the_update_is_dispatched_once(self):
        self._add_products(5)
        _, dispatch = self._change_critical()

        self.assertEqual(
            set(Product.objects.filter(sla_configuration=self.sla_config, async_updating=True).values_list("id", flat=True)),
            {product.id for product in self.products},
        )
        self.assertEqual(1, dispatch.call_count, msg=dispatch.call_args_list)
        args, kwargs = dispatch.call_args
        self.assertIs(async_update_sla_expiration_dates_sla_config_sync, args[0])
        self.assertEqual(self.sla_config.id, args[1])
        self.assertEqual(sorted(product.id for product in self.products), sorted(args[2]))
        self.assertEqual({"severities": ["Critical"]}, kwargs)

    def test_unchanged_configuration_locks_nothing(self):
        self._add_products(3)
        SLA_Configuration.objects.filter(id=self.sla_config.id).update(async_updating=False)
        Product.objects.filter(sla_configuration=self.sla_config).update(async_updating=False)
        sla_config = SLA_Configuration.objects.get(id=self.sla_config.id)
        with patch(DISPATCH) as dispatch:
            sla_config.save()
        dispatch.assert_not_called()
        self.assertFalse(Product.objects.filter(sla_configuration=self.sla_config, async_updating=True).exists())
