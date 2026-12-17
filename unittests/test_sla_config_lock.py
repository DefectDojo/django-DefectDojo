# Regression: setting and releasing the SLA recalculation lock saved the whole configuration as it was loaded,
# reverting an edit saved in between.
from dojo.models import Product, SLA_Configuration
from dojo.sla_config.helpers import update_sla_expiration_dates_sla_config_sync

from .dojo_test_case import DojoTestCase, versioned_fixtures


@versioned_fixtures
class SLAConfigurationLockTest(DojoTestCase):

    fixtures = ["dojo_testdata.json"]

    def _edit_meanwhile(self, sla_config):
        SLA_Configuration.objects.filter(id=sla_config.id).update(name="Edited meanwhile", description="edited")

    def _state(self, sla_config):
        persisted = SLA_Configuration.objects.get(id=sla_config.id)
        return {"name": persisted.name, "description": persisted.description, "async_updating": persisted.async_updating}

    def test_the_update_releases_its_lock_and_keeps_an_edit_saved_meanwhile(self):
        sla_config = SLA_Configuration.objects.create(name="Before the update", description="old")
        SLA_Configuration.objects.filter(id=sla_config.id).update(async_updating=True)
        loaded = SLA_Configuration.objects.get(id=sla_config.id)
        self._edit_meanwhile(sla_config)

        update_sla_expiration_dates_sla_config_sync(loaded, Product.objects.none())

        self.assertEqual({"name": "Edited meanwhile", "description": "edited", "async_updating": False}, self._state(sla_config))

    def test_moving_a_product_keeps_an_edit_saved_meanwhile(self):
        target = SLA_Configuration.objects.create(name="Target", description="old")
        product = Product.objects.get(id=1)
        product.sla_configuration = SLA_Configuration.objects.get(id=target.id)
        self._edit_meanwhile(target)

        product.save()

        self.assertEqual("Edited meanwhile", self._state(target)["name"])
        self.assertEqual("edited", self._state(target)["description"])
