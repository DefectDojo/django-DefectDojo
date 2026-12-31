# Regression: dojo.0263 stops an upgrade when a language type exists twice.
from django.db import connection
from django.db.migrations.loader import MigrationLoader

from dojo.models import Language_Type, Languages, Product, Product_Type
from unittests.dojo_test_case import DojoTestCase

MIGRATION = ("dojo", "0263_language_type_unique_language")


class TestLanguageTypeUniqueMigration(DojoTestCase):

    """
    Runs 0263 on the test database, inside the one transaction a real upgrade gives it.

    Changing the foreign keys queues trigger events, and PostgreSQL refuses to alter a table while
    one is pending on it ("cannot ALTER TABLE because it has pending trigger events").
    """

    def setUp(self):
        loader = MigrationLoader(connection)
        self.migration = loader.get_migration(*MIGRATION)
        self.before = loader.project_state(self.migration.dependencies)
        self.after = self.migration.mutate_state(self.before)
        self.column = self.migration.operations[-1]
        with connection.schema_editor() as editor:
            self.column.database_backwards("dojo", editor, self.after, self.before)
        product_type = Product_Type.objects.create(name="Languages")
        self.products = [
            Product.objects.create(name=f"Languages {number}", description="x", prod_type=product_type)
            for number in range(2)
        ]

    def settle(self):
        """End the setup's own trigger events, which a real upgrade would have committed long before."""
        with connection.cursor() as cursor:
            cursor.execute("SET CONSTRAINTS ALL IMMEDIATE")
            cursor.execute("SET CONSTRAINTS ALL DEFERRED")

    def migrate(self):
        self.settle()
        with connection.schema_editor() as editor:
            for operation in self.migration.operations:
                target = self.before if operation is not self.column else self.after
                operation.database_forwards("dojo", editor, self.before, target)

    def is_unique(self):
        with connection.cursor() as cursor:
            constraints = connection.introspection.get_constraints(cursor, "dojo_language_type")
        return any(c["unique"] and c["columns"] == ["language"] for c in constraints.values())

    def create_languages(self, *pairs):
        for language, product in pairs:
            Languages.objects.create(language=language, product=product, files=1, blank=1, comment=1, code=1)

    def assert_merged_into(self, kept):
        self.assertEqual([kept.pk], list(Language_Type.objects.filter(language="Regression").values_list("pk", flat=True)))
        self.assertEqual(
            [(kept.pk, product.pk) for product in self.products],
            list(Languages.objects.order_by("product_id").values_list("language_id", "product_id")),
        )
        self.assertTrue(self.is_unique())

    def test_duplicates_on_different_products_are_merged(self):
        kept = Language_Type.objects.create(language="Regression", color="#111111")
        duplicate = Language_Type.objects.create(language="Regression", color="#222222")
        self.create_languages((kept, self.products[0]), (duplicate, self.products[1]))

        self.migrate()

        self.assert_merged_into(kept)

    def test_duplicates_on_the_same_product_are_merged(self):
        """(language, product) is unique already, so the extra rows have to go before the rest are moved."""
        kept = Language_Type.objects.create(language="Regression", color="#111111")
        duplicates = [Language_Type.objects.create(language="Regression", color="#222222") for _ in range(2)]
        first, second = self.products
        self.create_languages((kept, first), (duplicates[0], first), (duplicates[0], second), (duplicates[1], second))

        self.migrate()

        self.assert_merged_into(kept)

    def test_without_duplicates_nothing_is_merged(self):
        only = Language_Type.objects.create(language="Regression", color="#111111")
        self.create_languages((only, self.products[0]))

        self.migrate()

        self.assertEqual([only.pk], list(Languages.objects.values_list("language_id", flat=True)))
        self.assertTrue(self.is_unique())
