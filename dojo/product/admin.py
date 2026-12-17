from django.contrib import admin

from dojo.product.models import Product, Product_Line


@admin.register(Product_Line)
class ProductLineAdmin(admin.ModelAdmin):

    """Admin support for the Product_Line model."""


@admin.register(Product)
class ProductAdmin(admin.ModelAdmin):

    """Admin support for the Product model."""
