from dojo.product.api.views import ProductViewSet


def add_product_urls(router):
    router.register("products", ProductViewSet, basename="product")
    return router
