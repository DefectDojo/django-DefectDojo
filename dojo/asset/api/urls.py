from dojo.asset.api.views import AssetViewSet


def add_asset_urls(router):
    router.register(r"assets", AssetViewSet, basename="asset")
    # RBAC alias endpoints moved to Pro under legacy authorization:
    #   asset_groups, asset_members → pro/product_groups, pro/product_members
    return router
