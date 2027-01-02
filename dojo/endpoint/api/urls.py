from dojo.endpoint.api.views import EndpointMetaImporterView


def register_endpoint_meta_import(router):
    """
    Register the endpoint_meta_import route.

    It imports metadata onto Locations. The endpoints and endpoint_status routes are the read-only
    compatibility viewsets in dojo/location/api/endpoint_compat.py, registered in dojo/urls.py.
    """
    router.register(r"endpoint_meta_import", EndpointMetaImporterView, basename="endpointmetaimport")
    return router
