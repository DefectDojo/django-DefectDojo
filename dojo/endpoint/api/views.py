import logging

from rest_framework import mixins, viewsets
from rest_framework.parsers import MultiPartParser
from rest_framework.permissions import IsAuthenticated

from dojo.authorization import api_permissions as permissions
from dojo.endpoint.api.serializer import EndpointMetaImporterSerializer
from dojo.importers.name_aliases import ENDPOINT_META_IMPORT_NAME_ALIASES, ImportNameAliasesMixin
from dojo.models import Finding
from dojo.product.queries import get_authorized_products

logger = logging.getLogger(__name__)


# Authorization: authenticated users, DjangoModelPermissions
class EndpointMetaImporterView(
    ImportNameAliasesMixin, mixins.CreateModelMixin, viewsets.GenericViewSet,
):

    """
    Imports a CSV file into a product to propagate arbitrary meta and tags on endpoints.

    By Names:
    - Provide `product_name` (or `asset_name`) of existing product

    By ID:
    - Provide the id of the product in the `product` parameter

    In this scenario Defect Dojo will look up the product by the provided details.
    """

    serializer_class = EndpointMetaImporterSerializer
    import_name_aliases = ENDPOINT_META_IMPORT_NAME_ALIASES
    parser_classes = [MultiPartParser]
    queryset = Finding.objects.none()
    permission_classes = (
        IsAuthenticated,
        permissions.UserHasMetaImportPermission,
    )

    def perform_create(self, serializer):
        serializer.save()

    def get_queryset(self):
        return get_authorized_products("edit")
