import logging

from django.core.exceptions import ValidationError
from rest_framework import serializers

from dojo.endpoint.utils import endpoint_meta_import
from dojo.importers.auto_create_context import AutoCreateContextManager
from dojo.importers.name_aliases import ENDPOINT_META_IMPORT_NAME_ALIASES, normalize_import_name_aliases
from dojo.location.feature import locations_enabled
from dojo.location.models import Location
from dojo.models import Product
from dojo.system_settings.behaviour import get_setting as get_behaviour_setting
from dojo.utils import is_scan_file_too_large

logger = logging.getLogger(__name__)


class EndpointMetaImporterSerializer(serializers.Serializer):
    file = serializers.FileField(required=True)
    create_endpoints = serializers.BooleanField(default=True, required=False)
    create_tags = serializers.BooleanField(default=True, required=False)
    create_dojo_meta = serializers.BooleanField(default=False, required=False)
    product_name = serializers.CharField(required=False)
    # Alias, translated to product_name before the permission classes run (dojo.importers.name_aliases)
    asset_name = serializers.CharField(
        required=False, write_only=True, help_text="Same as product_name. Send one or the other, or both with the same value.",
    )
    product = serializers.PrimaryKeyRelatedField(
        queryset=Product.objects.all(), required=False,
    )
    # extra fields populated in response
    # need to use the _id suffix as without the serializer framework gets
    # confused
    product_id = serializers.IntegerField(read_only=True)

    def to_internal_value(self, data):
        return super().to_internal_value(normalize_import_name_aliases(data, ENDPOINT_META_IMPORT_NAME_ALIASES))

    def validate(self, data):
        file = data.get("file")
        if file and is_scan_file_too_large(file):
            msg = f"Report file is too large. Maximum supported size is {get_behaviour_setting("SCAN_FILE_MAX_SIZE")} MB"
            raise serializers.ValidationError(msg)

        return data

    def save(self):
        data = self.validated_data
        file = data.get("file")
        create_endpoints = data.get("create_endpoints", True)
        create_tags = data.get("create_tags", True)
        create_dojo_meta = data.get("create_dojo_meta", False)
        auto_create = AutoCreateContextManager()
        # Process the context to make an conversions needed. Catch any exceptions
        # in this case and wrap them in a DRF exception
        try:
            auto_create.process_import_meta_data_from_dict(data)
            # Get an existing product
            product = auto_create.get_target_product_if_exists(**data)
            if not product:
                product = auto_create.get_target_product_by_id_if_exists(**data)
        except (ValueError, TypeError) as e:
            # Raise an explicit drf exception here
            raise ValidationError(str(e))
        try:
            if locations_enabled():
                endpoint_meta_import(
                    file,
                    product,
                    create_endpoints,
                    create_tags,
                    create_dojo_meta,
                    origin="API",
                    object_class=Location,
                )
            else:
                # TODO: Delete this after the move to Locations
                endpoint_meta_import(
                    file,
                    product,
                    create_endpoints,
                    create_tags,
                    create_dojo_meta,
                    origin="API",
                )
        except SyntaxError as se:
            raise Exception(se)
        except ValueError as ve:
            raise Exception(ve)
