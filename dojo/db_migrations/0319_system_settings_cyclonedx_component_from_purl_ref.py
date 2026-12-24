# CycloneDX: an opt-in System Settings option that takes the component name and version from a purl
# reference missing from the BOM. It starts off, so existing findings keep their hash codes.

from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("dojo", "0318_remove_tool_types_and_configurations"),
    ]

    operations = [
        migrations.AddField(
            model_name="system_settings",
            name="cyclonedx_component_from_purl_ref",
            field=models.BooleanField(db_default=False, default=False, help_text="When a CycloneDX vulnerability points at a component missing from the BOM (a VEX kept apart from its SBOM), take the component name and version from the reference when it is a purl. Turning this on changes the identity of those existing findings once.", verbose_name="CycloneDX: component from a purl reference"),
        ),
    ]
