from django.db import migrations, models

BLANK_DESCRIPTION_DEFAULT = "No description provided."
ENGAGEMENT_TYPE_DEFAULT = "Interactive"
OPEN_ENGAGEMENT_STATUS = "Not Started"
CLOSED_ENGAGEMENT_STATUS = "Completed"


def fill_values_full_clean_refuses(apps, schema_editor):
    # With Locations on, every save of a Product or an Engagement runs full_clean(). It refuses a
    # blank Product description and a NULL Engagement type or status, which instances that ran with
    # Locations off could store (through the API, for one). Those rows could not be saved again, a
    # rename included, so they get the model defaults. Queryset updates: no save signals run here.
    product = apps.get_model("dojo", "Product")
    engagement = apps.get_model("dojo", "Engagement")
    product.objects.filter(description="").update(description=BLANK_DESCRIPTION_DEFAULT)
    engagement.objects.filter(engagement_type__isnull=True).update(engagement_type=ENGAGEMENT_TYPE_DEFAULT)
    engagement.objects.filter(status__isnull=True, active=False).update(status=CLOSED_ENGAGEMENT_STATUS)
    engagement.objects.filter(status__isnull=True).update(status=OPEN_ENGAGEMENT_STATUS)


class Migration(migrations.Migration):

    """
    Locations is always on (DD_V3_FEATURE_LOCATIONS=False is ignored).

    1. EndpointMigrationState records how far the Endpoints to Locations migration got, so the
       initializer can skip an instance already migrated and resume a pass that stopped.
    2. The values full_clean() refuses with Locations on are filled in, so every row stays saveable.
    """

    dependencies = [
        ("dojo", "0318_remove_tool_types_and_configurations"),
    ]

    operations = [
        migrations.CreateModel(
            name="EndpointMigrationState",
            fields=[
                ("id", models.AutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("last_endpoint_id", models.BigIntegerField(blank=True, help_text="The last Endpoint id the latest pass migrated through. A resumed pass starts after it.", null=True)),
                ("started_at", models.DateTimeField(blank=True, help_text="When the latest pass started.", null=True)),
                ("completed_at", models.DateTimeField(blank=True, help_text="When the latest pass reached the last Endpoint. Empty while a pass runs or after one stopped.", null=True)),
                ("failed_endpoints", models.PositiveIntegerField(default=0, help_text="Endpoints the passes since the last full pass could not migrate.")),
            ],
            options={
                "verbose_name": "Endpoint migration state",
                "verbose_name_plural": "Endpoint migration state",
            },
        ),
        # Not reversible in a meaningful way: the filled values cannot be told apart from ones a user set.
        migrations.RunPython(fill_values_full_clean_refuses, migrations.RunPython.noop),
    ]
