# Trivy Operator: an opt-in System Settings option that removes the pod-template-hash from ReplicaSet
# names. It starts off, so existing findings keep their hash codes.

from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("dojo", "0318_remove_tool_types_and_configurations"),
    ]

    operations = [
        migrations.AddField(
            model_name="system_settings",
            name="trivy_operator_strip_replicaset_hash",
            field=models.BooleanField(db_default=False, default=False, help_text="Remove the pod-template-hash Kubernetes adds to ReplicaSet names, so a rollout keeps the same findings. Turning this on changes the identity of existing Trivy Operator ReplicaSet findings once.", verbose_name="Trivy Operator: remove the ReplicaSet hash"),
        ),
    ]
