import re

# Kubernetes appends the pod-template-hash to the name of every ReplicaSet a
# Deployment creates (e.g. "nginx-deployment-965685897"). The hash is a 32-bit
# number written with the alphabet Kubernetes uses for generated names, so it is
# 8 to 10 of these characters in practice.
REPLICASET_HASH_SUFFIX = re.compile(r"-[bcdfghjklmnpqrstvwxz2456789]{8,10}$")


def build_resource_name(labels):
    """
    Return the resource name from the Trivy Operator report labels, without the
    pod-template-hash when the resource is a ReplicaSet.

    The hash changes on every rollout, so it is kept out of `service` and
    `description`, which identify the finding.
    """
    resource_kind = labels.get("trivy-operator.resource.kind", "")
    resource_name = labels.get("trivy-operator.resource.name", "")
    if resource_kind == "ReplicaSet":
        resource_name = REPLICASET_HASH_SUFFIX.sub("", resource_name)
    return resource_name


def build_replicaset_note(labels):
    """
    Return a `**replicaset:** <full name>` line when the pod-template-hash was
    removed from the resource name, else None.

    It goes in `steps_to_reproduce`, which is not part of the hash code, so the
    full ReplicaSet name stays visible without changing the finding's identity.
    """
    resource_name = labels.get("trivy-operator.resource.name", "")
    if resource_name == build_resource_name(labels):
        return None
    return "**replicaset:** " + resource_name


def build_service(labels):
    """
    Build the `service` value for a finding from the Trivy Operator report labels.

    For a ReplicaSet the generated hash suffix is removed, because it changes on every
    rollout. `service` is part of every hash code, so keeping it would give each
    deploy new hash codes, and a reimport would create its findings again instead
    of matching the existing ones.
    """
    resource_namespace = labels.get("trivy-operator.resource.namespace", "")
    resource_kind = labels.get("trivy-operator.resource.kind", "")
    resource_name = build_resource_name(labels)
    container_name = labels.get("trivy-operator.container.name", "")
    service = f"{resource_namespace}/{resource_kind}/{resource_name}"
    if container_name:
        service = f"{service}/{container_name}"
    return service
