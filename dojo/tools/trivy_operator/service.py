import re

# Kubernetes appends the pod-template-hash to the name of every ReplicaSet a
# Deployment creates (e.g. "nginx-deployment-965685897"). The hash is built from
# the same alphabet as other generated names, so it only ever uses these characters.
REPLICASET_HASH_SUFFIX = re.compile(r"-[bcdfghjklmnpqrstvwxz2456789]{6,10}$")


def build_service(labels):
    """
    Build the `service` value for a finding from the Trivy Operator report labels.

    For a ReplicaSet the generated hash suffix is removed, because it changes on every
    rollout. Keeping it would give each deploy a new `service` value, so reimports
    with `close_old_findings` could never close findings from earlier deploys.
    """
    resource_namespace = labels.get("trivy-operator.resource.namespace", "")
    resource_kind = labels.get("trivy-operator.resource.kind", "")
    resource_name = labels.get("trivy-operator.resource.name", "")
    container_name = labels.get("trivy-operator.container.name", "")
    if resource_kind == "ReplicaSet":
        resource_name = REPLICASET_HASH_SUFFIX.sub("", resource_name)
    service = f"{resource_namespace}/{resource_kind}/{resource_name}"
    if container_name:
        service = f"{service}/{container_name}"
    return service
