from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Iterable

# The relationship_data key a URL location's finding reference carries the host's other reported names in. See
# LocationAssociationData.reported_host.
REPORTED_HOST_KEY = "reported_host"
# The relationship_data key a finding reference carries the host operating system a scanner reported in. See
# LocationAssociationData.host_os.
HOST_OS_KEY = "os"


@dataclass(frozen=True)
class LocationData:
    type: str
    data: dict[str, Any] | None = None
    # Per-finding data for the reference between the finding and this location (never part of the location's
    # identity). Excluded from equality and hashing, so two LocationData that differ only here are the same location.
    association: LocationAssociationData | None = field(default=None, compare=False)

    def __post_init__(self) -> None:
        if not self.data:
            error_msg = "'data' must be provided."
            raise ValueError(error_msg)

    @classmethod
    def url(
        cls,
        *,
        url: str = "",
        host: str = "",
        port: int | None = None,
        protocol: str = "",
        path: str = "",
        query: str = "",
        fragment: str = "",
        user_info: str = "",
        association: LocationAssociationData | None = None,
    ) -> LocationData:
        """
        A URL or a bare host. ``association`` is optional data for the finding's reference to this location, such as
        the host's other reported names (see ``LocationAssociationData.reported_host``). It never changes the
        location's identity, its value or any finding hash.
        """
        return cls(
            type="url",
            data={
                "url": url,
                "host": host,
                "port": port,
                "protocol": protocol,
                "path": path,
                "query": query,
                "fragment": fragment,
                "user_info": user_info,
            },
            association=association or None,
        )

    @classmethod
    def code(
        cls,
        *,
        file_path: str = "",
        line: int | None = None,
        end_line: int | None = None,
        snippet: str = "",
        source_object: str = "",
        sink_object: str = "",
        source_file_path: str = "",
        source_line: int | None = None,
    ) -> LocationData:
        """
        A static-analysis code coordinate. Identity is file_path (+ line);
        the remaining keys are volatile context expected to ride the finding
        reference rather than the location identity, so unset ones are omitted.
        """
        data: dict[str, Any] = {"file_path": file_path, "line": line}
        context = {
            "end_line": end_line,
            "snippet": snippet,
            "source_object": source_object,
            "sink_object": sink_object,
            "source_file_path": source_file_path,
            "source_line": source_line,
        }
        # Truthiness filter (not set membership): never hashes `value`, so the
        # unset check can't crash on an unhashable value a parser might pass.
        # Drops None/""/0/empty — all "no data" for these context fields.
        data.update({key: value for key, value in context.items() if value})
        return cls(type="code", data=data)

    @classmethod
    def dependency(
        cls,
        *,
        purl: str = "",
        purl_type: str = "",
        namespace: str = "",
        name: str = "",
        version: str = "",
        qualifiers: str = "",
        subpath: str = "",
        artifact_hashes: dict[str, list[str]] | None = None,
        license_expression: str = "",
        file_path: str = "",
        component_type: str = "",
        cpes: list[str] | None = None,
    ) -> LocationData:
        """
        A software component. ``component_type`` is the CycloneDX ``component.type``
        (library, application, machine-learning-model, ...) when the report says;
        empty means unknown, which a consumer reads as library. ``cpes`` are the CPE
        identifiers the report names for the component (see ``cpe_strings``). Neither
        is part of its identity (the purl is).
        """
        return cls(
            type="dependency",
            data={
                "purl": purl,
                "purl_type": purl_type,
                "namespace": namespace,
                "name": name,
                "version": version,
                "qualifiers": qualifiers,
                "subpath": subpath,
                "artifact_hashes": artifact_hashes or {},
                "license_expression": license_expression,
                "file_path": file_path,
                "component_type": component_type,
                "cpes": cpes or [],
            },
        )

    @classmethod
    def host(
        cls,
        *,
        hostname: str,
        os_family: str = "",
        os_version: str = "",
        kernel: str = "",
        architecture: str = "",
    ) -> LocationData:
        """
        A machine identified by its name: the system name, NetBIOS name or DNS name a
        scanner reports, stored exactly as reported. Identity is the hostname alone; the
        other keys describe the machine and are not part of its identity. Report a host's
        IP addresses as ``url`` locations alongside this one, not in ``hostname``.
        """
        return cls(
            type="host",
            data={
                "hostname": hostname,
                "os_family": os_family,
                "os_version": os_version,
                "kernel": kernel,
                "architecture": architecture,
            },
        )

    @classmethod
    def domain(
        cls,
        *,
        fqdn: str,
        apex: str = "",
    ) -> LocationData:
        """
        A DNS name: a subdomain, an apex domain or a wildcard name such as ``*.example.com``.
        Report it as the scanner or certificate gives it; the consumer lowercases it, drops a
        trailing dot and converts an internationalized name to its ASCII form, so identity is
        that normalized name. ``apex`` is the registrable domain the name sits under when the
        tool knows it, and describes the name rather than identifying it.

        DefectDojo Pro stores domain, ip and cert locations; Community Edition does not register
        these types and drops them, as it does container images.

        A DNS name is not a host. A machine known by its name is ``host``; a name a
        recon tool resolved or a certificate covers is ``domain``. Never pass an IP address here.
        """
        return cls(type="domain", data={"fqdn": fqdn, "apex": apex})

    @classmethod
    def ip(
        cls,
        *,
        address: str,
        asn: int | None = None,
        asn_organization: str = "",
        network: str = "",
        provider: str = "",
    ) -> LocationData:
        """
        An IP address, IPv4 or IPv6, with no port or scheme. Identity is the canonical
        address, so ``2001:DB8::1`` and ``2001:db8:0:0::1`` are one location. The other keys
        describe the address when the tool knows them: the announcing ``asn`` and its
        ``asn_organization``, the registry ``network`` it sits in as CIDR, and the cloud or CDN
        ``provider`` that serves it. An ``asn`` outside 1 to 4294967295 is stored as unknown. A web
        service on the address stays a ``url`` location.
        """
        return cls(
            type="ip",
            data={
                "address": address,
                "asn": asn,
                "asn_organization": asn_organization,
                "network": network,
                "provider": provider,
            },
        )

    @classmethod
    def cert(
        cls,
        *,
        sha256: str,
        subject_cn: str = "",
        issuer: str = "",
        serial_number: str = "",
        not_before: str = "",
        not_after: str = "",
        sans: list[str] | str | None = None,
    ) -> LocationData:
        """
        An X.509 certificate, identified by the SHA-256 fingerprint of its DER encoding,
        written as hex with or without colons. The other keys describe the certificate:
        the subject common name, the issuer, the serial number, the validity window as
        ISO 8601 timestamps (read as UTC when they carry no offset; a time that cannot be
        read is stored as unknown) and the subject alternative names, a list of names or a
        single name. Report the names a certificate covers as ``domain`` locations too when
        they matter on their own.
        """
        return cls(
            type="cert",
            data={
                "sha256": sha256,
                "subject_cn": subject_cn,
                "issuer": issuer,
                "serial_number": serial_number,
                "not_before": not_before,
                "not_after": not_after,
                # One name passed as a string is one name, not a list of its characters.
                "sans": [sans] if isinstance(sans, str) else list(sans or []),
            },
        )

    @classmethod
    def image(
        cls,
        *,
        registry: str = "",
        repository: str = "",
        digest: str = "",
        tag: str = "",
        oci_source: str = "",
        oci_revision: str = "",
    ) -> LocationData:
        """
        A container image a finding was found in. Exactly these six keys, always
        present, so every consumer reads one shape: ``registry`` and ``repository``
        as reported (the consumer normalises Docker Hub aliases and the ``library/``
        prefix), ``digest`` as ``sha256:<64 hex>`` when the scanner knows it, ``tag``
        as reported, and the ``org.opencontainers.image.source`` / ``.revision``
        labels when the tool exposes image labels. Identity is the digest when
        present, else registry/repository:tag; an image with neither digest nor
        tag is still a valid location for its repository.
        """
        return cls(
            type="image",
            data={
                "registry": registry,
                "repository": repository,
                "digest": digest,
                "tag": tag,
                "oci_source": oci_source,
                "oci_revision": oci_revision,
            },
        )

    @classmethod
    def cpe(cls, *, cpe: str) -> LocationData:
        """
        A platform named by a CPE: a CPE 2.3 formatted string (``cpe:2.3:a:vendor:product:1.2.3:...``)
        or a CPE 2.2 URI (``cpe:/a:vendor:product:1.2.3``), passed as the report gives it. The consumer
        binds both spellings to one canonical CPE 2.3 string, which is the identity, and skips a value
        that is not a CPE. Emit one only for the finding the report ties the CPE to: a CPE location is
        never matched to findings by its vendor, product or version.

        DefectDojo Pro stores cpe locations; Community Edition does not register this type and drops it,
        as it does container images.
        """
        return cls(type="cpe", data={"cpe": cpe})

    @classmethod
    def cloud_resource(
        cls,
        *,
        resource_id: str,
        provider: str = "",
        account_id: str = "",
        region: str = "",
        service: str = "",
        resource_type: str = "",
        resource_name: str = "",
        labels: list[str] | None = None,
    ) -> LocationData:
        """
        A cloud resource a posture check reported on. ``resource_id`` is the identity: the
        provider's own identifier, an AWS ARN, an Azure resource ID (``/subscriptions/...``) or a
        GCP full resource name (``//service.googleapis.com/...``). The other keys describe the
        resource; the consumer fills a blank one from the identifier when it can.

        The type string is ``cloud``, not ``cloud_resource``: ``Location.location_type`` holds
        12 characters. DefectDojo Pro stores cloud locations; Community Edition does not register
        this type and drops it, as it does container images.
        """
        return cls(
            type="cloud",
            data={
                "provider": provider,
                "account_id": account_id,
                "region": region,
                "service": service,
                "resource_type": resource_type,
                "resource_id": resource_id,
                "resource_name": resource_name,
                "labels": labels or [],
            },
        )


def cpe_strings(values: Any) -> list[str]:
    """
    The CPE identifiers from a report's ``cpes`` list, in order and without repeats.
    Scanners write either bare strings or ``{"cpe": "..."}`` objects (Syft's current
    schema, which Grype copies into its matches); anything else is skipped.
    """
    cpes: list[str] = []
    for value in values if isinstance(values, list) else []:
        cpe = value.get("cpe") if isinstance(value, dict) else value
        if isinstance(cpe, str) and cpe.strip() and cpe.strip() not in cpes:
            cpes.append(cpe.strip())
    return cpes


def split_image_reference(reference: str) -> dict[str, str]:
    """
    Split ``[registry/]repository[:tag][@digest]`` into its raw parts without
    normalising them. The first path segment is a registry only when it contains a
    dot or a colon or is ``localhost``; ``nginx:1.25`` therefore has no registry and
    the consumer decides what the default registry is. Returns empty strings for the
    parts that are absent, and an empty dict for an empty reference.
    """
    text = (reference or "").strip()
    if not text:
        return {}
    digest = ""
    if "@" in text:
        text, _, digest = text.partition("@")
    registry = ""
    first, sep, rest = text.partition("/")
    if sep and ("." in first or ":" in first or first == "localhost"):
        registry, text = first, rest
    tag = ""
    last_segment = text.rsplit("/", 1)[-1]
    if ":" in last_segment:
        text, _, tag = text.rpartition(":")
    return {"registry": registry, "repository": text, "tag": tag, "digest": digest}


@dataclass(frozen=True)
class LocationAssociationData:
    relationship_type: str = ""
    relationship_data: dict[str, Any] = field(default_factory=dict)

    def __bool__(self) -> bool:
        return bool(self.relationship_type) or bool(self.relationship_data)

    @classmethod
    def host_os(cls, os_name: str | None) -> LocationAssociationData:
        """Association recording the host operating system a scanner reported; empty (falsey) when unknown."""
        os_name = (os_name or "").strip()
        return cls(relationship_data={HOST_OS_KEY: os_name}) if os_name else cls()

    @classmethod
    def combine(cls, *parts: LocationAssociationData | None) -> LocationAssociationData | None:
        """
        One association holding the relationship data of all ``parts``, e.g. a host's OS and its reported names.
        Empty or None parts are skipped; the first relationship type wins. None when nothing is left.
        """
        relationship_type = ""
        relationship_data: dict[str, Any] = {}
        for part in parts:
            if not part:
                continue
            relationship_type = relationship_type or part.relationship_type
            relationship_data.update(part.relationship_data)
        if not relationship_type and not relationship_data:
            return None
        return cls(relationship_type=relationship_type, relationship_data=relationship_data)

    @classmethod
    def reported_host(cls, *, hostname: str | None, ips: Iterable[str | None]) -> LocationAssociationData | None:
        """
        The names a scanner reported for one host, for a URL location whose host is only one of them.

        Returns ``relationship_data == {"reported_host": {"hostname": hostname, "ip": [ip, ...]}}`` only when the
        report gives both a hostname and at least one IP address for the host; otherwise None. The IPs are IPv4 or
        IPv6, in canonical form, in report order without repeats; values that are not IP addresses are skipped. A
        hostname that is itself an IP address, or a URL rather than a name, is not a hostname.
        """
        name = (hostname or "").strip()
        if not name or "/" in name or _canonical_ip(name):
            return None
        addresses: list[str] = []
        for value in ips:
            address = _canonical_ip(value)
            if address and address not in addresses:
                addresses.append(address)
        if not addresses:
            return None
        return cls(relationship_data={REPORTED_HOST_KEY: {"hostname": name, "ip": addresses}})


def _canonical_ip(value: Any) -> str:
    """The canonical text of an IPv4 or IPv6 address, or an empty string when ``value`` is not one."""
    if not isinstance(value, str):
        return ""
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return ""
