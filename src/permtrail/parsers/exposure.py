"""Which workloads can be reached from outside the cluster?

A privilege path starts somewhere. An over-powered ServiceAccount on an internal
batch job and the same account on an internet-facing web server are different
problems, because one of them is a single application bug away from being used.

Exposure is resolved only through Services: an Ingress or HTTPRoute names a
Service, a Service selects pods. Everything here is read from declarations, so a
LoadBalancer kept private by a cloud firewall still counts - which is why rule
X1 is MEDIUM confidence.
"""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from typing import Any

from permtrail.core.models import Evidence
from permtrail.parsers.loader import LoadedDocument, deep_get
from permtrail.parsers.workloads import WorkloadDef

#: Route kinds whose ``backendRefs`` name Services.
GATEWAY_ROUTE_KINDS = frozenset({"HTTPRoute", "GRPCRoute", "TLSRoute", "TCPRoute", "UDPRoute"})
EXPOSURE_KINDS = frozenset({"Service", "Ingress"}) | GATEWAY_ROUTE_KINDS

#: Annotations with which the major providers mark a load balancer internal.
_INTERNAL_LB_ANNOTATIONS: tuple[tuple[str, frozenset[str]], ...] = (
    ("service.beta.kubernetes.io/aws-load-balancer-scheme", frozenset({"internal"})),
    (
        "service.beta.kubernetes.io/aws-load-balancer-internal",
        frozenset({"true", "0.0.0.0/0"}),
    ),
    ("networking.gke.io/load-balancer-type", frozenset({"internal"})),
    ("cloud.google.com/load-balancer-type", frozenset({"internal"})),
    ("service.beta.kubernetes.io/azure-load-balancer-internal", frozenset({"true"})),
)


@dataclass(frozen=True)
class Exposure:
    """How a workload is reachable, and the manifest that says so."""

    reason: str
    evidence: Evidence


def _dicts(value: Any) -> Iterator[dict]:
    if isinstance(value, list):
        yield from (entry for entry in value if isinstance(entry, dict))


def _is_internal(doc: LoadedDocument) -> bool:
    annotations = deep_get(doc.body, ("metadata", "annotations"))
    if not isinstance(annotations, dict):
        return False
    return any(
        str(annotations.get(key, "")).lower() in values
        for key, values in _INTERNAL_LB_ANNOTATIONS
    )


def _ingress_services(doc: LoadedDocument) -> Iterator[str]:
    backends = [
        deep_get(doc.body, ("spec", "defaultBackend")),
        deep_get(doc.body, ("spec", "backend")),
    ]
    for rule in _dicts(deep_get(doc.body, ("spec", "rules"))):
        backends += [p.get("backend") for p in _dicts(deep_get(rule, ("http", "paths")))]
    for backend in backends:
        name = deep_get(backend, ("service", "name")) or deep_get(backend, ("serviceName",))
        if name:
            yield str(name)


def _route_services(doc: LoadedDocument) -> Iterator[tuple[str, str]]:
    for rule in _dicts(deep_get(doc.body, ("spec", "rules"))):
        for ref in _dicts(rule.get("backendRefs")):
            if ref.get("name") and str(ref.get("kind") or "Service") == "Service":
                yield str(ref.get("namespace") or doc.namespace or "default"), str(ref["name"])


def exposed_workloads(
    documents: Sequence[LoadedDocument], workloads: Sequence[WorkloadDef]
) -> dict[str, Exposure]:
    """Map workload node id -> the first (in sorted order) reason it is exposed."""
    selectors: dict[tuple[str, str], dict[str, str]] = {}
    exposed: list[tuple[str, str, Exposure]] = []

    for doc in documents:
        namespace = doc.namespace or "default"
        if doc.kind == "Service":
            selector = deep_get(doc.body, ("spec", "selector"))
            if isinstance(selector, dict) and selector:
                selectors[(namespace, doc.name)] = {str(k): str(v) for k, v in selector.items()}
            service_type = deep_get(doc.body, ("spec", "type"))
            external_ips = deep_get(doc.body, ("spec", "externalIPs"))
            if service_type in ("LoadBalancer", "NodePort") and not _is_internal(doc):
                reason = f"Service {namespace}/{doc.name} of type {service_type}"
                exposed.append((namespace, doc.name, Exposure(reason, doc.evidence)))
            elif external_ips:
                reason = f"Service {namespace}/{doc.name} with externalIPs"
                exposed.append((namespace, doc.name, Exposure(reason, doc.evidence)))
        elif doc.kind == "Ingress":
            for name in _ingress_services(doc):
                reason = f"Ingress {namespace}/{doc.name} through Service {namespace}/{name}"
                exposed.append((namespace, name, Exposure(reason, doc.evidence)))
        elif doc.kind in GATEWAY_ROUTE_KINDS:
            for target_namespace, name in _route_services(doc):
                reason = (
                    f"{doc.kind} {namespace}/{doc.name} through Service {target_namespace}/{name}"
                )
                exposed.append((target_namespace, name, Exposure(reason, doc.evidence)))

    result: dict[str, Exposure] = {}
    for namespace, service, exposure in sorted(exposed, key=lambda e: (e[0], e[1], e[2].reason)):
        selector = selectors.get((namespace, service))
        if not selector:
            continue
        for workload in workloads:
            if workload.namespace == namespace and all(
                workload.labels.get(k) == v for k, v in selector.items()
            ):
                result.setdefault(workload.to_node().id, exposure)
    return result
