"""X1 and C1: where a path enters the cluster, and where it leaves."""

from __future__ import annotations

import pytest

from permtrail.core import diff, engine
from permtrail.core.models import NodeType, Priority

ADMIN_WEB = """
apiVersion: v1
kind: ServiceAccount
metadata: {name: web, namespace: app}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: web-admin}
subjects: [{kind: ServiceAccount, name: web, namespace: app}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: web, namespace: app}
spec:
  template:
    metadata: {labels: {app: web}}
    spec:
      serviceAccountName: web
      containers: [{name: web, image: registry.invalid/web:1.0}]
"""

SERVICE = """
---
apiVersion: v1
kind: Service
metadata: {name: web, namespace: app%s}
spec: {type: %s, selector: {app: web}}
"""

INGRESS = """
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: {name: web, namespace: app}
spec:
  rules:
    - http:
        paths: [{path: /, pathType: Prefix, backend: {service: {name: web, port: {number: 80}}}}]
"""

ROUTE = """
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: {name: web, namespace: app}
spec: {rules: [{backendRefs: [{name: web, port: 80}]}]}
"""

INTERNAL = ', annotations: {networking.gke.io/load-balancer-type: "Internal"}'


def _scan(tmp_path, text, name="m.yaml"):
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return engine.scan(engine.ScanOptions(target=path))


def _x1(result):
    return [f for f in result.report.findings if f.rule_id == "X1"]


@pytest.mark.parametrize(
    ("extra", "exposed"),
    [
        (SERVICE % ("", "LoadBalancer"), True),
        (SERVICE % ("", "NodePort"), True),
        (SERVICE % ("", "ClusterIP"), False),
        (SERVICE % (INTERNAL, "LoadBalancer"), False),
        (SERVICE % ("", "ClusterIP") + INGRESS, True),
        (SERVICE % ("", "ClusterIP") + ROUTE, True),
        (INGRESS, False),  # names a Service that is not in the input
        ("", False),
    ],
)
def test_x1_fires_only_when_something_exposes_the_workload(tmp_path, extra, exposed):
    result = _scan(tmp_path, ADMIN_WEB + extra)
    assert bool(_x1(result)) is exposed
    starts_at_workload = any(
        p.source.node_type is NodeType.WORKLOAD for p in result.report.critical_paths()
    )
    assert starts_at_workload is exposed


def test_x1_is_p0_when_admin_is_two_steps_away(tmp_path):
    (finding,) = _x1(_scan(tmp_path, ADMIN_WEB + SERVICE % ("", "LoadBalancer")))
    assert finding.priority is Priority.P0
    assert "cluster-admin" in finding.description


def test_x1_needs_a_mounted_token(tmp_path):
    text = ADMIN_WEB.replace(
        "serviceAccountName: web", "serviceAccountName: web\n      automountServiceAccountToken: false"
    )
    assert _x1(_scan(tmp_path, text + SERVICE % ("", "LoadBalancer"))) == []


def test_exposing_a_powerful_workload_is_a_new_path(tmp_path):
    """Every step existed before. What is new is that anyone can start it."""
    before = _scan(tmp_path, ADMIN_WEB, "before.yaml")
    after = _scan(tmp_path, ADMIN_WEB + SERVICE % ("", "LoadBalancer"), "after.yaml")
    result = diff.compare(
        before.report, after.report, baseline_graph=before.graph, candidate_graph=after.graph
    )
    assert {p.source.label() for p in result.introduced_critical_paths} == {"Deployment app/web"}


CLOUD = """
apiVersion: v1
kind: ServiceAccount
metadata:
  name: uploader
  namespace: app
  annotations: {%s}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: ci, namespace: app}
"""

POD_CREATOR = """
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: pods, namespace: app}
rules: [{apiGroups: [""], resources: [pods], verbs: [create]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: ci-pods, namespace: app}
subjects: [{kind: ServiceAccount, name: ci, namespace: app}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: pods}
"""


@pytest.mark.parametrize(
    "annotation",
    [
        'eks.amazonaws.com/role-arn: "arn:aws:iam::000000000000:role/uploader"',
        'iam.gke.io/gcp-service-account: "uploader@example.invalid"',
        'azure.workload.identity/client-id: "00000000-0000-0000-0000-000000000000"',
    ],
)
def test_c1_needs_someone_else_to_reach_the_identity(tmp_path, annotation):
    alone = _scan(tmp_path, CLOUD % annotation)
    assert not [f for f in alone.report.findings if f.rule_id == "C1"]

    result = _scan(tmp_path, CLOUD % annotation + POD_CREATOR)
    (finding,) = [f for f in result.report.findings if f.rule_id == "C1"]
    assert finding.resource_name == "uploader"
    assert "ServiceAccount app/ci" in finding.description
