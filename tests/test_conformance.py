"""Every RBAC risk the Kubernetes project documents, and a safe neighbour of each.

The manifests are tool-neutral, so the same suite can be pointed at any analyser.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from permtrail.core import engine
from permtrail.core.models import NodeType, Priority, Report

SUITE = Path(__file__).parent / "fixtures" / "conformance"

ADMIN, NODE, SECRETS = NodeType.CLUSTER_ADMIN, NodeType.NODE, NodeType.SECRET

#: directory -> (rule that must fire somewhere, target ``app/ci`` must reach)
CASES = {
    "list-secrets": ("E4", SECRETS),
    "create-pods": ("E1", ADMIN),
    "create-deployments": ("E1", ADMIN),
    "patch-workload": ("E8", ADMIN),
    "exec-into-pod": ("E3", ADMIN),
    "create-persistentvolumes": ("E14", NODE),
    "nodes-proxy-get": ("E10", NODE),
    "escalate-verb": ("E6", ADMIN),
    "bind-verb": ("E6", ADMIN),
    "patch-clusterrolebindings": ("E6", ADMIN),
    "impersonate": ("E5", ADMIN),
    "csr-approval": ("E11", ADMIN),
    "token-request": ("E9", ADMIN),
    "admission-webhooks": ("E12", ADMIN),
    "mutating-admission-policy": ("E12", ADMIN),
    "patch-namespaces": ("E15", NODE),
    "provider-auth-configmap": ("E13", ADMIN),
    "builtin-cluster-admin": ("H2", ADMIN),
    "builtin-edit": ("E1", ADMIN),
    "implicit-group": ("H2", ADMIN),
    "tekton-taskrun": ("E16", ADMIN),
}


def _scan(path: Path) -> Report:
    return engine.scan(engine.ScanOptions(target=path)).report


def _reached(report: Report) -> set[NodeType]:
    return {p.terminal.node_type for p in report.critical_paths() if p.source.name == "ci"}


def test_every_directory_is_asserted():
    directories = {d.name for d in SUITE.iterdir() if d.is_dir()}
    assert directories == set(CASES) | {"rolebinding-to-cluster-resource"}


@pytest.mark.parametrize("name", CASES)
def test_the_vulnerable_manifest_reaches_its_target(name):
    rule_id, target = CASES[name]
    report = _scan(SUITE / name / "vulnerable.yaml")
    assert rule_id in {f.rule_id for f in report.findings}
    assert target in _reached(report)


@pytest.mark.parametrize("directory", sorted(d.name for d in SUITE.iterdir() if d.is_dir()))
def test_the_safe_neighbour_reaches_nothing(directory):
    report = _scan(SUITE / directory / "safe.yaml")
    assert _reached(report) == set()
    about_ci = [f for f in report.findings if f.resource_name == "ci"]
    assert [f.rule_id for f in about_ci if f.priority is Priority.P0] == []
