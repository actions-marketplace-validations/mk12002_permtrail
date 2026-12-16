"""Organisation-specific rules, declared in YAML.

A custom rule names a permission nobody in your cluster should hold, or should
hold only with a reason. It is deliberately not a programming language: it
matches grants, with the same scope and wildcard handling as the built-in rules,
and there is nothing in it to execute.
"""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass

from permtrail.core.models import Confidence, Priority, Severity
from permtrail.parsers.rbac import Grant
from permtrail.rules.catalog import RuleSpec
from permtrail.rules.context import AnalysisContext

_PRIORITY_BY_SEVERITY = {
    Severity.CRITICAL: Priority.P0,
    Severity.HIGH: Priority.P1,
    Severity.MEDIUM: Priority.P2,
    Severity.LOW: Priority.P3,
    Severity.INFO: Priority.P3,
}


@dataclass(frozen=True)
class CustomRule:
    """Fires on a grant permitting any listed verb on any listed resource."""

    spec: RuleSpec
    verbs: tuple[str, ...]
    resources: tuple[str, ...]
    api_groups: tuple[str, ...]
    #: ``any``, ``cluster`` or ``namespace``.
    scope: str = "any"
    #: Globs over ``Kind/namespace/name`` (``Kind/name`` for users and groups).
    except_subjects: tuple[str, ...] = ()

    def matched(self, grant: Grant) -> list[str]:
        if self.scope == "cluster" and not grant.cluster_wide:
            return []
        if self.scope == "namespace" and grant.cluster_wide:
            return []
        return [
            f"{verb} {resource}" + (f".{group}" if group else "")
            for verb in self.verbs
            for resource in self.resources
            for group in self.api_groups
            if grant.matches(verb, resource, group)
        ]


def make_spec(
    rule_id: str, title: str, severity: Severity, description: str, remediation: str
) -> RuleSpec:
    return RuleSpec(
        id=rule_id,
        family="custom",
        title=title,
        description=description,
        severity=severity,
        confidence=Confidence.HIGH,
        remediation=remediation,
        false_positive_note="Defined in your own configuration file, not by Permtrail.",
    )


def resource_path(kind: str, namespace: str | None, name: str) -> str:
    return f"{kind}/{namespace}/{name}" if namespace else f"{kind}/{name}"


def derive_all(ctx: AnalysisContext, rules: tuple[CustomRule, ...]) -> None:
    for rule in rules:
        seen: set[tuple[tuple[str, str, str], str | None, str]] = set()
        for grant in ctx.rbac.grants:
            if not ctx.grant_in_scope(grant):
                continue
            subject = grant.subject
            path = resource_path(subject.kind, subject.namespace, subject.name)
            if any(fnmatch.fnmatchcase(path, pattern) for pattern in rule.except_subjects):
                continue
            permitted = rule.matched(grant)
            key = (subject.key, grant.namespace, grant.binding_name)
            if not permitted or key in seen:
                continue
            seen.add(key)
            ctx.add_finding(
                rule.spec.finding(
                    resource_kind=subject.kind,
                    resource_name=subject.name,
                    resource_namespace=subject.namespace,
                    evidence=grant.evidence,
                    description=(
                        f"{subject.label()} can {', '.join(permitted)} {grant.scope_label()} via "
                        f"{grant.provenance()}. {rule.spec.description}"
                    ),
                    node=subject.to_node(),
                    cluster_scoped=grant.cluster_wide,
                    base_priority=_PRIORITY_BY_SEVERITY[rule.spec.severity],
                    details=(f"Grant: {grant.rule.describe()}",),
                )
            )
