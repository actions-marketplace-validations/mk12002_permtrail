"""NetworkPolicy parsing and coverage analysis.

Kubernetes networking is default-allow: until a NetworkPolicy selects a pod,
every other pod in the cluster can reach it. Coverage - which pods are selected
by at least one policy - is therefore the question worth answering, and it is
what :func:`policy_coverage` computes.

Admission-policy resources (PodSecurity configuration, Kyverno, Gatekeeper) are
also detected here, because rule E2's confidence depends on whether anything in
the input would actually stop a privileged pod.
"""

from __future__ import annotations

import fnmatch
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from typing import Any

from permtrail.core.models import Evidence
from permtrail.parsers.loader import LoadedDocument, line_of
from permtrail.parsers.rbac import LabelSelector
from permtrail.parsers.workloads import WorkloadDef

#: Namespace label that switches on built-in PodSecurity admission.
POD_SECURITY_ENFORCE_LABEL = "pod-security.kubernetes.io/enforce"

#: Enforce levels that actually block privileged pods.
RESTRICTIVE_LEVELS = frozenset({"baseline", "restricted"})

#: Kyverno stores its policies as these kinds under a ``kyverno.io`` API group.
#: The kind "Policy" is generic, so the group is checked too.
KYVERNO_KINDS = frozenset({"ClusterPolicy", "Policy"})

#: Gatekeeper Constraint *instances* live under this API group; the concrete
#: kind (K8sPSPPrivilegedContainer, ...) is user-defined by the constraint
#: template, so the group is the reliable signal, not an enumerated kind list.
GATEKEEPER_CONSTRAINT_GROUP = "constraints.gatekeeper.sh"

#: Admission-related kinds Permtrail can see but cannot *prove* enforce pod
#: security from the manifest alone: an external webhook whose logic it cannot
#: read, a CEL policy needing a separate Deny binding, a deprecated PSP whose
#: effect depends on the admission plugin and RBAC, or a Gatekeeper template
#: with no bound constraint. Recorded for the report, but they never silence E2.
ADMISSION_PRESENT_KINDS = frozenset(
    {
        "PodSecurityPolicy",
        "ValidatingAdmissionPolicy",
        "ValidatingAdmissionPolicyBinding",
        "ValidatingWebhookConfiguration",
        "ConstraintTemplate",
    }
)

#: The two ways a pod reaches its node that a policy has to close before E2 is
#: silenced. Blocking one is not enough: a root pod with ``hostPath: /`` owns the
#: node without ever being privileged. Matched case-folded with separators
#: removed, so "hostPath", "host_path" and Kyverno's "X(hostPath)" all hit.
NODE_ROUTES = frozenset({"privileged", "hostpath"})

#: Gatekeeper library constraints are named after what they check.
GATEKEEPER_KIND_ROUTES = {
    "k8spspprivilegedcontainer": "privileged",
    "k8spsphostfilesystem": "hostpath",
}

#: Free text in a policy. "privileged" in an error message enforces nothing.
PROSE_KEYS = frozenset({"message", "name", "description", "messageexpression"})


@dataclass(frozen=True)
class NetworkPolicyDef:
    """A NetworkPolicy, reduced to selector and rule shape."""

    name: str
    namespace: str
    evidence: Evidence
    pod_selector: LabelSelector
    selects_all_pods: bool
    policy_types: tuple[str, ...]
    ingress_rules: tuple[dict, ...] = ()
    egress_rules: tuple[dict, ...] = ()
    ingress_line: int | None = None
    egress_line: int | None = None

    @property
    def has_ingress_type(self) -> bool:
        return "Ingress" in self.policy_types or not self.policy_types

    @property
    def has_egress_type(self) -> bool:
        # Without policyTypes, Kubernetes applies Egress if there are egress rules.
        return "Egress" in self.policy_types or (not self.policy_types and bool(self.egress_rules))

    def allows_all_ingress(self) -> bool:
        """Does some ingress rule admit every pod in the cluster?"""
        return self.has_ingress_type and any(
            _admits_everyone(rule.get("from")) for rule in self.ingress_rules
        )

    def allows_all_egress(self) -> bool:
        """Does some egress rule allow every destination on every port?

        A rule limited to ports is a restriction: the usual "DNS to anywhere"
        rule does not let a process reach an arbitrary service.
        """
        return self.has_egress_type and any(
            not rule.get("ports") and _admits_everyone(rule.get("to")) for rule in self.egress_rules
        )

    def matches(self, labels: dict[str, str]) -> bool:
        if self.selects_all_pods:
            return True
        return self.pod_selector.matches(labels)


def _admits_everyone(peers: object) -> bool:
    """A missing or empty peer list means everyone; so does one all-matching peer."""
    if not peers:
        return True
    return isinstance(peers, list) and any(
        isinstance(peer, dict) and _is_everyone(peer) for peer in peers
    )


def _is_everyone(peer: dict) -> bool:
    """Every pod in every namespace, or every address.

    ``podSelector: {}`` on its own is *not* that: with no namespaceSelector it
    means every pod in the policy's own namespace, the ordinary "allow within the
    namespace" rule. Next to a namespaceSelector, both have to match.
    """
    block = peer.get("ipBlock")
    if isinstance(block, dict):
        return block.get("cidr") in ("0.0.0.0/0", "::/0") and not block.get("except")
    if "namespaceSelector" not in peer:
        return False
    return _selects_all(peer["namespaceSelector"]) and _selects_all(peer.get("podSelector"))


def _selects_all(selector: object) -> bool:
    if not isinstance(selector, dict):
        return selector is None
    return not selector.get("matchLabels") and not selector.get("matchExpressions")


def parse_network_policy(doc: LoadedDocument) -> NetworkPolicyDef:
    spec = doc.body.get("spec")
    spec = spec if isinstance(spec, dict) else {}
    selector = spec.get("podSelector")
    selector = selector if isinstance(selector, dict) else {}
    match_labels = selector.get("matchLabels")
    match_labels = match_labels if isinstance(match_labels, dict) else {}
    match_expressions = selector.get("matchExpressions")

    ingress = spec.get("ingress")
    egress = spec.get("egress")

    return NetworkPolicyDef(
        name=doc.name,
        namespace=doc.namespace or "default",
        evidence=doc.evidence,
        pod_selector=LabelSelector.from_mapping(selector),
        selects_all_pods=not match_labels and not match_expressions,
        policy_types=tuple(str(t) for t in (spec.get("policyTypes") or []) if t),
        ingress_rules=tuple(r for r in (ingress or []) if isinstance(r, dict)),
        egress_rules=tuple(r for r in (egress or []) if isinstance(r, dict)),
        ingress_line=line_of(doc.body, "spec", "ingress"),
        egress_line=line_of(doc.body, "spec", "egress"),
    )


def parse_network_policies(documents: Sequence[LoadedDocument]) -> list[NetworkPolicyDef]:
    policies = [parse_network_policy(d) for d in documents if d.kind == "NetworkPolicy"]
    policies.sort(key=lambda p: (p.namespace, p.name, p.evidence.file, p.evidence.line))
    return policies


@dataclass
class NetworkCoverage:
    """Which namespaces and workloads any NetworkPolicy actually selects."""

    policies_by_namespace: dict[str, list[NetworkPolicyDef]] = field(default_factory=dict)
    namespaces_with_workloads: set[str] = field(default_factory=set)

    def namespaces_without_policy(self) -> list[str]:
        return sorted(
            ns
            for ns in self.namespaces_with_workloads
            if not self.policies_by_namespace.get(ns)
        )

    def egress_restricted(self, workload: WorkloadDef) -> bool:
        """Policies add up, so one that allows everything undoes the others."""
        selecting = [
            policy
            for policy in self.policies_by_namespace.get(workload.namespace, [])
            if policy.has_egress_type and policy.matches(workload.labels)
        ]
        return bool(selecting) and not any(p.allows_all_egress() for p in selecting)


def policy_coverage(
    policies: Sequence[NetworkPolicyDef], workloads: Sequence[WorkloadDef]
) -> NetworkCoverage:
    coverage = NetworkCoverage()
    for policy in policies:
        coverage.policies_by_namespace.setdefault(policy.namespace, []).append(policy)
    for workload in workloads:
        coverage.namespaces_with_workloads.add(workload.namespace)
    return coverage


# --------------------------------------------------------------------------
# Admission enforcement detection (feeds rule E2's confidence)
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class Coverage:
    """One rule's reach: what it blocks and where.

    ``namespaces`` of ``None`` means every namespace. Both fields hold patterns,
    because Kyverno and Gatekeeper accept ``*`` and ``?`` in namespace lists.
    """

    blocks: frozenset[str]
    namespaces: frozenset[str] | None = None
    excluded: frozenset[str] = frozenset()

    def covers(self, namespace: str | None) -> bool:
        if namespace is None:
            return self.namespaces is None and not self.excluded
        if _matches_any(namespace, self.excluded):
            return False
        return self.namespaces is None or _matches_any(namespace, self.namespaces)


def _matches_any(name: str, patterns: Iterable[str]) -> bool:
    return any(fnmatch.fnmatchcase(name, pattern) for pattern in patterns)


@dataclass(frozen=True)
class AdmissionPolicy:
    """One admission-policy resource, reduced to what it provably rejects.

    ``coverage`` has one entry per rule that is in a blocking mode *and* closes a
    route to the node. A policy in audit mode, or about something unrelated, has
    none, and is kept only so the report can say it was seen.
    """

    kind: str
    name: str
    coverage: tuple[Coverage, ...] = ()

    def blocked_in(self, namespace: str | None) -> frozenset[str]:
        return frozenset(
            route for c in self.coverage if c.covers(namespace) for route in c.blocks
        )


@dataclass(frozen=True)
class AdmissionEnforcement:
    """What, if anything, in the scanned input would stop a privileged pod.

    Permtrail cannot see a cluster's real admission chain, so it is deliberately
    conservative: an audit-mode policy, an unrelated policy, or one whose logic
    it cannot read (an external webhook, a deprecated PSP) does *not* count as
    enforcement, and E2 keeps firing. Only a policy Permtrail can prove blocks a
    privileged pod silences the rule.
    """

    enforcing_namespaces: frozenset[str] = frozenset()
    policies: tuple[AdmissionPolicy, ...] = ()

    @property
    def policy_kinds(self) -> tuple[str, ...]:
        return tuple(sorted({p.kind for p in self.policies}))

    @property
    def any_enforcement(self) -> bool:
        return bool(self.enforcing_namespaces or any(p.coverage for p in self.policies))

    def policies_enforce(self, namespace: str | None) -> bool:
        """Do the policies together close every route to the node here?"""
        blocked = frozenset(
            route for p in self.policies for route in p.blocked_in(namespace)
        )
        return blocked >= NODE_ROUTES

    def enforces(self, namespace: str | None) -> bool:
        """True only when pod security is *provably* enforced for this namespace."""
        if namespace is not None and namespace in self.enforcing_namespaces:
            return True
        return self.policies_enforce(namespace)

    def absence_note(self, namespaces: Sequence[str]) -> str:
        """Why pod security is not enforced for these specific namespaces."""
        named = ", ".join(sorted({n for n in namespaces if n})[:5])
        if self.policies or self.enforcing_namespaces:
            where = f" in namespace(s) {named}" if named else ""
            return (
                "no policy in the scanned input is proven to block both privileged pods and "
                f"hostPath mounts{where}"
            )
        return "no admission enforcement was found in the scanned manifests"

    def describe(self) -> str:
        if not self.any_enforcement:
            if self.policies:
                return (
                    "admission policy resources are present but none is a pod-security "
                    "policy in enforce mode (audit/warn or unrelated), so none blocks a "
                    "privileged pod"
                )
            return "no admission enforcement was found in the scanned manifests"
        parts = []
        if self.enforcing_namespaces:
            parts.append(
                "PodSecurity enforce labels on namespace(s) "
                + ", ".join(sorted(self.enforcing_namespaces))
            )
        blocking = sorted({p.kind for p in self.policies if p.coverage})
        if blocking:
            parts.append("enforcing pod-security policies: " + ", ".join(blocking))
        return "; ".join(parts)


def _norm(text: str) -> str:
    """Case-fold and drop separators so token matching is spelling-agnostic."""
    return "".join(ch for ch in text.lower() if ch.isalnum())


def _routes_blocked(nodes: Sequence[Any]) -> frozenset[str]:
    """Which :data:`NODE_ROUTES` these policy rules mention, outside of prose.

    Iterative and step/depth-bounded, so a hostile policy cannot exhaust the
    stack or hang the scan.
    """
    found: set[str] = set()
    stack: list[tuple[Any, int]] = [(n, 0) for n in nodes]
    steps = 0
    while stack and steps < 100_000:
        node, depth = stack.pop()
        steps += 1
        if depth > 60:
            continue
        if isinstance(node, dict):
            for key, value in node.items():
                normal = _norm(str(key))
                if normal in PROSE_KEYS:
                    continue
                found.update(route for route in NODE_ROUTES if route in normal)
                stack.append((value, depth + 1))
        elif isinstance(node, (list, tuple)):
            stack.extend((item, depth + 1) for item in node)
        elif isinstance(node, str):
            normal = _norm(node)
            found.update(route for route in NODE_ROUTES if route in normal)
    return frozenset(found)


def _is_enforce(value: Any) -> bool:
    return isinstance(value, str) and value.strip().lower() == "enforce"


def _strings(value: Any) -> frozenset[str]:
    return frozenset(str(v) for v in value) if isinstance(value, list) else frozenset()


def _names_pods(kinds: Any) -> bool:
    """Does a ``kinds`` list include pods? Absent means no restriction."""
    if not isinstance(kinds, list) or not kinds:
        return True
    return any(str(kind).rsplit("/", 1)[-1] in ("Pod", "*") for kind in kinds)


def _conditions(block: Any) -> tuple[list[dict], bool]:
    """A Kyverno match/exclude block as (conditions, all of them must hold)."""
    if not isinstance(block, dict):
        return [], False
    for key in ("any", "all"):
        if isinstance(block.get(key), list):
            return [c for c in block[key] if isinstance(c, dict)], key == "all"
    return ([block], False) if block else ([], False)


def _kyverno_match(block: Any) -> frozenset[str] | None:
    """Namespaces a ``match`` block provably covers for new pods; None is all.

    A condition that also depends on names, labels, a ``namespaceSelector`` or the
    requesting user cannot be decided from a manifest, so it covers nothing.
    """
    covered: set[str] = set()
    conditions, all_must_hold = _conditions(block)
    if all_must_hold and len(conditions) != 1:
        return frozenset()
    for condition in conditions:
        resources = condition.get("resources")
        if set(condition) != {"resources"} or not isinstance(resources, dict):
            continue
        if set(resources) - {"kinds", "namespaces", "operations"}:
            continue
        operations = _strings(resources.get("operations"))
        if not _names_pods(resources.get("kinds")) or (operations and "CREATE" not in operations):
            continue
        if not resources.get("namespaces"):
            return None
        covered |= _strings(resources["namespaces"])
    return frozenset(covered)


def _kyverno_exclude(block: Any) -> frozenset[str]:
    """Namespaces an ``exclude`` block may exempt; ``*`` when that is unknowable."""
    excluded: set[str] = set()
    for condition in _conditions(block)[0]:
        resources = condition.get("resources")
        resources = resources if isinstance(resources, dict) else {}
        if not _names_pods(resources.get("kinds")):
            continue
        excluded |= _strings(resources.get("namespaces")) or {"*"}
    return frozenset(excluded)


def _audit_overrides(overrides: Any) -> frozenset[str]:
    """Namespaces where an override turns an enforcing policy back to audit."""
    found: set[str] = set()
    for override in overrides if isinstance(overrides, list) else []:
        if isinstance(override, dict) and not _is_enforce(override.get("action")):
            found |= _strings(override.get("namespaces")) or {"*"}
    return frozenset(found)


def _parse_kyverno(doc: LoadedDocument, spec: dict) -> AdmissionPolicy:
    """A Kyverno (Cluster)Policy blocks only through a ``validate`` rule in
    ``Enforce`` mode. The default is Audit, so an unspecified action blocks
    nothing. Reach comes from ``match``/``exclude`` and any per-namespace
    overrides, and whatever cannot be decided offline counts as not covered."""
    coverage: list[Coverage] = []
    rules = spec.get("rules")
    policy_overrides = _audit_overrides(spec.get("validationFailureActionOverrides"))
    for rule in rules if isinstance(rules, list) else []:
        validate = rule.get("validate") if isinstance(rule, dict) else None
        if not isinstance(validate, dict):
            continue  # only a validate rule rejects a pod
        # The per-rule action wins over the deprecated policy-wide one.
        action = validate.get("failureAction") or spec.get("validationFailureAction")
        if not _is_enforce(action):
            continue
        blocks = _routes_blocked([validate])
        standard = validate.get("podSecurity")
        if isinstance(standard, dict):
            exempt = standard.get("exclude")
            level = str(standard.get("level", "")).lower()
            blocks = NODE_ROUTES if level in RESTRICTIVE_LEVELS and not exempt else frozenset()
        if not blocks:
            continue
        namespaces = _kyverno_match(rule.get("match"))
        if doc.kind == "Policy":
            own = doc.namespace or "default"
            reached = namespaces is None or _matches_any(own, namespaces)
            namespaces = frozenset({own} if reached else ())
        if namespaces is not None and not namespaces:
            continue
        excluded = (
            _kyverno_exclude(rule.get("exclude"))
            | policy_overrides
            | _audit_overrides(validate.get("failureActionOverrides"))
        )
        coverage.append(Coverage(blocks, namespaces, excluded))
    return AdmissionPolicy(doc.kind, doc.name, tuple(coverage))


def _parse_gatekeeper(doc: LoadedDocument, spec: dict) -> AdmissionPolicy:
    """A Gatekeeper Constraint denies by default; ``dryrun``/``warn`` do not.
    What it checks comes from the constraint kind or its parameters. A label
    selector in ``match`` cannot be decided offline, so it covers nothing."""
    unproven = AdmissionPolicy(doc.kind, doc.name)
    action = spec.get("enforcementAction")
    if isinstance(action, str) and action.strip().lower() != "deny":
        return unproven
    raw_match = spec.get("match")
    match = raw_match if isinstance(raw_match, dict) else {}
    if any(match.get(key) for key in ("namespaceSelector", "labelSelector", "name", "source")):
        return unproven
    kinds = match.get("kinds")
    if isinstance(kinds, list) and kinds and not any(
        isinstance(k, dict) and _names_pods(k.get("kinds")) for k in kinds
    ):
        return unproven
    named = GATEKEEPER_KIND_ROUTES.get(_norm(doc.kind))
    blocks = frozenset({named}) if named else _routes_blocked([spec.get("parameters")])
    if not blocks:
        return unproven
    return AdmissionPolicy(
        doc.kind,
        doc.name,
        (
            Coverage(
                blocks,
                _strings(match.get("namespaces")) or None,
                _strings(match.get("excludedNamespaces")),
            ),
        ),
    )


def _parse_admission_policy(doc: LoadedDocument) -> AdmissionPolicy | None:
    spec = doc.body.get("spec")
    spec = spec if isinstance(spec, dict) else {}
    if doc.kind in KYVERNO_KINDS and "kyverno" in doc.api_version.lower():
        return _parse_kyverno(doc, spec)
    if doc.api_version.startswith(GATEKEEPER_CONSTRAINT_GROUP):
        return _parse_gatekeeper(doc, spec)
    if doc.kind in ADMISSION_PRESENT_KINDS:
        return AdmissionPolicy(doc.kind, doc.name)  # enforcement not provable
    return None


def detect_admission_enforcement(documents: Sequence[LoadedDocument]) -> AdmissionEnforcement:
    """Find PodSecurity labels and admission policies, parsing each policy's mode
    and target so only a policy that *provably* blocks a privileged pod counts.

    Permtrail cannot see a cluster's real admission chain, so absence of provable
    enforcement here is reported as an *assumption*, never as a fact.
    """
    enforcing: set[str] = set()
    policies: list[AdmissionPolicy] = []
    for doc in documents:
        if doc.kind == "Namespace":
            level = doc.labels.get(POD_SECURITY_ENFORCE_LABEL)
            if level and level.lower() in RESTRICTIVE_LEVELS:
                enforcing.add(doc.name)
            continue
        policy = _parse_admission_policy(doc)
        if policy is not None:
            policies.append(policy)
    policies.sort(key=lambda p: (p.kind, p.name))
    return AdmissionEnforcement(frozenset(enforcing), tuple(policies))
