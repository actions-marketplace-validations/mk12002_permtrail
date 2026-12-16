"""Parsers: what each manifest field is taken to mean, including odd input.

Several of these started as a clean report on a tree that was not clean. The
tests marked "hid" name what used to be missed.
"""

from __future__ import annotations

import io
import textwrap

import pytest
from ruamel.yaml import YAML

from permtrail.core import engine
from permtrail.parsers import loader
from permtrail.parsers.network import (
    detect_admission_enforcement,
    parse_network_policies,
    policy_coverage,
)
from permtrail.parsers.rbac import LabelSelector, build_rbac_index
from permtrail.parsers.workloads import parse_workloads
from permtrail.rules.context import AnalysisOptions


def docs(text: str) -> list[loader.LoadedDocument]:
    found: list[loader.LoadedDocument] = []
    for doc in YAML(typ="rt").load_all(io.StringIO(textwrap.dedent(text))):
        found.extend(loader._normalise(doc, "inline.yaml"))
    return found


def scan(tmp_path, files: dict[str, str], **options):
    for name, text in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(text), encoding="utf-8")
    return engine.scan(
        engine.ScanOptions(
            target=tmp_path,
            analysis=AnalysisOptions(**options),
            timestamp="2026-01-01T00:00:00Z",
        )
    )


def reaches(result, source: str) -> set[str]:
    return {
        p.terminal.label() for p in result.report.critical_paths() if p.source.label() == source
    }


ADMIN_BINDING = """
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: b}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}
subjects:
  - {kind: ServiceAccount, name: ci, namespace: app}
"""


# --------------------------------------------------------------------------
# Loader: encodings and locations
# --------------------------------------------------------------------------


@pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig", "utf-16", "utf-16-le", "utf-16-be"])
def test_every_encoding_a_windows_export_can_have(tmp_path, encoding):
    """PowerShell 5.1 writes UTF-16 on `kubectl ... > cluster.yaml`. That hid everything."""
    (tmp_path / "m.yaml").write_bytes(ADMIN_BINDING.lstrip().encode(encoding))
    assert reaches(scan(tmp_path, {}), "ServiceAccount app/ci") >= {"cluster-admin"}


def test_an_empty_file_is_not_an_error(tmp_path):
    (tmp_path / "m.yaml").write_bytes(b"")
    assert loader.load_documents([tmp_path / "m.yaml"], tmp_path).warnings == []


def test_a_missing_file_is_a_warning_not_a_crash(tmp_path):
    result = loader.load_documents([tmp_path / "gone.yaml"], tmp_path)
    assert "unreadable" in result.warnings[0]


def test_reaching_the_file_cap_is_reported(tmp_path, monkeypatch):
    monkeypatch.setattr(loader, "DEFAULT_MAX_FILES", 1)
    result = scan(tmp_path, {"m.yaml": ADMIN_BINDING})
    assert any("Stopped after 1 files" in w for w in result.report.warnings)


def test_a_generated_name_identifies_the_resource():
    (doc,) = docs("{apiVersion: v1, kind: Pod, metadata: {generateName: migrate-}}")
    assert doc.name == "migrate-*"


def test_nested_lookups_give_the_deepest_known_line():
    (doc,) = docs(
        """\
        kind: Pod
        metadata: {name: p}
        spec:
          containers:
            - name: a
            - name: b
        """
    )
    assert loader.deep_line(doc.body, ["spec", "containers", 1]) == 6
    assert loader.deep_line(doc.body, ["spec", "containers", 1, "image"]) == 6
    assert loader.deep_line(doc.body, ["spec", "containers", 9]) == 5
    assert loader.line_of(doc.body, "spec", "nothing") == 4
    assert loader.deep_get(doc.body, ["spec", "containers", 9], "x") == "x"
    assert loader.deep_get(doc.body, ["spec", 0], "x") == "x"


def test_lookups_work_without_positions():
    """Documents from the JSON fallback are plain dicts with no line numbers."""
    plain = {"spec": {"containers": [{"name": "a"}]}}
    assert loader.deep_line(plain, ["spec", "containers", 0, "name"]) is None
    assert loader.line_of(plain, "spec") is None
    assert loader.index_line([1], 0, 7) == 7
    assert loader.index_line([], 3, 7) == 7


# --------------------------------------------------------------------------
# Loader: .gitignore
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("patterns", "path", "kept"),
    [
        ("/charts", "charts/a.yaml", False),
        ("/charts", "apps/charts/a.yaml", True),  # hid every nested directory of that name
        ("charts", "apps/charts/a.yaml", False),
        ("charts/", "apps/charts/a.yaml", False),
        ("apps/*.yaml", "apps/a.yaml", False),
        ("apps/*.yaml", "apps/prod/a.yaml", True),  # `*` does not cross a slash
        ("**/gen", "a/b/gen/a.yaml", False),
        ("apps/**/a.yaml", "apps/x/y/a.yaml", False),
        ("apps/**/a.yaml", "apps/a.yaml", False),
        ("apps/**/a.yaml", "other/a.yaml", True),
        ("*.yaml\n!a.yaml", "a.yaml", True),
        ("# comment\n\n/\n", "a.yaml", True),
        ("A.yaml", "a.yaml", True),
        ("a.yaml/", "a.yaml", True),  # directories only
    ],
)
def test_gitignore_patterns_mean_what_git_means(tmp_path, patterns, path, kept):
    target = tmp_path / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("kind: Role\n", encoding="utf-8")
    (tmp_path / ".gitignore").write_text(patterns, encoding="utf-8")
    assert bool(loader.discover_manifests(tmp_path)) is kept


# --------------------------------------------------------------------------
# NetworkPolicy
# --------------------------------------------------------------------------


def policy(spec: str, name: str = "p") -> str:
    return (
        "---\napiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\n"
        f"metadata: {{name: {name}, namespace: app}}\nspec: {spec}\n"
    )


@pytest.mark.parametrize(
    ("ingress", "everyone"),
    [
        ("[{}]", True),
        ("[{from: []}]", True),
        ("[{ports: [{port: 80}]}]", True),
        ("[{from: [{namespaceSelector: {}}]}]", True),
        ("[{from: [{namespaceSelector: {}, podSelector: {}}]}]", True),
        ("[{from: [{ipBlock: {cidr: 0.0.0.0/0}}]}]", True),
        ("[{from: [{ipBlock: {cidr: 0.0.0.0/0, except: [10.0.0.0/8]}}]}]", False),
        # Every pod in this namespace only: ordinary, and used to be flagged.
        ("[{from: [{podSelector: {}}]}]", False),
        ("[{from: [{namespaceSelector: {}, podSelector: {matchLabels: {a: b}}}]}]", False),
        ("[{from: [{namespaceSelector: {matchLabels: {a: b}}, podSelector: {}}]}]", False),
        ("[]", False),
    ],
)
def test_which_ingress_rules_admit_the_whole_cluster(ingress, everyone):
    (found,) = parse_network_policies(docs(policy(f"{{podSelector: {{}}, ingress: {ingress}}}")))
    assert found.allows_all_ingress() is everyone


DNS_ONLY = "{podSelector: {}, policyTypes: [Egress], egress: [{ports: [{port: 53}]}]}"
OPEN = "{podSelector: {}, policyTypes: [Egress], egress: [{}]}"
DENY = "{podSelector: {}, policyTypes: [Egress]}"


@pytest.mark.parametrize(
    ("specs", "restricted"),
    [
        ([DENY], True),
        ([DNS_ONLY], True),
        ([OPEN], False),
        ([DENY, OPEN], False),  # policies add up, so the open one wins
        (["{podSelector: {}, egress: [{to: [{podSelector: {}}]}]}"], True),  # type implied
        (["{podSelector: {}, policyTypes: [Ingress]}"], False),
        (["{podSelector: {matchLabels: {app: other}}, policyTypes: [Egress]}"], False),
        ([], False),
    ],
)
def test_when_egress_counts_as_restricted(specs, restricted):
    parsed = docs(
        "apiVersion: v1\nkind: Pod\nmetadata: {name: w, namespace: app, labels: {app: web}}\n"
        "spec: {containers: [{name: c, image: x.invalid/i}]}\n"
        + "".join(policy(spec, f"p{i}") for i, spec in enumerate(specs))
    )
    workloads = parse_workloads(parsed)
    coverage = policy_coverage(parse_network_policies(parsed), workloads)
    assert coverage.egress_restricted(workloads[0]) is restricted


# --------------------------------------------------------------------------
# Admission policies: only a proven block silences E2
# --------------------------------------------------------------------------

BASELINE = "validate: {podSecurity: {level: baseline}}"


def kyverno(rule: str, spec: str = "validationFailureAction: Enforce", kind="ClusterPolicy") -> str:
    if "match:" not in rule:
        rule += ", match: {resources: {kinds: [Pod]}}"
    return (
        f"---\napiVersion: kyverno.io/v1\nkind: {kind}\nmetadata: {{name: k, namespace: app}}\n"
        f"spec: {{{spec}, rules: [{{{rule}}}]}}\n"
    )


def gatekeeper(kind: str, spec: str = "{}") -> str:
    return (
        f"---\napiVersion: constraints.gatekeeper.sh/v1beta1\nkind: {kind}\n"
        f"metadata: {{name: {kind.lower()}}}\nspec: {spec}\n"
    )


BOTH_PSP = ("K8sPSPPrivilegedContainer", "K8sPSPHostFilesystem")


@pytest.mark.parametrize(
    ("text", "enforced"),
    [
        (kyverno(BASELINE), True),
        (kyverno("validate: {podSecurity: {level: privileged}}"), False),
        (kyverno("validate: {podSecurity: {level: baseline, exclude: [{controlName: X}]}}"), False),
        # These silenced E2 although a pod could still mount the node's disk.
        (kyverno("validate: {pattern: {spec: {securityContext: {runAsNonRoot: true}}}}"), False),
        (kyverno('validate: {message: "no privileged or hostPath", pattern: {a: b}}'), False),
        (kyverno("validate: {pattern: {privileged: 'false'}}"), False),
        (kyverno("validate: {deny: [{key: privileged}, {key: 'X(hostPath)'}]}"), True),
        (kyverno(f"{BASELINE}, match: {{}}"), False),
        # Reach that depends on labels, names or the requester is not proven.
        (kyverno(f"{BASELINE}, match: {{any: [{{resources: {{kinds: [Pod]}}}}]}}"), True),
        (kyverno(f"{BASELINE}, match: {{resources: {{kinds: [v1/Pod]}}}}"), True),
        (kyverno(f"{BASELINE}, match: {{any: [{{resources: {{kinds: [Deployment]}}}}]}}"), False),
        (kyverno(f"{BASELINE}, match: {{any: [{{resources: {{selector: {{}}}}}}]}}"), False),
        (kyverno(f"{BASELINE}, match: {{any: [{{clusterRoles: [edit]}}]}}"), False),
        (kyverno(f"{BASELINE}, match: {{resources: {{operations: [DELETE]}}}}"), False),
        (kyverno(f"{BASELINE}, match: {{all: [{{resources: {{}}}}, {{clusterRoles: [a]}}]}}"), False),
        (kyverno(f"{BASELINE}, exclude: {{any: [{{resources: {{names: [x]}}}}]}}"), False),
        (kyverno(f"{BASELINE}, exclude: {{any: [{{resources: {{kinds: [Job]}}}}]}}"), True),
        # Kyverno accepts wildcards, and they were compared literally.
        (kyverno(f"{BASELINE}, match: {{resources: {{namespaces: ['ap*']}}}}"), True),
        (kyverno(f"{BASELINE}, exclude: {{resources: {{namespaces: ['ap*']}}}}"), False),
        # The per-rule action wins over the policy-wide one.
        (kyverno("validate: {failureAction: Audit, podSecurity: {level: baseline}}"), False),
        (
            kyverno(
                BASELINE,
                "validationFailureAction: Enforce, validationFailureActionOverrides: "
                "[{action: Audit, namespaces: [app]}]",
            ),
            False,
        ),
        (kyverno(BASELINE, kind="Policy"), True),
        (kyverno(f"{BASELINE}, match: {{resources: {{namespaces: [b]}}}}", kind="Policy"), False),
        ("".join(gatekeeper(k) for k in BOTH_PSP), True),
        (gatekeeper("K8sPSPPrivilegedContainer"), False),
        (gatekeeper("K8sPSPSELinuxV2"), False),
        (gatekeeper("MyPods", "{parameters: {deny: [privileged, hostPath]}}"), True),
        (
            "".join(gatekeeper(k, "{match: {excludedNamespaces: ['a*']}}") for k in BOTH_PSP),
            False,
        ),
        (
            "".join(gatekeeper(k, "{match: {namespaceSelector: {matchLabels: {a: b}}}}") for k in BOTH_PSP),
            False,
        ),
        ("".join(gatekeeper(k, "{match: {kinds: [{kinds: [Service]}]}}") for k in BOTH_PSP), False),
        ("".join(gatekeeper(k, "{enforcementAction: warn}") for k in BOTH_PSP), False),
    ],
)
def test_a_policy_must_provably_close_both_routes_to_the_node(text, enforced):
    admission = detect_admission_enforcement(docs(text))
    assert admission.enforces("app") is enforced


def test_a_hostile_policy_cannot_hang_the_check():
    value: object = "privileged hostPath"
    for _ in range(500):
        value = [value]
    (doc,) = docs(kyverno("validate: {pattern: {}}"))
    doc.body["spec"]["rules"][0]["validate"]["pattern"] = value
    assert detect_admission_enforcement([doc]).enforces("app") is False


def test_the_report_says_what_enforcement_it_saw():
    labelled = docs(
        "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: a\n  labels:\n"
        "    pod-security.kubernetes.io/enforce: restricted\n" + kyverno(BASELINE)
    )
    text = detect_admission_enforcement(labelled).describe()
    assert "a" in text and "ClusterPolicy" in text


# --------------------------------------------------------------------------
# RBAC
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("expression", "labels", "matches"),
    [
        ("{key: a, operator: In, values: [x, y]}", {"a": "x"}, True),
        ("{key: a, operator: In, values: [x]}", {}, False),
        ("{key: a, operator: NotIn, values: [x]}", {"a": "x"}, False),
        ("{key: a, operator: NotIn, values: [x]}", {}, True),
        ("{key: a, operator: Exists}", {"a": ""}, True),
        ("{key: a, operator: Exists}", {}, False),
        ("{key: a, operator: DoesNotExist}", {"a": ""}, False),
        ("{key: a, operator: DoesNotExist}", {}, True),
    ],
)
def test_label_selector_operators(expression, labels, matches):
    raw = YAML(typ="safe").load(f"matchExpressions: [{expression}]")
    assert LabelSelector.from_mapping(raw).matches(labels) is matches


def test_a_serviceaccount_bound_by_its_username(tmp_path):
    """`User system:serviceaccount:ns:name` is the account itself. That hid the binding."""
    text = ADMIN_BINDING.replace(
        "{kind: ServiceAccount, name: ci, namespace: app}",
        '{kind: User, name: "system:serviceaccount:app:ci"}',
    )
    assert "cluster-admin" in reaches(scan(tmp_path, {"m.yaml": text}), "ServiceAccount app/ci")


def test_a_malformed_serviceaccount_username_stays_a_user():
    text = ADMIN_BINDING.replace(
        "{kind: ServiceAccount, name: ci, namespace: app}",
        '{kind: User, name: "system:serviceaccount:app"}',
    )
    (subject,) = build_rbac_index(docs(text)).bindings[0].subjects
    assert subject.kind == "User"


ROLE = """
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {{name: deploy}}
rules:
  - {{apiGroups: ["*"], resources: ["{resource}"], verbs: ["{verb}"]}}
"""
DEPLOY_BINDING = ADMIN_BINDING.replace("cluster-admin", "deploy")


@pytest.mark.parametrize(("wide", "narrow"), [("base", "prod"), ("prod", "base")])
def test_two_definitions_of_one_role_are_combined(tmp_path, wide, narrow):
    """The last file used to win, so a harmless overlay hid the wide-open base."""
    result = scan(
        tmp_path,
        {
            f"{wide}/role.yaml": ROLE.format(resource="*", verb="*"),
            f"{narrow}/role.yaml": ROLE.format(resource="pods", verb="get"),
            "binding.yaml": DEPLOY_BINDING,
        },
    )
    assert "cluster-admin" in reaches(result, "ServiceAccount app/ci")
    assert any("is defined differently in" in w for w in result.report.warnings)
    (h1,) = [f for f in result.report.findings if f.rule_id == "H1"]
    assert h1.evidence.file == f"{wide}/role.yaml"


def test_identical_copies_of_a_role_are_not_worth_a_warning(tmp_path):
    role = ROLE.format(resource="pods", verb="get")
    assert scan(tmp_path, {"a.yaml": role, "b.yaml": role}).report.warnings == []


def test_two_definitions_of_one_account_keep_the_mounted_token():
    account = "---\nkind: ServiceAccount\nmetadata: {{name: ci, namespace: app}}\n{}\n"
    off = account.format("automountServiceAccountToken: false")
    on = account.format("automountServiceAccountToken: true")

    def mounted(text):
        return build_rbac_index(docs(text)).service_accounts[("app", "ci")].automount_token

    assert mounted(off + off) is False
    assert mounted(off + on) is None
    assert mounted(on + off) is None


@pytest.mark.parametrize(
    "subjects", ["notalist", "[5, {kind: User}, {name: x}]", "[]"]
)
def test_unusable_subjects_make_a_dangling_binding(subjects):
    text = ADMIN_BINDING.split("subjects:")[0] + f"subjects: {subjects}\n"
    index = build_rbac_index(docs(text))
    assert index.grants == []
    assert "no subjects" in index.dangling[0][1]


def test_a_cluster_binding_to_a_namespaced_role_is_dead_config():
    index = build_rbac_index(docs(ADMIN_BINDING.replace("kind: ClusterRole,", "kind: Role,")))
    assert "cannot reference a namespaced Role" in index.dangling[0][1]


def test_odd_rules_grant_nothing_and_do_not_crash():
    index = build_rbac_index(
        docs("kind: ClusterRole\nmetadata: {name: r}\nrules: [5, {verbs: get, resources: {a: b}}]")
    )
    first, second = index.roles[("ClusterRole", "", "r")].rules
    assert not first.matches("get", "pods")
    assert second.verbs == ("get",) and second.resources == ()


def test_a_token_secret_links_to_its_account(tmp_path):
    result = scan(
        tmp_path,
        {
            "m.yaml": ADMIN_BINDING
            + """
---
apiVersion: v1
kind: Secret
type: kubernetes.io/service-account-token
metadata:
  name: ci-token
  namespace: app
  annotations: {kubernetes.io/service-account.name: ci}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: read-one, namespace: app}
rules:
  - {apiGroups: [""], resources: [secrets], verbs: [get], resourceNames: [ci-token]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: read-one, namespace: app}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: read-one}
subjects:
  - {kind: User, name: dev}
"""
        },
    )
    assert "cluster-admin" in reaches(result, "User dev")


# --------------------------------------------------------------------------
# Workloads
# --------------------------------------------------------------------------


def pod(spec: str) -> str:
    return f"apiVersion: v1\nkind: Pod\nmetadata: {{name: w, namespace: app}}\nspec: {spec}\n"


def test_every_way_a_pod_can_reference_a_secret():
    (workload,) = parse_workloads(
        docs(
            pod(
                """
  containers:
    - name: c
      env: [5, {name: A, valueFrom: {secretKeyRef: {name: one, key: k}}}, {name: B, value: b}]
      envFrom: [5, {secretRef: {name: two}}, {configMapRef: {name: no}}]
    - 5
  volumes:
    - 5
    - {name: v, secret: {secretName: three}}
    - {name: p, projected: {sources: [5, {secret: {name: four}}, {serviceAccountToken: {}}]}}
"""
            )
        )
    )
    assert workload.containers[0].secret_refs == ("one", "two")
    assert [v.secret_name for v in workload.secret_volumes()] == ["three", "four"]
    assert workload.mounts_projected_token()


@pytest.mark.parametrize(
    ("spec", "reason"),
    [
        ("{containers: [{name: c, securityContext: {privileged: true}}]}", "privileged"),
        ("{hostPID: true, containers: []}", "hostPID"),
        ("{volumes: [{name: v, hostPath: {path: /}}]}", "hostPath"),
        ("{volumes: [{name: v, hostPath: {path: /etc/kubernetes/pki}}]}", "hostPath"),
        (
            "{containers: [{name: c, securityContext: {capabilities: {add: [SYS_ADMIN]}}}]}",
            "SYS_ADMIN",
        ),
        (
            "{hostPID: true, containers: [{name: c, securityContext: "
            "{capabilities: {add: [SYS_PTRACE]}}}]}",
            "SYS_PTRACE with hostPID",
        ),
    ],
)
def test_what_lets_a_workload_reach_its_node(spec, reason):
    (workload,) = parse_workloads(docs(pod(spec)))
    assert any(reason in r for r in workload.reaches_node())


@pytest.mark.parametrize(
    ("path", "critical"),
    [
        ("/", True),
        ("/var", True),  # holds /var/lib/kubelet
        ("/run/", True),
        ("/var/run/docker.sock", True),
        ("/etc/kubernetes/pki", True),
        ("//etc", True),
        ("/srv/data", False),  # every path counted as critical, because "/" was a prefix
        ("/var/lib/myapp", False),
        ("/etcetera", False),
        ("/etc/localtime", False),
    ],
)
def test_which_host_paths_give_away_the_node(path, critical):
    (workload,) = parse_workloads(docs(pod(f"{{volumes: [{{name: v, hostPath: {{path: {path}}}}}]}}")))
    assert bool(workload.reaches_node()) is critical


def test_what_does_not_reach_the_node():
    spec = (
        "{hostNetwork: true, hostIPC: true, shareProcessNamespace: true, "
        "volumes: [{name: v, hostPath: {path: /srv/data}}], containers: "
        "[{name: c, securityContext: {capabilities: {add: [SYS_PTRACE]}}}]}"
    )
    (workload,) = parse_workloads(docs(pod(spec)))
    assert workload.reaches_node() == ()
    assert workload.host_namespaces() == ("hostNetwork", "hostIPC", "shareProcessNamespace")


def test_a_pod_is_dropped_only_when_its_controller_is_present():
    owned = (
        "---\nkind: Pod\nmetadata: {name: web-1, namespace: app, "
        "ownerReferences: [{kind: ReplicaSet, name: web-5d}]}\nspec: {containers: []}\n"
    )
    replica_set = (
        "---\nkind: ReplicaSet\nmetadata: {name: web-5d, namespace: app}\n"
        "spec: {template: {spec: {containers: []}}}\n"
    )
    assert [w.kind for w in parse_workloads(docs(owned))] == ["Pod"]
    assert [w.kind for w in parse_workloads(docs(owned + replica_set))] == ["ReplicaSet"]


def test_a_workload_without_a_pod_spec_is_skipped():
    assert parse_workloads(docs("{kind: Deployment, metadata: {name: d}, spec: {}}")) == []


# --------------------------------------------------------------------------
# Escalation through names and controllers
# --------------------------------------------------------------------------

GRANT = """
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {{name: r}}
rules:
  - {rule}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {{name: r}}
roleRef: {{apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: r}}
subjects:
  - {{kind: User, name: dev}}
"""


@pytest.mark.parametrize(
    ("resources", "name"),
    [
        ("[groups]", "system:masters"),
        # Listing serviceaccounts as well used to turn the group into an account.
        ("[users, groups, serviceaccounts]", "system:masters"),
        ("['*']", "system:masters"),
        ("[users]", "system:serviceaccount:app:ci"),
        ("[serviceaccounts]", "ci"),
    ],
)
def test_impersonating_one_named_identity(tmp_path, resources, name):
    rule = f"{{apiGroups: [''], resources: {resources}, verbs: [impersonate], resourceNames: ['{name}']}}"
    result = scan(tmp_path, {"m.yaml": ADMIN_BINDING + GRANT.format(rule=rule)})
    assert "cluster-admin" in reaches(result, "User dev")


@pytest.mark.parametrize(
    ("resources", "name"), [("[users]", "nobody"), ("[users]", "system:serviceaccount:x"),
                            ("[serviceaccounts]", "other")]
)
def test_impersonating_someone_powerless(tmp_path, resources, name):
    rule = f"{{apiGroups: [''], resources: {resources}, verbs: [impersonate], resourceNames: ['{name}']}}"
    result = scan(tmp_path, {"m.yaml": ADMIN_BINDING + GRANT.format(rule=rule)})
    assert reaches(result, "User dev") == set()


@pytest.mark.parametrize(
    ("group", "resource", "account"),
    [
        ("argoproj.io", "applications", "argocd-application-controller"),
        ("kustomize.toolkit.fluxcd.io", "kustomizations", "kustomize-controller"),
        ("helm.toolkit.fluxcd.io", "helmreleases", "helm-controller"),
    ],
)
def test_writing_a_gitops_resource_reaches_its_controller(tmp_path, group, resource, account):
    rule = f"{{apiGroups: [{group}], resources: [{resource}], verbs: [create]}}"
    controller = ADMIN_BINDING.replace("name: ci, namespace: app", f"name: {account}, namespace: gitops")
    with_controller = scan(tmp_path / "a", {"m.yaml": controller + GRANT.format(rule=rule)})
    assert "cluster-admin" in reaches(with_controller, "User dev")

    without = scan(tmp_path / "b", {"m.yaml": GRANT.format(rule=rule)[4:]})
    assert reaches(without, "User dev") == set()
    (finding,) = [f for f in without.report.findings if f.rule_id == "E16"]
    assert f"{resource}.{group}" in " ".join([finding.description, *finding.details])


@pytest.mark.parametrize(
    ("annotation", "exposed"),
    [("service.beta.kubernetes.io/azure-load-balancer-internal: 'true'", False), ("a: b", True)],
)
def test_internal_load_balancers_are_not_internet_facing(tmp_path, annotation, exposed):
    text = (
        ADMIN_BINDING
        + "---\n"
        + pod("{serviceAccountName: ci, containers: [{name: c, image: x.invalid/i}]}").replace(
            "namespace: app}", "namespace: app, labels: {app: web}}"
        )
        + "---\napiVersion: v1\nkind: Service\nmetadata:\n  name: s\n  namespace: app\n"
        f"  annotations: {{{annotation}}}\nspec: {{type: LoadBalancer, selector: {{app: web}}}}\n"
    )
    fired = {f.rule_id for f in scan(tmp_path, {"m.yaml": text}).report.findings}
    assert ("X1" in fired) is exposed
