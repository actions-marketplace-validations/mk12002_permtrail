# Escalation conformance suite

Small, tool-neutral Kubernetes manifests, one directory per known way to escalate privilege
through RBAC. Use them to check Permtrail, or any other analyser.

Each directory holds:

- `vulnerable.yaml`: ServiceAccount `app/ci` can reach the target in the table.
- `safe.yaml`: a close neighbour that looks similar and cannot. A tool that reports a route to
  the same target here has a false positive.

The risks come from the Kubernetes project's own
[RBAC good practices](https://kubernetes.io/docs/concepts/security/rbac-good-practices/) page,
plus later additions such as MutatingAdmissionPolicy. The manifests are inert: they carry no
commands, and their images use the reserved `.invalid` domain.

| Directory | Risk | Permtrail rule | `app/ci` reaches |
|---|---|---|---|
| `list-secrets` | Listing secrets | E4 | every Secret |
| `create-pods` | Workload creation | E1, E2 | cluster-admin |
| `create-deployments` | Workload creation, through a controller | E1, E2 | cluster-admin |
| `patch-workload` | Workload modification | E8 | cluster-admin |
| `exec-into-pod` | Exec into a running pod | E3 | cluster-admin |
| `create-persistentvolumes` | Persistent volume creation | E14 | node |
| `nodes-proxy-get` | Access to the proxy subresource of Nodes, with only `get` | E10 | node |
| `escalate-verb` | Escalate verb | E6, E7 | cluster-admin |
| `bind-verb` | Bind verb | E6 | cluster-admin |
| `patch-clusterrolebindings` | Editing an existing binding | E6 | cluster-admin |
| `impersonate` | Impersonate verb | E5 | cluster-admin |
| `csr-approval` | CSRs and certificate issuing | E11 | cluster-admin |
| `token-request` | Token request | E9 | cluster-admin |
| `admission-webhooks` | Control admission webhooks | E12 | cluster-admin |
| `mutating-admission-policy` | The in-process successor to mutating webhooks | E12 | cluster-admin |
| `patch-namespaces` | Namespace modification | E15 | node |
| `provider-auth-configmap` | Managed-provider identity mapping | E13 | cluster-admin |
| `builtin-cluster-admin` | A built-in role the manifests only name | H2 | cluster-admin |
| `builtin-edit` | The built-in `edit` role in a namespace with a privileged account | E1 | cluster-admin |
| `implicit-group` | A grant to a group every ServiceAccount is in | H2 | cluster-admin |
| `tekton-taskrun` | A custom resource that becomes a pod | E16 | cluster-admin |
| `rolebinding-to-cluster-resource` | Trap: a RoleBinding cannot grant a cluster-scoped resource | none | none |

[`tests/test_conformance.py`](../../test_conformance.py) asserts every row, in both directions.
