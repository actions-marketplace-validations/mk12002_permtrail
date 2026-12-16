# Configuration

Permtrail needs no configuration. Use a file when you want to record an accepted
risk or add a rule of your own. Pass it explicitly:

```bash
permtrail scan ./manifests --config permtrail.yaml --fail-on P0
```

`scan`, `diff` and `rules` accept `--config`. Any mistake in the file (an unknown
key, a misspelt rule id, a missing reason) stops the run with exit code `2`.

## Why the file is never found automatically

If Permtrail picked up a `permtrail.yaml` from the scanned tree, a pull request could
add a suppression for the very finding it introduces, and the gate would pass. In
CI, point `--config` at a copy the author of the change does not control. The
GitHub Action does this for you: with `base-ref` set, it reads the file from the
base branch.

## Suppressions

```yaml
suppressions:
  # A finding: rule id and resource.
  - rule: E12
    resource: ServiceAccount/cert-manager/cert-manager-cainjector
    reason: cert-manager manages its own webhook. Reviewed by platform, PLAT-112.
    expires: 2027-06-30

  # A path: where it starts and where it ends. Applies to diff --fail-on-new-path.
  - path:
      from: ServiceAccount/argocd/*
      to: cluster-admin
    reason: The GitOps controller deploys everything.
```

| Key | Meaning |
|---|---|
| `rule` | A rule id from `permtrail rules list`, or one of your own |
| `resource` | `Kind/namespace/name`, or `Kind/name` for cluster-scoped objects, users and groups. `*` and `?` are wildcards, and `*` also matches `/` |
| `path.from` | The starting subject, written like `resource` |
| `path.to` | The target as reports print it: `cluster-admin`, `cluster nodes`, or `*` (the default) |
| `reason` | Required |
| `expires` | Optional date, `YYYY-MM-DD`. The suppression applies up to and including that day |

Give each entry either `rule` with `resource`, or `path`.

What a suppression does:

- It keeps a finding from tripping `--fail-on` and `--fail-on-new`, or a path from
  tripping `--fail-on-new-path`.
- The finding stays in the JSON (`suppressed`) and in the HTML report under
  *Accepted risks*, with your reason.
- The posture score does not change. Writing a risk down does not reduce it.
- After `expires` it stops applying and the scan prints a warning.

Prefer narrowing the grant. A suppressed path is still a path.

## Custom rules

```yaml
rules:
  - id: ORG-1
    title: Nothing outside platform may delete namespaces
    severity: HIGH
    description: Deleting a namespace deletes every workload in it.
    remediation: Ask platform to do it, or use the cleanup job.
    scope: any
    match:
      verbs: [delete, deletecollection]
      resources: [namespaces]
      apiGroups: [""]
    except:
      - ServiceAccount/platform/*
```

| Key | Meaning |
|---|---|
| `id` | Letters, digits, `-` and `_`. Must not be a built-in rule id |
| `title` | Required |
| `severity` | `CRITICAL`, `HIGH`, `MEDIUM` (default), `LOW` or `INFO`. Sets the starting priority: P0, P1, P2, P3, P3 |
| `match.verbs`, `match.resources` | Required. The rule fires when a grant permits any listed verb on any listed resource. Write subresources as `pods/exec` |
| `match.apiGroups` | Defaults to the core group, `""` |
| `scope` | `any` (default), `cluster` for cluster-wide grants only, or `namespace` |
| `except` | Subjects to skip, written like `resource` above |
| `description`, `remediation` | Optional text for the report |

Matching follows the same semantics as the built-in rules: wildcards in a Role
count, and a RoleBinding never grants a cluster-scoped resource. A custom rule
reports a finding; it does not add an edge to the privilege graph.

## Baselines

A baseline is the simplest way to adopt Permtrail on a tree that already has
findings. It needs no configuration file:

```bash
permtrail scan ./manifests --format json --out ./baseline
permtrail scan ./manifests --baseline ./baseline/permtrail-report.json --fail-on P1
```

The gate then counts only findings that are new, or whose priority got worse.
Findings are matched by rule, resource and scope, not by file and line.
Regenerate the baseline when you fix something, so it cannot come back unnoticed.

On pull requests, prefer [`permtrail diff`](CI_RECIPES.md): it needs no stored file.
