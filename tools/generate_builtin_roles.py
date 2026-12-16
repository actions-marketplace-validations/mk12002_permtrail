#!/usr/bin/env python3
"""Regenerate ``src/permtrail/data/builtin_cluster_roles.json`` from upstream.

Kubernetes ships a fixed set of ClusterRoles that exist in every cluster but
almost never appear in a manifest repository. Permtrail needs their rules to
resolve a binding to ``cluster-admin`` or ``edit``, so they are vendored here
from the Kubernetes source tree rather than written from memory.

    curl -LO https://raw.githubusercontent.com/kubernetes/kubernetes/v1.36.0/\
plugin/pkg/auth/authorizer/rbac/bootstrappolicy/testdata/cluster-roles.yaml
    python tools/generate_builtin_roles.py cluster-roles.yaml v1.36.0

The upstream file is Apache-2.0 licensed, as is Permtrail.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from ruamel.yaml import YAML

REPO = Path(__file__).resolve().parent.parent
OUTPUT = REPO / "src" / "permtrail" / "data" / "builtin_cluster_roles.json"


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    source, version = Path(argv[1]), argv[2]
    document = YAML(typ="safe").load(source.read_text(encoding="utf-8"))
    roles = []
    for item in document["items"]:
        role = {"name": item["metadata"]["name"], "rules": item.get("rules") or []}
        labels = item["metadata"].get("labels")
        if labels:
            role["labels"] = labels
        if item.get("aggregationRule"):
            role["aggregationRule"] = item["aggregationRule"]
        roles.append(role)
    roles.sort(key=lambda r: r["name"])
    payload = {
        "kubernetesVersion": version,
        "source": "kubernetes/kubernetes plugin/pkg/auth/authorizer/rbac/bootstrappolicy",
        "license": "Apache-2.0",
        "clusterRoles": roles,
    }
    OUTPUT.write_text(json.dumps(payload, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote {len(roles)} roles to {OUTPUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
