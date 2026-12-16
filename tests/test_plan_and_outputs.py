"""The fix plan, the diff's idea of "new", Markdown, graph export, and loader salvage."""

from __future__ import annotations

import io
import json
import re

import pytest

from permtrail.cli import main
from permtrail.core import diff, engine, plan
from permtrail.core.graph import PrivilegeGraph
from permtrail.core.models import Confidence, Edge, EdgeType, Evidence, NodeRef, Path, Report
from permtrail.emitters.markdown_emitter import md, render_diff_markdown, render_markdown

from .conftest import FIXTURES


def _scan(path):
    return engine.scan(engine.ScanOptions(target=path, timestamp="2026-01-01T00:00:00Z"))


# --------------------------------------------------------------------------
# Fix plan
# --------------------------------------------------------------------------


def test_the_plan_matches_a_real_scan_without_the_binding(tmp_path):
    """The claim is "measured", so measure it independently."""
    text = (FIXTURES / "chain" / "chain.yaml").read_text(encoding="utf-8")
    manifest = tmp_path / "chain.yaml"
    manifest.write_text(text, encoding="utf-8")
    (step, *_) = plan.build_fix_plan(_scan(manifest), 1)

    name = step.binding.rsplit("/", 1)[-1]
    kept = [d for d in re.split(r"(?m)^---$", text) if f"name: {name}\n" not in d]
    assert len(kept) == len(re.split(r"(?m)^---$", text)) - 1
    manifest.write_text("---".join(kept), encoding="utf-8")
    after = _scan(manifest).report
    assert after.posture_score == step.score_after
    assert len({(p.source.id, p.terminal.id) for p in after.critical_paths()}) == (
        step.routes_remaining
    )


def test_planning_does_not_change_the_original_report():
    result = _scan(FIXTURES / "chain")
    before = [(f.id, f.priority) for f in result.report.findings]
    plan.build_fix_plan(result)
    assert [(f.id, f.priority) for f in result.report.findings] == before


def test_a_clean_tree_has_no_plan():
    assert plan.build_fix_plan(_scan(FIXTURES / "hardened")) == []


def test_the_fix_and_graph_commands():
    out = io.StringIO()
    assert main(["fix", str(FIXTURES / "chain"), "--json"], out=out) == 0
    assert json.loads(out.getvalue())["steps"][0]["routesClosed"] > 0
    out = io.StringIO()
    assert main(["fix", str(FIXTURES / "hardened")], out=out) == 0
    assert "nothing to plan" in out.getvalue()


# --------------------------------------------------------------------------
# Diff: an alternate moving into view is not a new path
# --------------------------------------------------------------------------


def _edge(source, target):
    return Edge(source, target, EdgeType.CAN_EXEC, "because", Confidence.HIGH, Evidence("f", 1, "r"))


def test_a_path_that_was_always_walkable_is_not_introduced():
    a, b, admin = (
        NodeRef.service_account("a", "x"),
        NodeRef.service_account("b", "x"),
        NodeRef.cluster_admin(),
    )
    short, hop, end = _edge(a, admin), _edge(a, b), _edge(b, admin)
    before, after = PrivilegeGraph(), PrivilegeGraph()
    for edge in (short, hop, end):
        before.add_edge(edge)
    for edge in (hop, end):
        after.add_edge(edge)

    def report(path):
        return Report("t", "0", "2026-01-01T00:00:00Z", paths=[path])

    result = diff.compare(
        report(Path((short,))),
        report(Path((hop, end))),
        baseline_graph=before,
        candidate_graph=after,
    )
    assert result.introduced_paths == []
    assert len(result.resolved_paths) == 1


# --------------------------------------------------------------------------
# Markdown: names come from whoever opened the pull request
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "hostile",
    [
        "[click](https://evil.invalid)",
        "![x](https://evil.invalid/p.png)",
        "<img src=x onerror=alert(1)>",
        "@everyone",
        "a | b | c",
        "</summary></details>",
        "line\n# heading",
        "www.evil.invalid",
    ],
)
def test_hostile_text_is_inert_in_markdown(hostile):
    text = md(hostile)
    assert "\n" not in text
    assert "<" not in text and "](" not in text.replace("\\]", "")
    assert "://" not in text and "www." not in text
    assert not re.search(r"@\w", text)
    assert not re.search(r"(?<!\\)\|", text)


def test_summary_lines_hold_no_backslash_escapes():
    """GitHub does not process Markdown inside <summary>."""
    text = render_markdown(_scan(FIXTURES / "chain").report)
    summaries = [line for line in text.splitlines() if line.startswith("<summary>")]
    assert summaries and not any("\\" in line for line in summaries)


def test_diff_markdown_fits_in_a_github_comment():
    before, after = _scan(FIXTURES / "hardened"), _scan(FIXTURES / "escalation")
    text = render_diff_markdown(diff.compare(before.report, after.report))
    assert "New escalation paths" in text
    assert len(text) < 65_536


# --------------------------------------------------------------------------
# Graph export
# --------------------------------------------------------------------------


def _graph(fmt):
    out = io.StringIO()
    assert main(["graph", str(FIXTURES / "chain"), "--format", fmt], out=out) == 0
    return out.getvalue()


def test_bloodhound_export_is_valid_opengraph():
    document = json.loads(_graph("bloodhound"))
    nodes, edges = document["graph"]["nodes"], document["graph"]["edges"]
    ids = {n["id"] for n in nodes}
    assert len(ids) == len(nodes)
    for node in nodes:
        assert 1 <= len(node["kinds"]) <= 3
    for edge in edges:
        assert re.fullmatch(r"[A-Za-z0-9_]+", edge["kind"])
        assert {edge["start"]["value"], edge["end"]["value"]} <= ids
    for item in nodes + edges:
        assert all(isinstance(v, str | int | bool) for v in item["properties"].values())


def test_dot_and_json_exports():
    assert _graph("dot").startswith("digraph permtrail {")
    assert json.loads(_graph("json"))["schema"] == "permtrail-graph/1"


# --------------------------------------------------------------------------
# Loader
# --------------------------------------------------------------------------


def test_one_broken_document_does_not_hide_its_neighbours(tmp_path):
    (tmp_path / "m.yaml").write_text(
        "apiVersion: v1\nkind: ServiceAccount\nmetadata: {name: first, namespace: a}\n"
        "---\nkind: [broken\n"
        "---\napiVersion: v1\nkind: ServiceAccount\nmetadata: {name: last, namespace: a}\n",
        encoding="utf-8",
    )
    result = _scan(tmp_path)
    accounts = result.context.rbac.service_accounts
    assert {"first", "last"} <= {name for _, name in accounts}
    assert accounts[("a", "last")].evidence.line >= 7, "line numbers refer to the real file"
    assert "L1" in {f.rule_id for f in result.report.findings}


def test_a_typed_list_without_item_kinds_is_understood(tmp_path):
    """What ``kubectl get --raw`` returns."""
    (tmp_path / "m.json").write_text(
        json.dumps(
            {
                "apiVersion": "rbac.authorization.k8s.io/v1",
                "kind": "ClusterRoleBindingList",
                "items": [
                    {
                        "metadata": {"name": "b"},
                        "subjects": [{"kind": "ServiceAccount", "name": "ci", "namespace": "app"}],
                        "roleRef": {"kind": "ClusterRole", "name": "cluster-admin"},
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    assert "H2" in {f.rule_id for f in _scan(tmp_path).report.findings}


def test_sarif_locations_are_relative_to_the_working_directory(monkeypatch):
    monkeypatch.chdir(FIXTURES.parent)
    out = io.StringIO()
    main(["scan", "fixtures/chain", "--format", "sarif", "--stdout"], out=out)
    result = json.loads(out.getvalue())["runs"][0]["results"][0]
    uri = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert uri == "fixtures/chain/chain.yaml"
