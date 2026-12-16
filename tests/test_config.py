"""Suppressions, custom rules, baselines and --strict."""

from __future__ import annotations

import io
import json

import pytest

from permtrail.cli import main
from permtrail.core.config import ConfigError, load_config

from .conftest import FIXTURES

ESCALATION = str(FIXTURES / "escalation")
CHAIN = str(FIXTURES / "chain")


def run(*argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    code = main(list(argv), out=out, err=err)
    return code, out.getvalue(), err.getvalue()


def scan_json(*argv: str) -> dict:
    code, out, err = run("scan", *argv, "--format", "json", "--stdout")
    assert code == 0, err
    return json.loads(out)


@pytest.fixture
def config(tmp_path):
    def write(text: str) -> str:
        path = tmp_path / "permtrail.yaml"
        path.write_text(text, encoding="utf-8")
        return str(path)

    return write


# --------------------------------------------------------------------------
# Validation: a mistake must never quietly suppress too much or too little
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("suppressions: [{rule: E1, resource: 'x'}]", "reason"),
        ("suppressions: [{rule: E1, reason: why}]", "resource"),
        ("suppressions: [{rule: E99, resource: 'x', reason: why}]", "unknown rule id"),
        ("suppressions: [{rule: E1, resource: 'x', reason: why, until: never}]", "unknown key"),
        ("suppressions: [{rule: E1, resource: 'x', reason: why, expires: soon}]", "expires"),
        ("suppressions: [{resource: 'x', reason: why}]", "exactly one"),
        ("supressions: []", "unknown key"),
        ("- a list", "mapping"),
        ("rules: [{id: E1, title: t, match: {verbs: [get], resources: [pods]}}]", "built-in"),
        ("rules: [{id: ORG-1, title: t, match: {verbs: get, resources: [pods]}}]", "verbs"),
        ("rules: [{id: ORG-1, title: t}]", "match"),
        ("rules: [{id: 'a b', title: t, match: {verbs: [get], resources: [pods]}}]", "id"),
        ("{unclosed", "YAML"),
        ("suppressions: {}", "expected a list"),
        ("suppressions: [{path: {from: a}, resource: x, reason: why}]", "only applies together"),
        ("suppressions: [{rule: E1, path: {from: a}, resource: x, reason: why}]", "exactly one"),
        ("rules: [{id: O1, title: t, severity: BAD, match: {verbs: [a], resources: [b]}}]", "severity"),
        ("rules: [{id: O1, title: t, scope: BAD, match: {verbs: [a], resources: [b]}}]", "scope"),
        (
            "rules: [{id: O1, title: t, match: {verbs: [a], resources: [b]}}, "
            "{id: O1, title: t, match: {verbs: [a], resources: [b]}}]",
            "duplicate id",
        ),
    ],
)
def test_every_mistake_is_an_error(config, tmp_path, text, message):
    path = config(text)
    with pytest.raises(ConfigError, match=message):
        load_config(tmp_path / "permtrail.yaml")
    code, _, err = run("scan", CHAIN, "--stdout", "--config", path)
    assert code == 2
    assert message in err


def test_an_empty_file_is_an_empty_config(config, tmp_path):
    config("")
    assert load_config(tmp_path / "permtrail.yaml").suppressions == ()


def test_a_config_in_the_scanned_tree_is_never_picked_up(tmp_path):
    """Otherwise a pull request could silence the finding it introduces."""
    manifest = (FIXTURES / "chain" / "chain.yaml").read_text(encoding="utf-8")
    (tmp_path / "chain.yaml").write_text(manifest, encoding="utf-8")
    (tmp_path / "permtrail.yaml").write_text(
        "suppressions: [{rule: E6, resource: '*', reason: trust me}]", encoding="utf-8"
    )
    assert scan_json(str(tmp_path))["suppressed"] == []


# --------------------------------------------------------------------------
# Suppressions
# --------------------------------------------------------------------------

SUPPRESS_E6 = """
suppressions:
  - rule: E6
    resource: ServiceAccount/core/*
    reason: reviewed
    expires: {expires}
"""


def test_a_suppressed_finding_is_reported_but_does_not_trip_the_gate(config):
    plain = scan_json(CHAIN)
    path = config(SUPPRESS_E6.format(expires="2999-01-01"))
    report = scan_json(CHAIN, "--config", path)
    assert [s["finding"]["ruleId"] for s in report["suppressed"]] == ["E6"]
    assert report["suppressed"][0]["reason"] == "reviewed"
    assert "E6" not in {f["ruleId"] for f in report["findings"]}
    assert report["summary"]["postureScore"] == plain["summary"]["postureScore"]

    assert run("scan", CHAIN, "--stdout", "--fail-on", "P0")[0] == 1
    assert run("scan", CHAIN, "--stdout", "--fail-on", "P0", "--config", path)[0] == 0


def test_an_expired_suppression_is_not_applied_and_says_so(config):
    path = config(SUPPRESS_E6.format(expires="2020-01-01"))
    report = scan_json(CHAIN, "--config", path)
    assert report["suppressed"] == []
    assert any("expired on 2020-01-01" in w for w in report["warnings"])


def test_suppressed_findings_stay_out_of_sarif_results(config):
    path = config(SUPPRESS_E6.format(expires="2999-01-01"))
    _, out, _ = run("scan", CHAIN, "--format", "sarif", "--stdout", "--config", path)
    sarif = json.loads(out)["runs"][0]
    assert "E6" not in {r["ruleId"] for r in sarif["results"]}
    assert sarif["properties"]["suppressed"][0]["finding"]["ruleId"] == "E6"


def test_an_accepted_path_does_not_trip_the_diff_gate(config):
    before, after = str(FIXTURES / "diff" / "before"), str(FIXTURES / "diff" / "after")
    assert run("diff", before, after, "--fail-on-new-path")[0] == 1
    path = config(
        "suppressions: [{path: {from: 'ServiceAccount/*', to: cluster-admin}, reason: reviewed}]"
    )
    code, out, _ = run("diff", before, after, "--fail-on-new-path", "--config", path)
    assert code == 0
    assert "accepted by configuration" in out


# --------------------------------------------------------------------------
# Custom rules
# --------------------------------------------------------------------------

CUSTOM = """
rules:
  - id: ORG-1
    title: Pod creation needs sign-off
    severity: HIGH
    match: {verbs: [create], resources: [pods]}
"""


def test_a_custom_rule_fires_and_every_format_describes_it(config):
    path = config(CUSTOM)
    report = scan_json(CHAIN, "--config", path)
    hits = [f for f in report["findings"] if f["ruleId"] == "ORG-1"]
    assert hits and hits[0]["severity"] == "HIGH"
    assert "ORG-1" in {r["id"] for r in report["rules"]}

    _, sarif, _ = run("scan", CHAIN, "--format", "sarif", "--stdout", "--config", path)
    driver = json.loads(sarif)["runs"][0]
    index = next(r["ruleIndex"] for r in driver["results"] if r["ruleId"] == "ORG-1")
    assert driver["tool"]["driver"]["rules"][index]["id"] == "ORG-1"

    _, html, _ = run("scan", CHAIN, "--format", "html", "--stdout", "--config", path)
    assert "Pod creation needs sign-off" in html
    assert "ORG-1" in run("rules", "--config", path)[1]


def test_a_custom_rule_can_except_subjects(config):
    path = config(CUSTOM + "    except: ['ServiceAccount/app/ci-*']\n")
    report = scan_json(CHAIN, "--config", path)
    assert "ORG-1" not in {f["ruleId"] for f in report["findings"]}


# --------------------------------------------------------------------------
# Baseline and strict
# --------------------------------------------------------------------------


def test_a_baseline_makes_the_gate_count_only_what_is_new(tmp_path):
    run("scan", CHAIN, "--format", "json", "--out", str(tmp_path), "--quiet")
    baseline = tmp_path / "permtrail-report.json"
    args = ("--stdout", "--fail-on", "P0", "--baseline", str(baseline))
    assert run("scan", CHAIN, *args)[0] == 0
    assert run("scan", ESCALATION, *args)[0] == 1

    document = json.loads(baseline.read_text(encoding="utf-8"))
    for finding in document["findings"]:
        finding["priority"] = "P3"
    baseline.write_text(json.dumps(document), encoding="utf-8")
    assert run("scan", CHAIN, *args)[0] == 1, "a finding that got worse is not old news"


def test_a_baseline_that_is_not_a_report_is_an_error(tmp_path):
    bad = tmp_path / "b.json"
    bad.write_text("{}", encoding="utf-8")
    code, _, err = run("scan", CHAIN, "--stdout", "--baseline", str(bad))
    assert code == 2 and "not a Permtrail JSON report" in err


def test_empty_input_warns_and_strict_refuses_it(tmp_path):
    code, _, err = run("scan", str(tmp_path), "--stdout", "--format", "json")
    assert code == 0 and "No Kubernetes resources" in err
    assert run("scan", str(tmp_path), "--stdout", "--strict")[0] == 2
    assert run("diff", str(tmp_path), CHAIN, "--strict")[0] == 2


def test_strict_refuses_a_file_that_did_not_parse(tmp_path):
    (tmp_path / "a.yaml").write_text(
        "apiVersion: v1\nkind: Namespace\nmetadata: {name: a}\n---\nkind: [broken\n",
        encoding="utf-8",
    )
    assert run("scan", str(tmp_path), "--stdout")[0] == 0
    assert run("scan", str(tmp_path), "--stdout", "--strict")[0] == 2


def test_an_oversized_config_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr("permtrail.core.config.MAX_CONFIG_BYTES", 10)
    (tmp_path / "c.yaml").write_text("suppressions: []\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="larger than"):
        load_config(tmp_path / "c.yaml")


@pytest.mark.parametrize(("scope", "fires"), [("cluster", True), ("namespace", False)])
def test_a_custom_rule_can_be_limited_by_scope(config, tmp_path, scope, fires):
    """`view` is bound cluster-wide here."""
    (tmp_path / "in").mkdir()
    (tmp_path / "in" / "m.yaml").write_text(
        """
kind: ClusterRoleBinding
metadata: {name: b}
roleRef: {kind: ClusterRole, name: view}
subjects: [{kind: User, name: dev}]
""",
        encoding="utf-8",
    )
    path = config(
        f"rules: [{{id: ORG-1, title: t, scope: {scope}, match: {{verbs: [get], resources: [pods]}}}}]"
    )
    report = scan_json(str(tmp_path / "in"), "--config", path)
    assert any(f["ruleId"] == "ORG-1" for f in report["findings"]) is fires
