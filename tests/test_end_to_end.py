"""The command as a user runs it: a real process, real files, real exit codes."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from permtrail.cli import EXIT_GATE, EXIT_OK, EXIT_USAGE
from permtrail.parsers.rbac import builtin_roles_version

from .conftest import FIXTURES
from .test_cli import run

ROOT = Path(__file__).parent.parent
EVERYTHING = str(FIXTURES)
HARDENED = str(FIXTURES / "hardened")
ESCALATION = str(FIXTURES / "escalation")


def permtrail(*argv: str, cwd: Path | None = None) -> subprocess.CompletedProcess[bytes]:
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
    return subprocess.run(
        [sys.executable, "-m", "permtrail", *argv], capture_output=True, cwd=cwd, env=env, timeout=120
    )


ADMIN = """\
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: ci-admin}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}
subjects:
  - {kind: ServiceAccount, name: ci, namespace: app}
"""
VIEWER = ADMIN.replace("ci-admin", "ci-view").replace("cluster-admin", "view")


# --------------------------------------------------------------------------
# Real processes
# --------------------------------------------------------------------------


def test_a_pull_request_from_safe_to_unsafe_and_back(tmp_path):
    """Scan, gate, diff, follow the fix, scan again."""
    before, after = tmp_path / "before", tmp_path / "after"
    for directory in (before, after):
        directory.mkdir()
        (directory / "rbac.yaml").write_text(VIEWER, encoding="utf-8")
    assert permtrail("scan", "before", "--fail-on", "P0", cwd=tmp_path).returncode == EXIT_OK

    (after / "admin.yaml").write_text(ADMIN, encoding="utf-8")
    gate = permtrail("diff", "before", "after", "--fail-on-new-path", "--json", cwd=tmp_path)
    assert gate.returncode == EXIT_GATE
    assert json.loads(gate.stdout)["introducedPaths"]
    assert b"Gate failed" in gate.stderr

    plan = json.loads(permtrail("fix", "after", "--json", cwd=tmp_path).stdout)
    assert [s["binding"] for s in plan["steps"]] == ["ClusterRoleBinding/ci-admin"]

    (after / "admin.yaml").unlink()
    again = permtrail("diff", "before", "after", "--fail-on-new-path", cwd=tmp_path)
    assert again.returncode == EXIT_OK, again.stderr


def test_redirected_output_is_utf8_whatever_the_console_is(tmp_path):
    (tmp_path / "m.yaml").write_text(ADMIN.replace("name: ci,", "name: équipe,"), encoding="utf-8")
    result = permtrail("scan", str(tmp_path), "--format", "json", "--stdout")
    assert "équipe" in json.dumps(json.loads(result.stdout.decode("utf-8")), ensure_ascii=False)


def test_usage_errors_exit_2_without_a_traceback():
    for argv in (["scan", "nowhere"], ["frobnicate"], ["paths", ".", "--to", "moon"], []):
        result = permtrail(*argv)
        assert result.returncode == EXIT_USAGE, argv
        assert b"Traceback" not in result.stderr, argv


@pytest.mark.skipif(shutil.which("permtrail") is None, reason="console script not installed")
def test_the_console_script_is_the_same_program():
    script = subprocess.run(["permtrail", "version"], capture_output=True, timeout=60)
    assert script.stdout == permtrail("version").stdout


def test_two_processes_give_identical_reports(tmp_path):
    """Hash randomisation differs between processes, so ordering bugs show here."""

    def report(fmt: str) -> bytes:
        output = permtrail("scan", ESCALATION, "--format", fmt, "--stdout").stdout
        return b"\n".join(line for line in output.splitlines() if b"T" not in line or b"Z" not in line)

    for fmt in ("json", "sarif", "markdown"):
        assert report(fmt) == report(fmt)


# --------------------------------------------------------------------------
# Every command, every bad path
# --------------------------------------------------------------------------


@pytest.mark.parametrize("command", ["scan", "paths", "fix", "graph"])
def test_a_missing_path_is_reported_by_every_command(command):
    code, _, err = run(command, "does/not/exist")
    assert (code, "does not exist" in err) == (EXIT_USAGE, True)


def test_diff_names_the_side_that_is_missing():
    for argv, side in ((("gone", HARDENED), "baseline"), ((HARDENED, "gone"), "candidate")):
        code, _, err = run("diff", *argv)
        assert code == EXIT_USAGE and side in err


@pytest.mark.parametrize("command", ["scan", "paths", "fix", "graph"])
def test_strict_refuses_an_empty_directory_in_every_command(tmp_path, command):
    extra = ["--out", str(tmp_path / "out")] if command == "scan" else []
    (tmp_path / "in").mkdir()
    code, _, err = run(command, str(tmp_path / "in"), "--strict", *extra)
    assert code == EXIT_USAGE and "no Kubernetes resources" in err


def test_strict_diff_refuses_an_unreadable_side(tmp_path):
    (tmp_path / "bad.yaml").write_text("kind: [unclosed", encoding="utf-8")
    code, _, err = run("diff", str(tmp_path), HARDENED, "--strict")
    assert code == EXIT_USAGE
    assert "warning (baseline)" in err


def test_an_unwritable_output_directory_is_an_error_not_a_crash(tmp_path):
    taken = tmp_path / "report"
    taken.write_text("a file", encoding="utf-8")
    code, _, err = run("scan", HARDENED, "--out", str(taken))
    assert code == EXIT_USAGE and "cannot write reports" in err


def test_a_missing_baseline_and_config_are_errors(tmp_path):
    for flag in ("--baseline", "--config"):
        code, _, err = run("scan", HARDENED, "--out", str(tmp_path), flag, str(tmp_path / "gone"))
        assert code == EXIT_USAGE and "gone" in err


def test_the_gate_does_not_list_more_than_ten_findings(tmp_path):
    code, _, err = run("scan", EVERYTHING, "--out", str(tmp_path), "--fail-on", "P3")
    assert code == EXIT_GATE
    assert "more\n" in err and len(err.splitlines()) < 20


def test_scan_without_a_path_reads_the_current_directory(tmp_path):
    (tmp_path / "m.yaml").write_text(ADMIN, encoding="utf-8")
    result = permtrail("scan", "--quiet", cwd=tmp_path)
    assert result.returncode == EXIT_OK
    assert (tmp_path / "permtrail-report" / "permtrail-report.html").is_file()


def test_namespace_scope_holds_for_every_rule():
    """Nothing about another namespace, whichever rule would have found it."""
    document = json.loads(
        run("scan", EVERYTHING, "--format", "json", "--stdout", "--namespace", "prod")[1]
    )
    namespaces = {f["resource"]["namespace"] for f in document["findings"]}
    assert "prod" in namespaces
    assert namespaces <= {"prod", None}


# --------------------------------------------------------------------------
# diff and fix, in words
# --------------------------------------------------------------------------


def test_diff_reports_resolution_and_new_findings():
    code, out, _ = run("diff", HARDENED, ESCALATION, "--fail-on-new", "P0")
    assert code == EXIT_GATE
    assert "Introduced paths" in out and "Introduced findings" in out

    code, out, _ = run("diff", ESCALATION, HARDENED)
    assert code == EXIT_OK and "Resolved" in out

    code, out, _ = run("diff", HARDENED, HARDENED)
    assert code == EXIT_OK and "no change" in out


def test_diff_says_when_an_old_finding_got_worse(tmp_path):
    """The pod is unchanged; its account gained cluster-admin."""
    workload = (
        "---\napiVersion: v1\nkind: Pod\nmetadata: {name: w, namespace: app}\n"
        "spec: {serviceAccountName: ci, containers: [{name: c, image: x.invalid/i}]}\n"
    )
    for name, binding in (("a", VIEWER), ("b", ADMIN)):
        (tmp_path / name).mkdir()
        (tmp_path / name / "m.yaml").write_text(binding + workload, encoding="utf-8")
    argv = ("diff", str(tmp_path / "a"), str(tmp_path / "b"))
    assert "More urgent than before" in run(*argv)[1]
    assert "More urgent than before" in run(*argv, "--markdown")[1]
    resolved = run("diff", argv[2], argv[1], "--markdown")[1]
    assert "Resolved:" in resolved


def test_fix_on_a_clean_tree():
    code, out, _ = run("fix", HARDENED)
    assert code == EXIT_OK and "nothing to plan" in out


def test_fix_when_no_single_binding_is_enough(tmp_path):
    second = ADMIN.replace("ci-admin", "ci-admin-too")
    (tmp_path / "m.yaml").write_text(f"{ADMIN}---\n{second}", encoding="utf-8")
    code, out, _ = run("fix", str(tmp_path))
    assert code == EXIT_OK and out.strip()


# --------------------------------------------------------------------------
# Markdown
# --------------------------------------------------------------------------


def test_markdown_lists_findings_paths_and_the_plan():
    code, out, _ = run("scan", EVERYTHING, "--format", "markdown", "--stdout")
    assert code == EXIT_OK
    for expected in ("### Escalation paths", "### Findings", "... and ", "### Where to start", "| Priority |"):
        assert expected in out
    assert len(out) < 65536


def test_markdown_shows_suppressions_and_warnings(tmp_path):
    (tmp_path / "in").mkdir()
    (tmp_path / "in" / "m.yaml").write_text(ADMIN, encoding="utf-8")
    (tmp_path / "in" / "bad.yaml").write_text("kind: [unclosed", encoding="utf-8")
    config = tmp_path / "c.yaml"
    config.write_text(
        "suppressions:\n  - {rule: H2, resource: '*', reason: accepted}\n"
        "  - {path: {from: 'ServiceAccount/app/ci'}, reason: accepted}\n",
        encoding="utf-8",
    )
    argv = ("--config", str(config))
    out = run("scan", str(tmp_path / "in"), "--format", "markdown", "--stdout", *argv)[1]
    assert "1 finding(s) suppressed" in out
    assert "> bad.yaml" in out.replace("\\", "")
    diff = run("diff", HARDENED, str(tmp_path / "in"), "--markdown", *argv)[1]
    assert "accepted by configuration" in diff
    assert "accepted by configuration" in run("diff", HARDENED, str(tmp_path / "in"), *argv)[1]


def test_long_text_is_cut_in_markdown(tmp_path):
    (tmp_path / "m.yaml").write_text(ADMIN.replace("name: ci,", f"name: {'a' * 5000},"), encoding="utf-8")
    out = run("scan", str(tmp_path), "--format", "markdown", "--stdout")[1]
    assert "a" * 1000 not in out


# --------------------------------------------------------------------------
# Documentation facts that drift
# --------------------------------------------------------------------------


def test_the_readme_names_the_vendored_kubernetes_version():
    minor = ".".join(builtin_roles_version().lstrip("v").split(".")[:2])
    assert f"Kubernetes {minor}" in (ROOT / "README.md").read_text(encoding="utf-8")


def test_every_command_has_help():
    for command in ("scan", "paths", "diff", "fix", "graph", "rules", "version"):
        result = permtrail(command, "--help")
        assert result.returncode == EXIT_OK, command
