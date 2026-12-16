"""The configuration file: accepted risks and organisation-specific rules.

    suppressions:
      - rule: E12
        resource: ServiceAccount/cert-manager/cert-manager-cainjector
        reason: cert-manager manages its own webhook.
        expires: 2027-06-30
      - path: {from: ServiceAccount/argocd/*, to: cluster-admin}
        reason: GitOps controller, reviewed 2026-11.

    rules:
      - id: ORG-1
        title: No workload may delete namespaces
        severity: HIGH
        match: {verbs: [delete], resources: [namespaces]}

Three decisions worth knowing:

* **A reason is mandatory.** A suppression without one is a mystery in a year.
* **The file is never discovered automatically.** A pull request could otherwise
  add a suppression for the very thing it introduces, and the gate would pass.
  Point ``--config`` at a copy the author of the change does not control.
* **Every mistake is an error.** An unknown key or a misspelt rule id stops the
  run rather than quietly not suppressing, or quietly suppressing too much.
"""

from __future__ import annotations

import fnmatch
import re
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path as FsPath
from typing import Any

from ruamel.yaml import YAML

from permtrail.core.models import Finding, Path, Report, Severity, SuppressedFinding
from permtrail.parsers.loader import decode
from permtrail.rules import catalog
from permtrail.rules.custom import CustomRule, make_spec, resource_path

MAX_CONFIG_BYTES = 1024 * 1024
_RULE_ID = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,39}")


class ConfigError(ValueError):
    """The configuration file is wrong. The message says where and how."""


@dataclass(frozen=True)
class Suppression:
    reason: str
    rule: str | None = None
    resource: str = "*"
    path_from: str | None = None
    path_to: str = "*"
    expires: date | None = None

    def active(self, today: date) -> bool:
        return self.expires is None or today <= self.expires

    def covers_finding(self, finding: Finding) -> bool:
        if self.rule is None or self.rule != finding.rule_id:
            return False
        resource = resource_path(
            finding.resource_kind, finding.resource_namespace, finding.resource_name
        )
        return fnmatch.fnmatchcase(resource, self.resource)

    def covers_path(self, path: Path) -> bool:
        if self.path_from is None:
            return False
        source = resource_path(path.source.subkind or "", path.source.namespace, path.source.name)
        return fnmatch.fnmatchcase(source, self.path_from) and fnmatch.fnmatchcase(
            path.terminal.label(), self.path_to
        )

    def describe(self) -> str:
        if self.rule is not None:
            return f"{self.rule} on {self.resource}"
        return f"path {self.path_from} -> {self.path_to}"


@dataclass(frozen=True)
class Config:
    suppressions: tuple[Suppression, ...] = ()
    rules: tuple[CustomRule, ...] = ()


def load_config(path: FsPath) -> Config:
    try:
        if path.stat().st_size > MAX_CONFIG_BYTES:
            raise ConfigError(f"{path}: larger than {MAX_CONFIG_BYTES} bytes")
        raw = YAML(typ="safe", pure=True).load(decode(path.read_bytes()))
    except OSError as exc:
        raise ConfigError(f"{path}: {exc.strerror or exc}") from exc
    except ConfigError:
        raise
    except Exception as exc:  # ruamel raises broadly
        raise ConfigError(f"{path}: not valid YAML ({str(exc).splitlines()[0]})") from exc
    if raw is None:
        return Config()
    body = _mapping(raw, str(path), {"suppressions", "rules"})
    rules = tuple(
        _custom_rule(entry, f"rules[{i}]")
        for i, entry in enumerate(_list(body.get("rules"), "rules"))
    )
    ids = [rule.spec.id for rule in rules]
    duplicated = sorted({i for i in ids if ids.count(i) > 1})
    if duplicated:
        raise ConfigError(f"rules: duplicate id {', '.join(duplicated)}")
    known = set(catalog.RULES_BY_ID) | set(ids)
    suppressions = tuple(
        _suppression(entry, f"suppressions[{i}]", known)
        for i, entry in enumerate(_list(body.get("suppressions"), "suppressions"))
    )
    return Config(suppressions, rules)


def apply_suppressions(report: Report, suppressions: Iterable[Suppression]) -> None:
    """Move accepted findings out of ``report.findings``, in place.

    The posture score is computed beforehand and is left alone: accepting a risk
    in a file does not make the cluster safer.
    """
    today = report_date(report)
    active: list[Suppression] = []
    expired: list[Suppression] = []
    for suppression in suppressions:
        (active if suppression.active(today) else expired).append(suppression)
    kept: list[Finding] = []
    for finding in report.findings:
        match = next((s for s in active if s.covers_finding(finding)), None)
        if match is None:
            kept.append(finding)
            continue
        report.suppressed.append(
            SuppressedFinding(
                finding, match.reason, match.expires.isoformat() if match.expires else None
            )
        )
    report.findings = kept
    for suppression in expired:
        report.warnings.append(
            f"Suppression of {suppression.describe()} expired on {suppression.expires} and was "
            f"not applied. Reason given: {suppression.reason}"
        )


def report_date(report: Report) -> date:
    """The scan's own date, so a fixed timestamp gives a reproducible result."""
    return datetime.fromisoformat(report.timestamp.replace("Z", "+00:00")).date()


def path_is_accepted(path: Path, suppressions: Iterable[Suppression], today: date) -> bool:
    return any(s.active(today) and s.covers_path(path) for s in suppressions)


# --------------------------------------------------------------------------
# Validation
# --------------------------------------------------------------------------


def _mapping(value: Any, where: str, allowed: set[str]) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ConfigError(f"{where}: expected a mapping")
    unknown = sorted(str(k) for k in value if k not in allowed)
    if unknown:
        raise ConfigError(
            f"{where}: unknown key {', '.join(unknown)} (allowed: {', '.join(sorted(allowed))})"
        )
    return value


def _list(value: Any, where: str) -> list[Any]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ConfigError(f"{where}: expected a list")
    return value


def _text(body: dict[str, Any], key: str, where: str, default: str | None = None) -> str:
    value = body.get(key, default)
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(f"{where}.{key}: required, and must be non-empty text")
    return value.strip()


def _strings(body: dict[str, Any], key: str, where: str, default: Any = None) -> tuple[str, ...]:
    value = body.get(key, default)
    if not isinstance(value, list) or not value or not all(isinstance(v, str) for v in value):
        raise ConfigError(f"{where}.{key}: expected a non-empty list of strings")
    return tuple(value)


def _suppression(raw: Any, where: str, known_rules: set[str]) -> Suppression:
    body = _mapping(raw, where, {"rule", "resource", "path", "reason", "expires"})
    reason = _text(body, "reason", where)
    expires = body.get("expires")
    if isinstance(expires, datetime):
        expires = expires.date()
    if isinstance(expires, str):
        try:
            expires = date.fromisoformat(expires)
        except ValueError:
            expires = "invalid"
    if expires is not None and not isinstance(expires, date):
        raise ConfigError(f"{where}.expires: expected a date like 2027-06-30")

    if ("rule" in body) == ("path" in body):
        raise ConfigError(f"{where}: give exactly one of 'rule' or 'path'")
    if "path" in body:
        if "resource" in body:
            raise ConfigError(f"{where}.resource: only applies together with 'rule'")
        path = _mapping(body["path"], f"{where}.path", {"from", "to"})
        return Suppression(
            reason=reason,
            path_from=_text(path, "from", f"{where}.path"),
            path_to=_text(path, "to", f"{where}.path", "*"),
            expires=expires,
        )
    rule = _text(body, "rule", where)
    if rule not in known_rules:
        raise ConfigError(f"{where}.rule: unknown rule id {rule!r}")
    return Suppression(
        reason=reason, rule=rule, resource=_text(body, "resource", where), expires=expires
    )


def _custom_rule(raw: Any, where: str) -> CustomRule:
    body = _mapping(
        raw,
        where,
        {"id", "title", "severity", "description", "remediation", "match", "scope", "except"},
    )
    rule_id = _text(body, "id", where)
    if not _RULE_ID.fullmatch(rule_id):
        raise ConfigError(f"{where}.id: use letters, digits, - and _ (at most 40)")
    if rule_id in catalog.RULES_BY_ID:
        raise ConfigError(f"{where}.id: {rule_id} is a built-in rule")
    severity = _text(body, "severity", where, "MEDIUM").upper()
    if severity not in Severity.__members__:
        raise ConfigError(f"{where}.severity: one of {', '.join(Severity.__members__)}")
    scope = _text(body, "scope", where, "any")
    if scope not in ("any", "cluster", "namespace"):
        raise ConfigError(f"{where}.scope: one of any, cluster, namespace")
    match = _mapping(body.get("match"), f"{where}.match", {"verbs", "resources", "apiGroups"})
    title = _text(body, "title", where)
    return CustomRule(
        spec=make_spec(
            rule_id,
            title,
            Severity[severity],
            _text(body, "description", where, f"{title}."),
            _text(body, "remediation", where, "Remove the permission, or record why it is needed."),
        ),
        verbs=_strings(match, "verbs", f"{where}.match"),
        resources=_strings(match, "resources", f"{where}.match"),
        api_groups=_strings(match, "apiGroups", f"{where}.match", [""]),
        scope=scope,
        except_subjects=_strings(body, "except", where) if "except" in body else (),
    )
