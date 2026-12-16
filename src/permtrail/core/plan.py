"""Which few bindings, if removed, close the most routes?

A report with forty paths usually has a handful of causes. This finds them
greedily, and - the part that matters - *measures* each candidate by analysing
the same manifests again without that binding. Counting how many listed paths
mention a binding would overstate the result: a route with a second way round is
not closed by removing the first.

A "route" is one (source, target) pair: closing it means no chain of any kind
remains between them, not merely that one chain is gone.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import replace

from permtrail.core import engine
from permtrail.core.models import FixStep, Report
from permtrail.parsers.rbac import BindingDef

DEFAULT_STEPS = 5
#: Candidates re-analysed per step. The most-cited binding is nearly always the
#: best; trying a few guards against the case where it has a second way round.
CANDIDATES_PER_STEP = 3

_BindingKey = tuple[str, str | None, str]


def _routes(report: Report) -> set[tuple[str, str]]:
    return {(p.source.id, p.terminal.id) for p in report.critical_paths()}


def _key(binding: BindingDef) -> _BindingKey:
    return (binding.kind, binding.namespace, binding.name)


def _without(result: engine.ScanResult, removed: _BindingKey) -> engine.ScanResult:
    kind, namespace, name = removed
    documents = [
        d
        for d in result.loaded.documents
        if not (
            d.kind == kind
            and d.name == name
            and (namespace is None or (d.namespace or "default") == namespace)
        )
    ]
    return engine.analyse(replace(result.loaded, documents=documents), result.options)


def build_fix_plan(result: engine.ScanResult, max_steps: int = DEFAULT_STEPS) -> list[FixStep]:
    """The fewest bindings found, in order, that close the most routes."""
    steps: list[FixStep] = []
    current = result
    routes = _routes(current.report)
    while routes and len(steps) < max_steps:
        bindings = {b.evidence: b for b in current.context.rbac.bindings}
        cited: Counter[_BindingKey] = Counter()
        seen: set[tuple[str, str]] = set()
        for path in current.report.critical_paths():  # shortest first
            route = (path.source.id, path.terminal.id)
            if route in seen:
                continue
            seen.add(route)
            cited.update(
                {_key(bindings[e.evidence]) for e in path.edges if e.evidence in bindings}
            )
        by_key = {_key(b): b for b in bindings.values()}
        ranked = sorted(cited, key=lambda k: (-cited[k], k[0], k[1] or "", k[2]))
        best: tuple[int, engine.ScanResult, set[tuple[str, str]], BindingDef] | None = None
        for key in ranked[:CANDIDATES_PER_STEP]:
            attempt = _without(current, key)
            remaining = _routes(attempt.report)
            closed = len(routes - remaining)
            if closed and (best is None or closed > best[0]):
                best = (closed, attempt, remaining, by_key[key])
        if best is None:
            break
        closed, current, routes, binding = best
        steps.append(
            FixStep(
                binding=binding.evidence.resource_ref,
                evidence=binding.evidence,
                role=f"{binding.role_kind}/{binding.role_name}",
                subjects=tuple(s.label() for s in binding.subjects),
                routes_closed=closed,
                routes_remaining=len(routes),
                score_after=current.report.posture_score,
            )
        )
    return steps
