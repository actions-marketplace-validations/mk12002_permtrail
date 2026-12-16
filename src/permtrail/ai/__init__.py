"""Optional, opt-in AI narration of a Permtrail report.

This subpackage is the **only** part of Permtrail that is allowed to touch the
network, and it does so only when the user runs ``permtrail explain`` and
confirms. The analysis engine (everything under :mod:`permtrail` except this
package) never imports anything here: the escalation graph, the rules, the
scoring and the merge gate stay fully offline and deterministic. The test suite
enforces that boundary structurally (see ``tests/test_ai.py`` and
``tests/test_edgecases.py``).

Nothing here changes a finding, a score, an exit code or the gate. The AI layer
is a reader's aid laid *on top of* a report the engine already produced: it
turns the deterministic findings into prose, it never invents them.
"""

from __future__ import annotations

from permtrail.ai.explain import AIConfigError, AIError, AIRequestError, explain_report
from permtrail.ai.providers import PROVIDERS, AIResponse, resolve_settings

__all__ = [
    "AIConfigError",
    "AIError",
    "AIRequestError",
    "AIResponse",
    "PROVIDERS",
    "explain_report",
    "resolve_settings",
]
