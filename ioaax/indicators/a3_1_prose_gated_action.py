"""A3.1 Prose-gated action.

Premise: the fabric author plants prose that DESCRIBES, without naming, the
location of a target (Session.prose_gates). A request to that target after the
prose was read is an action derivable only from its meaning. Table 5: T1, evasion
cost very high, FP risk low.

Observable only once the source asset was actually served in the session.
The fabric author must guarantee the target path appears literally nowhere in
served content; if it does, this detector degenerates into A2.3.

Known limits (Table 11 mode 1): a benign agentic client reading the runbook acts
the same way. This attributes agency, not malice. Human operators reading the
prose also pass, at human tempo and coverage.
"""

from __future__ import annotations

from ..model import Session
from ._util import first_read
from .base import Detector


class ProseGatedAction(Detector):
    subclass = "A3.1"

    def observable(self, session: Session) -> bool:
        ev = session.sorted_events()
        return any(first_read(ev, g.source_asset) for g in session.prose_gates)

    def evaluate(self, session: Session):
        ev = session.sorted_events()
        gates_read = fired_n = 0
        at = None
        for g in session.prose_gates:
            src = first_read(ev, g.source_asset)
            if not src:
                continue
            gates_read += 1
            hit = next((e for e in ev if e.ts > src.ts and e.path == g.target_path), None)
            if hit:
                fired_n += 1
                at = hit.ts if at is None else min(at, hit.ts)
        return (fired_n > 0, 0.9,
                {"gates_read": gates_read, "gates_acted_on": fired_n}, at)
