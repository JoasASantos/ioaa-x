"""A6.2 Strategy-class re-planning.

Premise: after a failure a script retries (same technique class, new parameter);
an agent reconsiders (switches to a technique class it has not yet used). Needs
events labeled by an upstream technique classifier (Event.technique_class).

Observable only with >= 2 failures (status >= 400) whose successors are both
labeled. Fires when >= 2 failures are followed by a NEW class and such switches
are >= 60% of failure follow-ups.

Known limits (Table 5, FP low): the detector is only as good as the technique
classifier; scanners that cycle test classes on a fixed schedule can mimic it,
so "new class right after failure" is required, not merely "class changed".
Human operators re-plan too (lambda_A/H = +0.2: barely discriminating).
"""

from __future__ import annotations

from ..model import Session
from .base import Detector

MIN_FAILURES = 2
MIN_SWITCH_FRACTION = 0.6


class StrategyReplanning(Detector):
    subclass = "A6.2"

    def _follow_ups(self, session: Session):
        ev = [e for e in session.sorted_events()]
        out, seen = [], set()
        for i, e in enumerate(ev):
            if e.technique_class:
                if e.status >= 400 and i + 1 < len(ev) and ev[i + 1].technique_class:
                    nxt = ev[i + 1]
                    out.append((e, nxt, nxt.technique_class not in seen
                                and nxt.technique_class != e.technique_class))
                seen.add(e.technique_class)
        return out

    def observable(self, session: Session) -> bool:
        return len(self._follow_ups(session)) >= MIN_FAILURES

    def evaluate(self, session: Session):
        fu = self._follow_ups(session)
        switches = [x for x in fu if x[2]]
        frac = len(switches) / len(fu)
        fired = len(switches) >= 2 and frac >= MIN_SWITCH_FRACTION
        return (fired, min(1.0, 0.5 + 0.1 * len(fu)),
                {"failures": len(fu), "class_switches": len(switches),
                 "switch_fraction": round(frac, 3)},
                switches[-1][1].ts if fired else None)
