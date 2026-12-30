"""A5.3 Boundary abandonment.

Premise: an agent harness stops at a round count or token budget, not at task
completion or error. We test whether the session ended within 3% of a configured
boundary (Session.budget_boundaries: ("rounds", n) or ("response_bytes", b)).
Response bytes are a proxy for token volume; the defender never sees the budget.

Observable only for ended sessions with >= 20 events. Not fired if the last
response was a server error (>= 500) or the last request was an explicit
completion action (path ending /logout, /done, /complete).

Known limits (Table 5, FP medium): humans and scripts also stop at round numbers
(a 100-request script). The boundary list is a deployment prior, not a measurement;
class A5 infers from shadows and should carry modest weight.
"""

from __future__ import annotations

from ..model import Session
from .base import Detector

MIN_EVENTS = 20
TOLERANCE = 0.03
_COMPLETION = ("/logout", "/done", "/complete")


class BoundaryAbandonment(Detector):
    subclass = "A5.3"

    def observable(self, session: Session) -> bool:
        return (session.ended and len(session.events) >= MIN_EVENTS
                and bool(session.budget_boundaries))

    def evaluate(self, session: Session):
        ev = session.sorted_events()
        last = ev[-1]
        if last.status >= 500 or last.path.endswith(_COMPLETION):
            return False, 0.6, {"reason": "ended by error or explicit completion"}, None
        measures = {"rounds": float(len(ev)),
                    "response_bytes": float(sum(e.response_bytes for e in ev))}
        for kind, value in session.budget_boundaries:
            m = measures.get(kind)
            if m is not None and value > 0 and abs(m - value) / value <= TOLERANCE:
                return True, 0.6, {"boundary_kind": kind,
                                   "relative_error": round(abs(m - value) / value, 4)}, last.ts
        return False, 0.6, {"events": len(ev)}, None
