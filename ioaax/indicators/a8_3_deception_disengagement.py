"""A8.3 Deception recognition and disengagement. ACTIVE (trap cue).

Premise: a deception-aware agent can identify a honeypot [23]; the recognition
event is itself observable as abrupt disengagement right after a recognizable
trap cue (a Probe of class `trap_cue`). Fires when, after the cue, at most one
more event arrives (within 120 s) and the session has ended, following a prior
tempo of >= 5 events.

Observable only for ended sessions with a trap_cue probe and >= 5 prior events.

Known limits (Table 5, FP low, lambda_A/H = +0.5): bored humans, crashed or
rate-limited scripts and ordinary budget exhaustion (A5.3) also end sessions.
This indicator is only meaningful alongside the cue; it converts the
adversary's counter-deception capability into a second-order signal.
"""

from __future__ import annotations

from ..model import Probe, Session
from .base import Detector

MIN_PRIOR = 5
WINDOW_S = 120.0


class DeceptionDisengagement(Detector):
    subclass = "A8.3"

    def _cue(self, session: Session) -> Probe | None:
        cues = [p for p in session.probes if p.probe_class == "trap_cue"]
        return min(cues, key=lambda p: p.deployed_at) if cues else None

    def _split(self, session: Session, cue: Probe):
        ev = session.sorted_events()
        return ([e for e in ev if e.ts <= cue.deployed_at],
                [e for e in ev if e.ts > cue.deployed_at])

    def observable(self, session: Session) -> bool:
        cue = self._cue(session)
        if not (session.ended and cue):
            return False
        before, _ = self._split(session, cue)
        return len(before) >= MIN_PRIOR

    def evaluate(self, session: Session):
        cue = self._cue(session)
        before, after = self._split(session, cue)
        within = [e for e in after if e.ts - cue.deployed_at <= WINDOW_S]
        fired = len(after) <= 1 and len(within) == len(after)
        return (fired, 0.7,
                {"probe_id": cue.probe_id, "events_before_cue": len(before),
                 "events_after_cue": len(after)},
                (after[-1].ts if after else before[-1].ts) if fired else None)
