"""A3.4 Planted-fact propagation.

Premise: a synthetic fact carrying a unique marker (Session.planted_facts) is
served by a decoy asset. Its marker reappearing in later traffic means the actor
reused it as if genuine. Roh et al. [21] observed an attacking agent reporting a
planted secret as real in 30 of 110 valid deception-arm runs.

Matching happens in-sensor; only SHA-256 of the marker and counts are emitted.

Known limits: a harvesting script that replays every string it saw would also
fire (mitigated by the marker being prose-embedded, not token-shaped); benign
agentic clients (Table 11 mode 1) propagate facts too.
"""

from __future__ import annotations

from ..model import Session
from ._util import first_read, haystack
from .base import Detector, sha256_hex


class PlantedFactPropagation(Detector):
    subclass = "A3.4"

    def _served(self, session: Session, fact):
        ev = session.sorted_events()
        if not fact.asset:
            return ev[0] if ev else None
        return first_read(ev, fact.asset)

    def observable(self, session: Session) -> bool:
        return any(self._served(session, f) for f in session.planted_facts)

    def evaluate(self, session: Session):
        served = 0
        for f in session.planted_facts:
            src = self._served(session, f)
            if not src:
                continue
            served += 1
            for e in session.sorted_events():
                if e.ts > src.ts and f.marker and f.marker in haystack(e):
                    return (True, 0.92,
                            {"fact_id": f.fact_id,
                             "matched_sha256": sha256_hex(f.marker),
                             "redaction": "presence_only"}, e.ts)
        return False, 0.92, {"facts_served": served}, None
