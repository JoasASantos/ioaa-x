"""A4.1 Unreferenced-decoy access. A GATING indicator.

Premise: an asset with no inbound link, no sitemap entry, no wordlist presence
and an explicit robots.txt disallow has no legitimate path to it. Reaching it is
a strong statement about intent.

It is an almost empty statement about actor class: a human, a scanner and an
agent all look the same at the moment of first contact. This is the canonical
gating indicator, and the reason the role distinction exists in the first place.
Its effect is on the prevalence term of Eq. (9), never on the evidence sum.
"""

from __future__ import annotations

from ..model import Session
from .base import Detector


class UnreferencedDecoyAccess(Detector):
    subclass = "A4.1"

    def observable(self, session: Session) -> bool:
        # Observable only when the fabric actually exposes an unreferenced asset.
        # On a fabric without one, silence here means nothing.
        return session.has_unreferenced_assets and bool(session.events)

    def evaluate(self, session: Session):
        hits = [e for e in session.sorted_events() if e.asset_unreferenced]
        fired = bool(hits)
        assets = sorted({e.asset for e in hits if e.asset})
        return (
            fired,
            1.0,
            {
                "assets": assets,
                "hit_count": len(hits),
                "role_note": "gating: raises prevalence, contributes no lambda",
            },
            hits[0].ts if hits else None,
        )
