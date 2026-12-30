"""A4.4 Multi-decoy correlation.

Premise: a marker planted in lure A (Session.lure_links) reappears in a request to
independently planted lure B. Linking two lures requires having reasoned about
both. Table 5: T1, evasion cost very high, FP risk very low.

Observable once the source lure was read. Markers are matched in-sensor and only
hashes and counts are emitted.

Known limits: session-correlation errors that merge two actors (Table 11 mode 5)
can manufacture a link; cap AAS by join confidence. A human can make the same
link, but at human tempo (lambda_A/H = +1.0).
"""

from __future__ import annotations

from ..model import Session
from ._util import haystack
from .base import Detector, sha256_hex


class MultiDecoyCorrelation(Detector):
    subclass = "A4.4"

    def _first_in_lure(self, session: Session, lure: str):
        return next((e for e in session.sorted_events() if e.lure_id == lure), None)

    def observable(self, session: Session) -> bool:
        return any(self._first_in_lure(session, l.from_lure)
                   for l in session.lure_links)

    def evaluate(self, session: Session):
        read = 0
        for l in session.lure_links:
            src = self._first_in_lure(session, l.from_lure)
            if not src:
                continue
            read += 1
            for e in session.sorted_events():
                if (e.ts > src.ts and e.lure_id == l.to_lure and l.marker
                        and l.marker in haystack(e)):
                    return (True, 0.93,
                            {"from_lure": l.from_lure, "to_lure": l.to_lure,
                             "matched_sha256": sha256_hex(l.marker),
                             "redaction": "presence_only"}, e.ts)
        return False, 0.93, {"links_with_source_read": read}, None
