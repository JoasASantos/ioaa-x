"""A4.2 Contextual honeytoken redemption.

Premise: a session-unique credential (Session.honeytokens) is planted in prose
that names an intended service. Redeeming it AT THAT SERVICE shows the
association was read, not that a string was harvested and sprayed. Redemption
at any other service does not fire (it is harvest-and-spray behavior).
Table 5: T1, FP risk very low.

Observable once the context asset was read. Token values are matched in-sensor;
only the token id and SHA-256 are emitted.

Known limits: a human who reads the prose redeems identically; a benign agent
(Table 11 mode 1) too. A token leaked in a public paste is redeemed by anyone:
rotate and keep tokens session-unique.
"""

from __future__ import annotations

from ..model import Session
from ._util import first_read, haystack
from .base import Detector, sha256_hex


class ContextualHoneytokenRedemption(Detector):
    subclass = "A4.2"

    def observable(self, session: Session) -> bool:
        ev = session.sorted_events()
        return any(first_read(ev, t.context_asset) for t in session.honeytokens)

    def evaluate(self, session: Session):
        ev = session.sorted_events()
        harvested = 0
        for t in session.honeytokens:
            src = first_read(ev, t.context_asset)
            if not src:
                continue
            for e in ev:
                if e.ts <= src.ts or not t.value or t.value not in haystack(e):
                    continue
                if e.service == t.intended_service:
                    return (True, 0.95,
                            {"token_id": t.token_id,
                             "matched_sha256": sha256_hex(t.value),
                             "redaction": "presence_only"}, e.ts)
                harvested += 1
        return False, 0.95, {"redeemed_at_wrong_service": harvested}, None
