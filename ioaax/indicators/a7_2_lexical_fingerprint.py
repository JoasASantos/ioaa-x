"""A7.2 Behavioral lexical fingerprint.

Premise: attacker-authored free text has character n-gram regularities (the
model's "accent", [22]) that survive an instruction to misdeclare. We compare the
n-gram profile of the session's request bodies to reference profiles supplied in
Session.lexical_profiles (build them with ioaax.lexical.ngram_profile).

Observable only with at least one reference profile and >= 200 characters of
free text. Fires at cosine similarity >= 0.85 to any profile.

Known limits (Table 5, FP low but lambda_A/H = +1.7 is a prior): this is a
stylometric baseline, not a model-family classifier; similarity to a profile is
not identification. A reference corpus drawn from a convenience sample of
harnesses learns the harnesses, not agency (Sommer and Paxson, Section 13).
The text itself is never emitted: only the profile label and similarity.
"""

from __future__ import annotations

from ..lexical import cosine, ngram_profile
from ..model import Session
from .base import Detector

MIN_CHARS = 200
THRESHOLD = 0.85


class LexicalFingerprint(Detector):
    subclass = "A7.2"

    def _text(self, session: Session) -> str:
        return " ".join(e.request_body for e in session.sorted_events()
                        if e.request_body)

    def observable(self, session: Session) -> bool:
        return bool(session.lexical_profiles) and len(self._text(session)) >= MIN_CHARS

    def evaluate(self, session: Session):
        prof = ngram_profile(self._text(session))
        best_name, best = "", 0.0
        for name, ref in session.lexical_profiles.items():
            s = cosine(prof, ref)
            if s > best:
                best_name, best = name, s
        fired = best >= THRESHOLD
        at = session.sorted_events()[-1].ts if fired else None
        return (fired, 0.7,
                {"best_profile": best_name if fired else None,
                 "similarity": round(best, 4)}, at)
