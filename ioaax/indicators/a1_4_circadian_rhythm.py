"""A1.4 Circadian absence with intra-session rhythm.

Premise: activity spread across all 24 hours of the day excludes a human
operator (H); non-uniform rhythm inside the session is atypical of a plain
script (S). Table 5: T3, evasion cost very low, FP risk high.

Observable only for long sessions (>= 24 h span, >= 50 events); on shorter
sessions the circadian question cannot be asked and the outcome is censored.

Known limits (Table 11 modes 3, 4): follow-the-sun human teams and scripts
with randomised scheduling both look like this; distributed or proxied
actors merged by a session-correlation error (mode 5) fake it trivially.
"""

from __future__ import annotations

import math

from ..model import Session
from .base import Detector

MIN_SPAN_S = 86_400
MIN_EVENTS = 50
MIN_HOURS = 20
CV_THRESHOLD = 0.5


class CircadianRhythm(Detector):
    subclass = "A1.4"

    def observable(self, session: Session) -> bool:
        ev = session.sorted_events()
        return (len(ev) >= MIN_EVENTS
                and ev[-1].ts - ev[0].ts >= MIN_SPAN_S)

    def evaluate(self, session: Session):
        ev = session.sorted_events()
        hours = {int(e.ts // 3600) % 24 for e in ev}
        gaps = [b.ts - a.ts for a, b in zip(ev, ev[1:])]
        mean = sum(gaps) / len(gaps)
        sd = math.sqrt(sum((g - mean) ** 2 for g in gaps) / len(gaps))
        cv = sd / mean if mean > 0 else 0.0
        fired = len(hours) >= MIN_HOURS and cv > CV_THRESHOLD
        return (fired, 0.6,
                {"distinct_utc_hours": len(hours), "gap_cv": round(cv, 3)},
                ev[-1].ts if fired else None)
