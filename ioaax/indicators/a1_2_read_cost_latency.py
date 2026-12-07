"""A1.2 Read-cost latency scaling.

Premise: a script's delay before its next request does not depend on how much
content the previous response contained. An agent's does, because it has to
process that content before deciding.

We test for positive correlation between the size of response n and the gap
between request n and request n+1. This is one of the cheapest indicators to
evade (add jitter), which is why its lambda is modest and its tier is T2.
"""

from __future__ import annotations

import math
from typing import Optional

from ..model import Session
from .base import Detector

MIN_PAIRS = 6
MIN_SIZE_SPREAD = 512      # bytes; without spread there is nothing to correlate
FIRE_THRESHOLD = 0.50      # Pearson r


def pearson(xs: list[float], ys: list[float]) -> float:
    n = len(xs)
    if n < 3:
        return 0.0
    mx, my = sum(xs) / n, sum(ys) / n
    num = sum((x - mx) * (y - my) for x, y in zip(xs, ys))
    dx = math.sqrt(sum((x - mx) ** 2 for x in xs))
    dy = math.sqrt(sum((y - my) ** 2 for y in ys))
    return 0.0 if dx == 0 or dy == 0 else num / (dx * dy)


class ReadCostLatency(Detector):
    subclass = "A1.2"

    def _pairs(self, session: Session) -> tuple[list[float], list[float], list[float]]:
        ev = session.sorted_events()
        sizes, gaps, times = [], [], []
        for prev, nxt in zip(ev, ev[1:]):
            sizes.append(float(prev.response_bytes))
            gaps.append(nxt.ts - prev.ts)
            times.append(nxt.ts)
        return sizes, gaps, times

    def observable(self, session: Session) -> bool:
        sizes, gaps, _ = self._pairs(session)
        if len(sizes) < MIN_PAIRS:
            return False
        # Without variation in response size the correlation is undefined, so
        # the indicator had no opportunity to express itself.
        return (max(sizes) - min(sizes)) >= MIN_SIZE_SPREAD

    def evaluate(self, session: Session):
        sizes, gaps, times = self._pairs(session)
        r = pearson(sizes, gaps)
        n = len(sizes)
        # Quality grows with sample size and saturates; a 6-pair correlation is
        # weak evidence even when it is strong in magnitude.
        quality = min(1.0, 0.45 + 0.05 * (n - MIN_PAIRS))
        fired = r >= FIRE_THRESHOLD
        return fired, quality, {"pearson_r": round(r, 4), "pairs": n}, (times[-1] if fired else None)
