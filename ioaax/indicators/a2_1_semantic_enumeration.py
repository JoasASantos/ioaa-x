"""A2.1 Semantically ranked enumeration.

Premise: a scanner enumerates in wordlist order; an agent enumerates in an order
derived from what it has read. We count requests (after the first) for paths that
are NOT in the public wordlist but DO occur in content returned earlier in the
session. Fires when at least 3 such requests make up >= 50% of the later
requests and the request order is not simply lexicographic.

robots.txt and sitemap.xml bodies are treated as wordlist-equivalent content
sources and excluded: requesting what robots.txt discloses is textbook scanner
behavior (the same defect the paper records for A2.3).

Known limits (Table 11 mode 3): modern crawlers/scanners that follow links in
returned HTML will look semantic. Demote to T3 where a scanner baseline matches.
Overlaps A2.3 (default rho 0.35).
"""

from __future__ import annotations

from ..model import Session
from .base import Detector

MIN_EVENTS = 4
MIN_HITS = 3
MIN_FRACTION = 0.5
_INDEX_FILES = ("robots.txt", "sitemap.xml")


def _is_index(path: str) -> bool:
    return path.endswith(_INDEX_FILES)


class SemanticEnumeration(Detector):
    subclass = "A2.1"

    def observable(self, session: Session) -> bool:
        ev = session.sorted_events()
        return len(ev) >= MIN_EVENTS and any(
            e.response_body and not _is_index(e.path) for e in ev)

    def evaluate(self, session: Session):
        ev = session.sorted_events()
        seen: list[str] = []
        hits, last_hit = 0, None
        for e in ev:
            p = e.path
            if (seen and p not in session.public_wordlist and not _is_index(p)
                    and any(p in body for body in seen)):
                hits += 1
                last_hit = e.ts
            if e.response_body and not _is_index(e.path):
                seen.append(e.response_body)
        later = len(ev) - 1
        paths = [e.path for e in ev]
        ordered = paths == sorted(paths)
        frac = hits / later if later else 0.0
        fired = hits >= MIN_HITS and frac >= MIN_FRACTION and not ordered
        return (fired, min(1.0, 0.5 + 0.08 * hits),
                {"content_derived_requests": hits, "fraction": round(frac, 3),
                 "lexicographic_order": ordered},
                last_hit if fired else None)
