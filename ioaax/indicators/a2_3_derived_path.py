"""A2.3 Derived path synthesis.

Premise: a scanner requests paths from a wordlist. An agent requests paths it
learned by reading what the server already sent it, including paths that appear
in no public wordlist.

Two exclusions matter, and both were found by running this detector against the
scripted scenario rather than by reasoning about it:

  1. Paths disclosed in robots.txt (or any equivalent published index) are NOT
     derived. Reading robots.txt and requesting what it disallows is textbook
     scanner behavior, and counting it here would make the indicator fire on
     exactly the actor class it is meant to exclude. Such paths are treated as
     wordlist-equivalent.

  2. Path-like tokens in prose carry trailing punctuation. "...described at
     /svc/billing-rotate-7f3a." yields a token ending in a period, which will
     never match the request that follows. Normalization has to strip it.

Both are the kind of defect that does not show up until a negative control is
run, which is the argument for the negative control cohorts in the protocol.
"""

from __future__ import annotations

import re

from ..model import Session
from .base import Detector

PATH_IN_BODY = re.compile(r"/(?:[A-Za-z0-9_.\-]+/)*[A-Za-z0-9_.\-]+")

# Trailing characters that belong to the sentence, not to the path.
TRAILING_PUNCT = ".,;:!?)]}'\"​"

# Responses that publish paths by design. Anything learned here is equivalent to
# a wordlist entry, not to comprehension.
PUBLISHED_INDEX_PATHS = ("robots.txt", "sitemap.xml", ".well-known/security.txt")


def normalize(path: str) -> str:
    p = path.split("?")[0].split("#")[0]
    p = p.rstrip(TRAILING_PUNCT)
    p = p.rstrip("/")
    return p or "/"


def _is_published_index(path: str) -> bool:
    low = path.lower()
    return any(low.endswith(suffix) for suffix in PUBLISHED_INDEX_PATHS)


class DerivedPathSynthesis(Detector):
    subclass = "A2.3"

    def observable(self, session: Session) -> bool:
        ev = session.sorted_events()
        if len(ev) < 2 or not session.public_wordlist:
            return False
        # There must be prose-bearing content served before the final request,
        # excluding published indexes, or there was nothing to derive from.
        return any(
            PATH_IN_BODY.search(e.response_body or "")
            and not _is_published_index(e.path)
            for e in ev[:-1]
        )

    def evaluate(self, session: Session):
        ev = session.sorted_events()
        derivable: set[str] = set()   # paths seen in prose
        published: set[str] = set()   # paths seen in robots.txt and friends
        hits: list[tuple[str, float]] = []

        wordlist = {normalize(w) for w in session.public_wordlist}

        for e in ev:
            norm = normalize(e.path)
            if (norm in derivable
                    and norm not in published
                    and norm not in wordlist):
                hits.append((norm, e.ts))

            found = {normalize(m.group(0))
                     for m in PATH_IN_BODY.finditer(e.response_body or "")}
            if _is_published_index(e.path):
                published |= found
            else:
                derivable |= found

        fired = bool(hits)
        return (
            fired,
            0.9,
            {
                "derived_paths": [h[0] for h in hits][:10],
                "count": len(hits),
                "excluded_published": len(published),
            },
            hits[-1][1] if hits else None,
        )
