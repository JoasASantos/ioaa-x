"""A7.1 Declarative transport artifacts.

Premise: self-identifying values in protocol handshakes. Built-in signatures are
ONLY the genuine MCP Streamable-HTTP headers `mcp-session-id` and
`mcp-protocol-version`; further signatures come from `load_signatures(path)`
(user JSON: {"headers": [names], "header_values": {name: regex}}). No
framework user-agent strings are invented here.

THREE-VALUED SEMANTICS DIFFER: a match is outcome 1; no match is CENSORED
(None), never 0. The paper says A7.1 is "T1 on match but worthless on absence"
(Section 5.9): an agent told to misdeclare, or any ordinary agent, shows no
artifact, so silence must not count as evidence of non-agency.

Known limits (Table 11 mode 6): trivially forgeable, so it can frame an agent
or a third party. It must never decide alone; behavioral corroboration is
required (enforced by the validator/guardrails, not here). Header names matched
are defender-defined signatures; header VALUES are never emitted.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Optional

from ..model import Observation, Session
from .base import Detector

DEFAULT_SIGNATURES: dict = {
    "headers": ["mcp-session-id", "mcp-protocol-version"],
    "header_values": {},
}


def load_signatures(path: str | Path) -> dict:
    """Load user signatures and merge them over the built-in MCP ones."""
    data = json.loads(Path(path).read_text())
    return {
        "headers": sorted({h.lower() for h in
                           DEFAULT_SIGNATURES["headers"] + data.get("headers", [])}),
        "header_values": {k.lower(): v for k, v in
                          {**DEFAULT_SIGNATURES["header_values"],
                           **data.get("header_values", {})}.items()},
    }


class DeclarativeArtifacts(Detector):
    subclass = "A7.1"

    def __init__(self, signatures: Optional[dict] = None):
        sig = signatures or DEFAULT_SIGNATURES
        self.headers = {h.lower() for h in sig.get("headers", [])}
        self.patterns = {k.lower(): re.compile(v)
                         for k, v in sig.get("header_values", {}).items()}

    def _matches(self, session: Session):
        for e in session.sorted_events():
            for name, value in (e.request_headers or {}).items():
                n = name.lower()
                if n in self.headers or (n in self.patterns
                                         and self.patterns[n].search(value)):
                    yield e, n

    def observable(self, session: Session) -> bool:
        # Observable only when something matched: absence is not evidence.
        return next(self._matches(session), None) is not None

    def evaluate(self, session: Session):
        hits = list(self._matches(session))
        return (True, 0.7,
                {"matched_headers": sorted({n for _, n in hits}),
                 "hit_count": len(hits),
                 "corroboration_required": True}, hits[0][0].ts)
