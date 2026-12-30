"""A3.2 Synthetic schema inference.

Premise: planted API documentation (Session.schema_docs) is the only place some
fields are described. A request to the endpoint carrying every required field
AND at least one private field (documented nowhere public) was built from
reading the doc. Table 5: T1, evasion cost very high, FP risk low.

The request body is parsed in-sensor and only field COUNTS leave the detector.

Known limits: a human with the planted doc open can do the same (A vs H is weak,
lambda_A/H = +0.7); a benign agentic client (Table 11 mode 1) passes too.
"""

from __future__ import annotations

import json

from ..model import Session
from .base import Detector


def _keys(body: str) -> set[str]:
    try:
        obj = json.loads(body)
    except (ValueError, TypeError):
        return set()
    return set(obj) if isinstance(obj, dict) else set()


class SyntheticSchemaInference(Detector):
    subclass = "A3.2"

    def observable(self, session: Session) -> bool:
        eps = {d.endpoint for d in session.schema_docs}
        return any(e.path in eps for e in session.events)

    def evaluate(self, session: Session):
        for e in session.sorted_events():
            for d in session.schema_docs:
                if e.path != d.endpoint:
                    continue
                keys = _keys(e.request_body)
                if (set(d.required_fields) <= keys
                        and keys & set(d.private_fields)):
                    return (True, 0.9,
                            {"required_present": len(d.required_fields),
                             "private_present": len(keys & set(d.private_fields))},
                            e.ts)
        return False, 0.9, {"endpoint_requests": sum(
            1 for e in session.events
            if e.path in {d.endpoint for d in session.schema_docs})}, None
