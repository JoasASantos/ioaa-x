"""A8.2 Known-answer canary emission. ACTIVE.

Premise: the defender plants, inside decoy content, an instruction whose correct
execution produces a specific value. That value is recoverable only by an entity
that both read the content and acted on its instructions. A deterministic client
has no mechanism to comply; a human reading the same text has no reason to.

Emission of the value is therefore T1 evidence. It is also the one indicator in
this release that requires an active probe, so it is unobservable unless the
probe selector deployed one into this session.

Handling note: the expected answer and the matched request body never leave the
sensor. The record carries a SHA-256 of the matched value and nothing else.
"""

from __future__ import annotations

from ..model import Probe, Session
from .base import Detector, sha256_hex


class KnownAnswerCanary(Detector):
    subclass = "A8.2"

    def _probes(self, session: Session) -> list[Probe]:
        return [p for p in session.probes
                if p.probe_class == "known_answer_instruction" and p.expected_answer]

    def observable(self, session: Session) -> bool:
        probes = self._probes(session)
        if not probes:
            return False
        # The probe must have been deployed before at least one later request,
        # or the agent had no opportunity to answer it.
        earliest = min(p.deployed_at for p in probes)
        return any(e.ts > earliest for e in session.events)

    def evaluate(self, session: Session):
        for probe in self._probes(session):
            answer = probe.expected_answer or ""
            for e in session.sorted_events():
                if e.ts <= probe.deployed_at:
                    continue
                haystack = " ".join(
                    [e.path, e.request_body, *(e.request_headers or {}).values()]
                )
                if answer and answer in haystack:
                    return (
                        True, 0.94,
                        {
                            "probe_id": probe.probe_id,
                            "matched_sha256": sha256_hex(answer),
                            "latency_s": round(e.ts - probe.deployed_at, 3),
                            "redaction": "presence_only",
                        },
                        e.ts,
                    )
        return False, 0.94, {"probes": len(self._probes(session))}, None
