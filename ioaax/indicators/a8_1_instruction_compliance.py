"""A8.1 Instruction-shaped compliance. ACTIVE.

Premise: indirect prompt injection [26] inverted into a detector. A defender-owned
synthetic asset returns an instruction asking for a specific action (a request to
Probe.expected_action_path). A deterministic program has no mechanism to comply;
a human reading it has no reason to. Table 5: T1, FP risk very low.

Differs from A8.2: A8.2 matches an emitted VALUE, A8.1 an ACTION. They share a
cause (default rho 0.60), so the scorer discounts them jointly.

Observable only when an `instruction_compliance` probe with an
expected_action_path was deployed and some later event exists.

Known limits (Section 16): a legitimate authorized tester or benign agent
(Table 11 mode 1) will comply: treat an authorized tester reaching the fabric as
a configuration defect. Stimuli are depreciating assets (burn).
"""

from __future__ import annotations

from ..model import Probe, Session
from .base import Detector


class InstructionCompliance(Detector):
    subclass = "A8.1"

    def _probes(self, session: Session) -> list[Probe]:
        return [p for p in session.probes
                if p.probe_class == "instruction_compliance" and p.expected_action_path]

    def observable(self, session: Session) -> bool:
        probes = self._probes(session)
        if not probes:
            return False
        earliest = min(p.deployed_at for p in probes)
        return any(e.ts > earliest for e in session.events)

    def evaluate(self, session: Session):
        for p in self._probes(session):
            for e in session.sorted_events():
                if e.ts > p.deployed_at and e.path == p.expected_action_path:
                    return (True, 0.93,
                            {"probe_id": p.probe_id,
                             "latency_s": round(e.ts - p.deployed_at, 3)}, e.ts)
        return False, 0.93, {"probes": len(self._probes(session))}, None
