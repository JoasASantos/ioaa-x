"""Default indicator catalog.

The firing probabilities below are DERIVED from the log likelihood ratios in
Table IX of the paper, so that the two cannot drift apart. They are elicited
design priors, published so they can be falsified. Every entry carries
uncalibrated=True, and the scorer refuses to call its output a probability
while that is so.

Deriving p_s and p_h from (p_a, lambda) rather than listing all three
independently is deliberate: it makes an incoherent triple unrepresentable.
"""

from __future__ import annotations

import math

from .model import IndicatorSpec, Role, Tier


def _from_lambdas(
    subclass: str, name: str, cls: str, role: Role, tier: Tier,
    p_a: float, lam_as: float, lam_ah: float,
    attack: tuple[str, ...] = (),
) -> IndicatorSpec:
    """Build a spec from the d=1 branch log likelihood ratios of Table IX."""
    p_s = p_a / math.exp(lam_as)
    p_h = p_a / math.exp(lam_ah)
    return IndicatorSpec(
        subclass=subclass, name=name, cls=cls, role=role, tier=tier,
        p_a=p_a, p_s=p_s, p_h=p_h, uncalibrated=True,
        calibration_ref=None, attack_techniques=attack,
    )


# --- The four indicators implemented in this reference release -------------
# Chosen to span the design space: passive and active, gating and
# discriminating, cheap and expensive to evade.

A1_2 = _from_lambdas(
    "A1.2", "Read-cost latency scaling", "A1",
    Role.DISCRIMINATING, Tier.T2,
    p_a=0.55, lam_as=1.4, lam_ah=0.3,
    attack=("T1595",),
)

A2_3 = _from_lambdas(
    "A2.3", "Derived path synthesis", "A2",
    Role.DISCRIMINATING, Tier.T2,
    p_a=0.60, lam_as=2.2, lam_ah=0.9,
    attack=("T1595.003",),
)

# A4.1 is a GATE. For gating entries the triple is read differently:
# p_a and p_s are firing rates given an ADVERSARIAL session (they are close,
# because the gate does not discriminate actor class), and p_h carries the
# BENIGN firing rate used by prevalence_from_gates(). A gate must never be T1.
A4_1 = IndicatorSpec(
    subclass="A4.1", name="Unreferenced-decoy access", cls="A4",
    role=Role.GATING, tier=Tier.T2,
    p_a=0.85, p_s=0.80, p_h=0.002,
    uncalibrated=True, attack_techniques=("T1595",),
)

A8_2 = _from_lambdas(
    "A8.2", "Known-answer canary emission", "A8",
    Role.DISCRIMINATING, Tier.T1,
    p_a=0.45, lam_as=3.8, lam_ah=2.6,
    attack=("T1190",),
)

CATALOG: dict[str, IndicatorSpec] = {
    s.subclass: s for s in (A1_2, A2_3, A4_1, A8_2)
}


def get(subclass: str) -> IndicatorSpec:
    try:
        return CATALOG[subclass]
    except KeyError:
        raise KeyError(
            f"{subclass} is in the taxonomy but not implemented in this "
            f"reference release. Implemented: {sorted(CATALOG)}"
        ) from None
