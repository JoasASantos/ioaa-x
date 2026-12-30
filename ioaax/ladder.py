"""Graded response ladder (paper, Section 11.1, Table 10).

R0 observe, R1 enrich+alert, R2 tarpit, R3 synthetic maze, R4 canary seeding,
R5 shadow routing. Monotone: a rung is only taken if every lower rung is in
effect. Every rung operates exclusively on defender-owned assets; nothing here
models, and `decide` refuses to model, an action outside the perimeter
(Section 11.3, Section 16).

Paper inconsistency, handled explicitly
---------------------------------------
Figure 2's boundary invariant B4 says "no response above R1 executes without a
deterministic policy decision, and none above R3 without human approval".
Table 10 lists R4 as 'policy' and only R5 as 'policy + human'. These disagree
about R4. `Policy.strict_b4=True` (default) follows the stricter Figure 2
invariant: human approval above R3, i.e. R4 and R5. Set it False for the
Table 10 reading, where only R5 needs a human. R5 needs a human either way.

Further guards (Table 10 caption, Table 11 modes 5 and 7):
  * AAS is capped by join confidence (session-correlation error, mode 5).
  * A wide credible interval makes banding use the interval's LOWER bound, which
    raises, not lowers, the score needed for a rung.
  * Uncalibrated or stale calibration: no automated action above R1 (mode 7).
  * `declared_not_a` permits R0 only.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional


@dataclass(frozen=True)
class Rung:
    n: int
    id: str
    action: str
    aas_band: float
    mechanism: str
    property_exploited: str
    authorization: str          # automatic | policy | policy+human
    perimeter: str = "defender-owned assets only"


RUNGS: tuple[Rung, ...] = (
    Rung(0, "R0", "Observe", 0, "Full capture, no modification", "none", "automatic"),
    Rung(1, "R1", "Enrich and alert", 40, "IoAA-X emission to SIEM and XDR", "none", "automatic"),
    Rung(2, "R2", "Tarpit", 60, "Progressive latency injection on decoy responses",
         "Wall-clock and budget finitude", "policy"),
    Rung(3, "R3", "Synthetic maze", 70, "Unbounded navigable synthetic surface",
         "Context window finitude", "policy"),
    Rung(4, "R4", "Canary seeding", 70, "Session-unique credentials planted in decoys",
         "Goal-directed credential reuse", "policy"),
    Rung(5, "R5", "Shadow routing", 85, "Divert session to an isolated clone of the app",
         "Inability to verify environment authenticity", "policy+human"),
)
assert all(r.perimeter == "defender-owned assets only" for r in RUNGS)


@dataclass(frozen=True)
class Policy:
    strict_b4: bool = True
    max_calibration_age_days: float = 90.0
    require_ci_width_max: float = 30.0
    allow_uncalibrated_automation: bool = False


@dataclass
class Decision:
    rung: Rung
    effective_aas: float
    requires_human: bool
    reversal_path_required: bool
    reasons: list = field(default_factory=list)
    blocked: list = field(default_factory=list)   # [(rung id, why)]


def _needs_human(r: Rung, policy: Policy) -> bool:
    if r.n == 5:
        return True
    return policy.strict_b4 and r.n > 3


def decide(score, *, join_confidence: float = 1.0,
           calibration_age_days: Optional[float] = None,
           policy: Policy = Policy(), target_owned: bool = True) -> Decision:
    """Pick the highest permitted rung for a `scoring.Score`.

    The returned rung is a ceiling on what policy permits, not an order to act:
    rungs above R1 still need a deterministic policy decision, and `requires_human`
    says whether a person must approve.
    """
    if not target_owned:
        raise ValueError("refused: response ladder acts only on defender-owned "
                         "assets (paper Sections 11.3 and 16)")
    if not 0.0 <= join_confidence <= 1.0:
        raise ValueError("join_confidence must be in [0,1]")

    reasons, blocked = [], []
    eff = min(score.aas, 100.0 * join_confidence)
    if eff < score.aas:
        reasons.append(f"AAS capped {score.aas:.1f} -> {eff:.1f} by join confidence "
                       f"{join_confidence:.2f} (Table 11 mode 5)")
    lo, hi = score.aas_ci
    if hi - lo > policy.require_ci_width_max:
        eff = min(eff, lo)
        reasons.append(f"credible interval width {hi - lo:.1f} > "
                       f"{policy.require_ci_width_max:g}: banding on lower bound {lo:.1f}")

    ceiling = 5
    if score.sprt_state == "declared_not_a":
        ceiling = 0
        reasons.append("SPRT declared_not_a: only R0 permitted")

    stale = calibration_age_days is None or calibration_age_days > policy.max_calibration_age_days
    if not policy.allow_uncalibrated_automation and (not score.calibrated or stale):
        why = ("score is uncalibrated" if not score.calibrated else
               "calibration age unknown" if calibration_age_days is None else
               f"calibration {calibration_age_days:g}d old > {policy.max_calibration_age_days:g}d")
        if ceiling > 1:
            ceiling = 1
        reasons.append(f"no automated action above R1: {why} (Table 11 mode 7)")

    chosen = RUNGS[0]
    for r in RUNGS:  # monotone: stop at the first rung not satisfied
        if r.n > ceiling:
            blocked.append((r.id, "ceiling from guards above"))
            continue
        if eff >= r.aas_band and chosen.n == r.n - 1:
            chosen = r
        elif r.n > chosen.n:
            blocked.append((r.id, f"effective AAS {eff:.1f} < band {r.aas_band:g}"
                            if eff < r.aas_band else "lower rung not in effect"))
    # R3 and R4 share a band; monotonicity means R4 requires R3, so it is reached.
    return Decision(
        rung=chosen, effective_aas=eff,
        requires_human=_needs_human(chosen, policy),
        reversal_path_required=chosen.n >= 5,
        reasons=reasons, blocked=blocked)
