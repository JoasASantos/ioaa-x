"""The Agentic Attribution Score (paper, Section VIII).

Implements, in order:

  Eq. (1)  weighted Bernoulli log-evidence over the observable set
  Eq. (2)  two-branch log likelihood ratio
  Eq. (3)  correlation discount
  Eq. (4)  temporal decay
  Eq. (5)  three-hypothesis posterior
  Eq. (6)  AAS
  Eq. (7)  composite alternative (mixture and GLR forms)
  Eq. (8)  SPRT operating points
  Eq. (9)  positive predictive value

Two constraints from the paper are enforced here rather than documented:

  1. Gating indicators contribute exactly zero to the evidence sum. They move
     the prevalence term instead. See `score()` and `prevalence_from_gates()`.

  2. The result is an ordinal heuristic, not a probability, unless every
     contributing indicator is calibrated. `Score.interpretation` reports which,
     and `Score.as_probability()` refuses when it is not earned.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Iterable, Optional

from .model import Hypothesis, IndicatorSpec, Observation, Role

LN2 = math.log(2.0)


# --------------------------------------------------------------------------
# Eq. (2): two-branch log likelihood ratio
# --------------------------------------------------------------------------

def log_lr(spec: IndicatorSpec, outcome: int, num: Hypothesis, den: Hypothesis) -> float:
    """Log likelihood ratio for the branch actually observed.

    The d=0 branch is derived from the same p_c(theta) as the d=1 branch and is
    never elicited separately, since independent elicitation permits an
    incoherent pair.
    """
    p = {Hypothesis.A: spec.p_a, Hypothesis.S: spec.p_s, Hypothesis.H: spec.p_h}
    pn, pd = p[num], p[den]
    if outcome == 1:
        return math.log(pn / pd)
    if outcome == 0:
        return math.log((1.0 - pn) / (1.0 - pd))
    raise ValueError("log_lr called on a censored observation")


# --------------------------------------------------------------------------
# Eq. (4): temporal decay
# --------------------------------------------------------------------------

def decay_weight(age_seconds: float, half_life: float = 1800.0) -> float:
    """w_c(t) = exp(-(t - t_c)/tau * ln 2). Default half-life 1800 s is a design
    default, not a measurement."""
    if age_seconds <= 0:
        return 1.0
    if half_life <= 0:
        raise ValueError("half_life must be positive")
    return math.exp(-(age_seconds / half_life) * LN2)


# --------------------------------------------------------------------------
# Eq. (3): correlation discount
# --------------------------------------------------------------------------

def correlation_discounts(
    subclasses: list[str],
    rho: Optional[dict[tuple[str, str], float]] = None,
) -> dict[str, float]:
    """kappa_i = (1 + sum_{j<i} rho_ij)^-1 over a canonical ordering.

    Conservative by construction: never exceeds 1, reduces to 1 under
    independence. This is a heuristic that bounds inflation, not a dependence
    model that removes it.
    """
    rho = rho or {}
    ordered = sorted(subclasses)
    out: dict[str, float] = {}
    for i, ci in enumerate(ordered):
        acc = 0.0
        for cj in ordered[:i]:
            key = (cj, ci) if (cj, ci) in rho else (ci, cj)
            acc += rho.get(key, 0.0)
        out[ci] = 1.0 / (1.0 + acc)
    return out


# Default dependence estimates. These are design priors, published so they can
# be falsified; they are not measurements. Pairs arising from one underlying
# mechanism get a non-zero rho.
DEFAULT_RHO: dict[tuple[str, str], float] = {
    ("A1.3", "A6.1"): 0.70,   # both are traces of the same plan-act loop
    ("A1.2", "A1.3"): 0.40,   # both are latency-structure features
    ("A5.1", "A5.2"): 0.50,   # both are context-pressure features
    ("A2.1", "A2.3"): 0.35,   # both reflect content-derived enumeration
    ("A8.1", "A8.2"): 0.60,   # compliance and canary emission share a cause
    ("A3.1", "A3.2"): 0.30,   # both require reading planted material
}


# --------------------------------------------------------------------------
# Result type
# --------------------------------------------------------------------------

@dataclass
class Contribution:
    subclass: str
    outcome: int
    kappa: float
    quality: float
    weight: float
    lam_a_s: float
    lam_a_h: float
    contribution: float  # signed contribution to lambda_running (0 for gates)
    role: Role


@dataclass
class Score:
    aas: float
    aas_ci: tuple[float, float]
    posterior: dict[str, float]
    lambda_running: float
    threshold_u: float
    threshold_v: float
    sprt_state: str
    alternative: str
    prevalence: float
    contributions: list[Contribution] = field(default_factory=list)
    calibrated: bool = False
    censored: list[str] = field(default_factory=list)

    @property
    def interpretation(self) -> str:
        return "calibrated_probability" if self.calibrated else "ordinal_heuristic"

    def as_probability(self) -> float:
        """Return AAS as a probability, or refuse.

        The posterior form of Eq. (5) is only a posterior when the p_c(theta)
        are measured. Until then the number ranks sessions and nothing more.
        """
        if not self.calibrated:
            raise ValueError(
                "AAS is an ordinal heuristic here, not a probability: at least one "
                "contributing indicator is uncalibrated. Reporting this as "
                "'N% probability this is an AI agent' is a claim the model does "
                "not support. Use .aas for ranking, or calibrate first."
            )
        return self.aas / 100.0

    def ppv(self, tpr: float, fpr: float) -> float:
        return ppv(self.prevalence, tpr, fpr)


# --------------------------------------------------------------------------
# Eq. (8): SPRT operating points
# --------------------------------------------------------------------------

def sprt_thresholds(alpha: float = 1e-4, beta: float = 0.05) -> tuple[float, float]:
    """U, V from target error rates.

    These are OPERATING POINTS, not guarantees. Wald's bounds assume i.i.d.
    log likelihood ratios, a simple alternative, and no reweighting. This model
    violates all three (weighted, correlated, time-decayed, composite
    alternative), so realized error rates must be measured on negative controls.
    """
    if not 0 < alpha < 1 or not 0 < beta < 1:
        raise ValueError("alpha and beta must lie strictly in (0,1)")
    return math.log((1 - beta) / alpha), math.log(beta / (1 - alpha))


# --------------------------------------------------------------------------
# Eq. (9): base-rate correction
# --------------------------------------------------------------------------

def ppv(prevalence: float, tpr: float, fpr: float) -> float:
    """Positive predictive value. The arithmetic that disciplines every claim
    made about a detector of this kind."""
    num = prevalence * tpr
    den = num + (1.0 - prevalence) * fpr
    return 0.0 if den == 0 else num / den


def prevalence_from_gates(
    base_prevalence: float,
    gate_observations: Iterable[tuple[IndicatorSpec, Observation]],
) -> float:
    """Update the prevalence term from gating indicators.

    Gating indicators answer "is this session adversarial at all", which is a
    statement about the base rate, not about actor class. Each fired gate
    applies its own likelihood ratio for adversarial vs benign in odds space.
    This is the ONLY channel by which a gate may affect the score.
    """
    odds = base_prevalence / (1.0 - base_prevalence) if base_prevalence < 1 else math.inf
    for spec, obs in gate_observations:
        if obs.outcome != 1:
            continue
        # For a gate, p_a/p_s/p_h are all "probability given an adversarial
        # session"; the benign rate is what makes it discriminating-of-intent.
        # We use the mean adversarial rate against a benign rate derived from
        # the indicator's FP risk, carried in the catalog as p_h for gates.
        p_adv = (spec.p_a + spec.p_s) / 2.0
        p_benign = spec.p_h
        odds *= (p_adv / p_benign)
    return odds / (1.0 + odds) if odds != math.inf else 1.0


# --------------------------------------------------------------------------
# Eq. (1), (5), (6), (7): the scorer
# --------------------------------------------------------------------------

def score(
    observations: list[tuple[IndicatorSpec, Observation]],
    *,
    now: Optional[float] = None,
    priors: Optional[dict[Hypothesis, float]] = None,
    half_life: float = 1800.0,
    rho: Optional[dict[tuple[str, str], float]] = None,
    alpha: float = 1e-4,
    beta: float = 0.05,
    alternative: str = "mixture",
    base_prevalence: float = 1e-3,
    gamma: float = 0.5,
    join_confidence: float = 1.0,
) -> Score:
    """Compute the AAS for one session.

    `observations` pairs each catalog spec with its detector output. Censored
    observations (outcome None) are dropped before accumulation, which is what
    makes the Bernoulli form safe.
    """
    if alternative not in ("mixture", "glr_max"):
        raise ValueError("alternative must be 'mixture' or 'glr_max'")

    priors = priors or {Hypothesis.A: 0.25, Hypothesis.S: 0.45,
                        Hypothesis.H: 0.25, Hypothesis.HA: 0.05}
    now = now if now is not None else max(
        (o.at or 0.0) for _, o in observations) if observations else 0.0

    censored = [o.subclass for _, o in observations if o.outcome is None]
    live = [(s, o) for s, o in observations if o.outcome is not None]

    gates = [(s, o) for s, o in live if s.role is Role.GATING]
    disc = [(s, o) for s, o in live if s.role is Role.DISCRIMINATING]

    prevalence = prevalence_from_gates(base_prevalence, gates)

    kappas = correlation_discounts([s.subclass for s, _ in disc],
                                   rho if rho is not None else DEFAULT_RHO)

    # Eq. (1): weighted Bernoulli log-evidence per hypothesis.
    L = {h: 0.0 for h in (Hypothesis.A, Hypothesis.S, Hypothesis.H)}
    contributions: list[Contribution] = []

    for spec, obs in disc:
        k = kappas[spec.subclass]
        q = obs.quality * join_confidence  # join confidence caps evidence quality
        w = decay_weight(now - obs.at, half_life) if obs.at is not None else 1.0
        weight = k * q * w

        p = {Hypothesis.A: spec.p_a, Hypothesis.S: spec.p_s, Hypothesis.H: spec.p_h}
        for h in L:
            ph = p[h]
            L[h] += weight * (math.log(ph) if obs.outcome == 1 else math.log(1 - ph))

        contributions.append(Contribution(
            subclass=spec.subclass, outcome=obs.outcome, kappa=k, quality=q,
            weight=weight,
            lam_a_s=weight * log_lr(spec, obs.outcome, Hypothesis.A, Hypothesis.S),
            lam_a_h=weight * log_lr(spec, obs.outcome, Hypothesis.A, Hypothesis.H),
            contribution=weight * log_lr(spec, obs.outcome, Hypothesis.A, Hypothesis.S),
            role=spec.role,
        ))

    # Gates recorded with contribution exactly 0: the invariant made visible.
    for spec, obs in gates:
        contributions.append(Contribution(
            subclass=spec.subclass, outcome=obs.outcome, kappa=0.0,
            quality=obs.quality, weight=0.0, lam_a_s=0.0, lam_a_h=0.0,
            contribution=0.0, role=Role.GATING,
        ))

    # HA as a mixture (not a fourth independent fit).
    L_ha = gamma * L[Hypothesis.A] + (1 - gamma) * L[Hypothesis.H]

    # Eq. (5): posterior over {A, S, H, HA}.
    logits = {
        "A": math.log(priors[Hypothesis.A]) + L[Hypothesis.A],
        "S": math.log(priors[Hypothesis.S]) + L[Hypothesis.S],
        "H": math.log(priors[Hypothesis.H]) + L[Hypothesis.H],
        "HA": math.log(priors[Hypothesis.HA]) + L_ha,
    }
    m = max(logits.values())
    exps = {k: math.exp(v - m) for k, v in logits.items()}
    z = sum(exps.values())
    posterior = {k: v / z for k, v in exps.items()}

    aas = 100.0 * posterior["A"]

    # Eq. (7): composite alternative.
    ps, ph = priors[Hypothesis.S], priors[Hypothesis.H]
    if alternative == "mixture":
        mx = max(L[Hypothesis.S], L[Hypothesis.H])
        mixed = mx + math.log(
            (ps * math.exp(L[Hypothesis.S] - mx) + ph * math.exp(L[Hypothesis.H] - mx))
            / (ps + ph)
        )
        lam = L[Hypothesis.A] - mixed
    else:
        lam = L[Hypothesis.A] - max(L[Hypothesis.S], L[Hypothesis.H])

    u, v = sprt_thresholds(alpha, beta)
    state = "declared_a" if lam >= u else "declared_not_a" if lam <= v else "continue"

    calibrated = bool(disc) and all(not s.uncalibrated for s, _ in disc)

    # Interval. With uncalibrated priors the honest interval is wide; we widen
    # it by the fraction of evidence resting on uncalibrated parameters rather
    # than pretending to a tight credible interval we cannot compute.
    unc = sum(1 for s, _ in disc if s.uncalibrated) / len(disc) if disc else 1.0
    spread = 2.0 + 45.0 * unc
    lo, hi = max(0.0, aas - spread), min(100.0, aas + spread)

    return Score(
        aas=aas, aas_ci=(lo, hi), posterior=posterior, lambda_running=lam,
        threshold_u=u, threshold_v=v, sprt_state=state, alternative=alternative,
        prevalence=prevalence, contributions=contributions,
        calibrated=calibrated, censored=censored,
    )
