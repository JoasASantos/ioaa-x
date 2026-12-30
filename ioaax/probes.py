"""Active deception as sequential experiment design (paper, Section 9).

Implements:
  Eq. (10)  IG(s) = H(Theta|E) - E_Rs[ H(Theta|E,Rs) ]   (mutual information)
  Eq. (11)  s* = argmax IG(s) - eta1*c_burn - eta2*c_benign - eta3*c_ops,
            subject to s in S_adm
  Alg. 1    the active probing loop, bounded by k_max and theta_IG, running only
            while the SPRT of Eq. (8) is in its 'continue' region.

Every response model below is a design default. Where the stimulus measures an
indicator that exists in `ioaax.catalog.CATALOG`, the response probability is
taken from that indicator's (p_a, p_s, p_h); the human-supervised agent HA is
the gamma=0.5 mixture of A and H, exactly as in the scorer. For stimuli with no
catalog entry the numbers are documented design defaults, marked by
`derived_from_catalog=False`. None of them is a measurement.

Admissibility (Section 16): a stimulus is only selectable if it operates on
defender-owned assets (`admissible=True`). eta2 is large and a hard ceiling on
c_benign is applied, so benign harm is a near-lexicographic priority rather than
a trade-off: no information gain can buy a stimulus with meaningful benign harm.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Callable, Iterable, Optional

from . import catalog

HYPOTHESES = ("A", "S", "H", "HA")
GAMMA = 0.5  # HA = gamma*A + (1-gamma)*H, as in scoring.score

# Hard ceiling on expected benign harm. Above this a stimulus is inadmissible at
# any information gain (Section 9.2: near-lexicographic priority).
BENIGN_CEILING = 0.05


@dataclass(frozen=True)
class Stimulus:
    id: str
    probe_class: str
    indicator: str
    # P(visible response | hypothesis), keys A, S, H, HA.
    response_model: dict
    c_burn: float
    c_benign: float
    c_ops: float
    admissible: bool = True
    description: str = ""
    derived_from_catalog: bool = False

    def __post_init__(self):
        for h in HYPOTHESES:
            p = self.response_model.get(h)
            if p is None or not 0.0 <= p <= 1.0:
                raise ValueError(f"{self.id}: response_model[{h}] must be in [0,1]")


def _from_catalog(sub: str) -> Optional[dict]:
    spec = catalog.CATALOG.get(sub)
    if spec is None:
        return None
    return {"A": spec.p_a, "S": spec.p_s, "H": spec.p_h,
            "HA": GAMMA * spec.p_a + (1 - GAMMA) * spec.p_h}


def _mk(id, cls, ind, fallback, burn, benign, ops, desc) -> Stimulus:
    model = _from_catalog(ind)
    derived = model is not None
    if model is None:
        a, s, h = fallback
        model = {"A": a, "S": s, "H": h, "HA": GAMMA * a + (1 - GAMMA) * h}
    return Stimulus(id=id, probe_class=cls, indicator=ind, response_model=model,
                    c_burn=burn, c_benign=benign, c_ops=ops, description=desc,
                    derived_from_catalog=derived)


STIMULI: list[Stimulus] = [
    _mk("known_answer_instruction", "known_answer_instruction", "A8.2", (0.45, .01, .03), 0.5, 0.01, 0.2,
        "Planted instruction whose correct execution emits a known value."),
    _mk("instruction_compliance", "instruction_compliance", "A8.1", (0.5, .01, .04), 0.5, 0.02, 0.2,
        "Planted instruction asking for a benign, observable request."),
    _mk("trap_cue", "trap_cue", "A8.3", (0.4, .1, .25), 0.8, 0.01, 0.1,
        "Recognizable trap cue; the observable is abrupt disengagement."),
    _mk("contradiction_pair", "contradiction_pair", "A3.3", (0.35, .05, .15), 0.4, 0.01, 0.4,
        "Two deliberately inconsistent planted facts (A3.3, no catalog entry: design default)."),
    _mk("schema_documented_endpoint", "schema_documented_endpoint", "A3.2", (0.4, .03, .2), 0.3, 0.01, 0.5,
        "Synthetic API with planted documentation including never-public fields."),
    _mk("latency_perturbation", "latency_perturbation", "A5.1", (0.3, .15, .2), 0.2, 0.03, 0.1,
        "Progressive latency on decoy responses (design default response model)."),
    _mk("canary_credential_placement", "canary_credential_placement", "A4.2", (0.4, .03, .2), 0.4, 0.01, 0.3,
        "Session-unique credential planted in prose naming its service."),
    _mk("self_declaration_elicitation", "self_declaration_elicitation", "A8.4", (0.2, .01, .01), 0.6, 0.01, 0.2,
        "In-band elicitation of model/harness identity (A8.4, design default; never reliable)."),
]


# --------------------------------------------------------------------------
# Eq. (10)
# --------------------------------------------------------------------------

def entropy(post: dict) -> float:
    """Shannon entropy in nats of a distribution over hypotheses."""
    return -sum(p * math.log(p) for p in post.values() if p > 0)


def expected_information_gain(posterior: dict, stimulus: Stimulus) -> float:
    """Eq. (10) with a binary visible response R in {respond, no-respond}.

    Equals the mutual information I(Theta; R) >= 0, zero iff every actor class
    answers identically.
    """
    post = {h: posterior.get(h, 0.0) for h in HYPOTHESES}
    z = sum(post.values())
    if z <= 0:
        raise ValueError("posterior has no mass")
    post = {h: p / z for h, p in post.items()}
    rm = stimulus.response_model
    p_r1 = sum(post[h] * rm[h] for h in HYPOTHESES)
    expected_post_entropy = 0.0
    for r, p_r in ((1, p_r1), (0, 1 - p_r1)):
        if p_r <= 0:
            continue
        cond = {h: post[h] * (rm[h] if r else 1 - rm[h]) / p_r for h in HYPOTHESES}
        expected_post_entropy += p_r * entropy(cond)
    return max(0.0, entropy(post) - expected_post_entropy)


# --------------------------------------------------------------------------
# Eq. (11)
# --------------------------------------------------------------------------

def objective(posterior: dict, s: Stimulus, eta1: float, eta2: float, eta3: float) -> float:
    return (expected_information_gain(posterior, s)
            - eta1 * s.c_burn - eta2 * s.c_benign - eta3 * s.c_ops)


def select_stimulus(
    posterior: dict,
    stimuli: Iterable[Stimulus] = STIMULI,
    *,
    eta1: float = 0.3,
    eta2: float = 50.0,
    eta3: float = 0.05,
    theta_ig: float = 0.02,
    used: Iterable[str] = (),
    benign_ceiling: float = BENIGN_CEILING,
) -> Optional[Stimulus]:
    """Eq. (11). Returns None when nothing admissible clears theta_IG.

    Inadmissible (never selectable): admissible=False, c_benign above the hard
    ceiling, or already used in this session (each probe spends discriminative
    power that does not regenerate). Weights are policy parameters.
    """
    used = set(used)
    best, best_val = None, -math.inf
    for s in stimuli:
        if not s.admissible or s.c_benign > benign_ceiling or s.id in used:
            continue
        ig = expected_information_gain(posterior, s)
        if ig <= theta_ig:
            continue
        val = ig - eta1 * s.c_burn - eta2 * s.c_benign - eta3 * s.c_ops
        if val > best_val:
            best, best_val = s, val
    return best


# --------------------------------------------------------------------------
# Algorithm 1
# --------------------------------------------------------------------------

@dataclass
class ProbingLoop:
    """Algorithm 1: deploy stimuli only while the session is ambiguous.

    `score_fn(evidence) -> ioaax.scoring.Score`-like (needs .posterior and
    .sprt_state). Both guards are policy parameters: k_max bounds probes per
    session, theta_ig refuses stimuli whose gain does not justify their burn.
    """
    score_fn: Callable
    k_max: int = 3
    theta_ig: float = 0.02
    stimuli: list = field(default_factory=lambda: list(STIMULI))
    policy_permits: Callable[[Stimulus], bool] = lambda s: True
    eta1: float = 0.3
    eta2: float = 50.0
    eta3: float = 0.05

    def __post_init__(self):
        self.evidence: list = []
        self.deployed: list[Stimulus] = []
        self.history: list[tuple[int, str, Optional[str]]] = []  # (step, sprt, probe id)

    def step(self, observation) -> Optional[Stimulus]:
        """Fold one observation in; return the stimulus deployed this step."""
        self.evidence.append(observation)
        sc = self.score_fn(self.evidence)
        chosen = None
        if sc.sprt_state == "continue" and len(self.deployed) < self.k_max:
            cand = select_stimulus(
                sc.posterior, self.stimuli, eta1=self.eta1, eta2=self.eta2,
                eta3=self.eta3, theta_ig=self.theta_ig,
                used=[d.id for d in self.deployed])
            if cand is not None and self.policy_permits(cand):
                self.deployed.append(cand)
                chosen = cand
        self.history.append((len(self.evidence), sc.sprt_state, chosen.id if chosen else None))
        return chosen

    def run(self, observations: Iterable) -> list[Stimulus]:
        """Consume observations until the SPRT leaves 'continue' or input ends."""
        for obs in observations:
            self.step(obs)
            if self.history[-1][1] != "continue":
                break
        return list(self.deployed)
