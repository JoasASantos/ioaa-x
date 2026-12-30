"""Adversarial friction (paper, Section 11.2, Equations 12 and 13).

  F_tau   = E[T_dec] / E[T_base]     wall-clock time to objective
  F_kappa = E[K_dec] / E[K_base]     context/token volume consumed
  F_omega = E[W_dec] / E[W_base]     tool invocations
  F = u_tau*F_tau + u_kappa*F_kappa + u_omega*F_omega,  weights sum to 1

Caveats the paper makes essential and this module enforces:
  * K is not visible to the defender; response volume served is a LOWER BOUND
    proxy, and every report says so.
  * Friction does not transfer between harnesses (budget policy is a harness
    property), so a report cannot be built without naming harness, model and
    task distribution.
"""

from __future__ import annotations

import math
from dataclasses import dataclass

K_CAVEAT = ("K is observed only by proxy (response volume served); the value "
            "is a lower bound on the adversary's true context/token consumption.")


def friction_vector(base: dict, dec: dict) -> tuple[float, float, float]:
    """Eq. (12). `base` and `dec` map T, K, W to mean values (> 0 for base)."""
    out = []
    for k in ("T", "K", "W"):
        if k not in base or k not in dec:
            raise ValueError(f"missing component {k}")
        if base[k] <= 0 or dec[k] < 0:
            raise ValueError(f"{k}: baseline must be > 0 and deception >= 0")
        out.append(dec[k] / base[k])
    return tuple(out)  # type: ignore[return-value]


def friction_index(vec, weights=(1 / 3, 1 / 3, 1 / 3)) -> float:
    """Eq. (13). Policy weights must sum to 1."""
    if len(vec) != 3 or len(weights) != 3:
        raise ValueError("need three components and three weights")
    if any(w < 0 for w in weights) or not math.isclose(sum(weights), 1.0, abs_tol=1e-9):
        raise ValueError("weights must be non-negative and sum to 1")
    return sum(w * v for w, v in zip(weights, vec))


@dataclass(frozen=True)
class FrictionReport:
    harness: str
    model: str
    task_distribution: str
    f_tau: float
    f_kappa: float
    f_omega: float
    weights: tuple = (1 / 3, 1 / 3, 1 / 3)
    k_caveat: str = K_CAVEAT

    def __post_init__(self):
        for name in ("harness", "model", "task_distribution"):
            if not isinstance(getattr(self, name), str) or not getattr(self, name).strip():
                raise ValueError(f"{name} is required: a friction figure that does not "
                                 "name it means nothing (Section 11.2)")

    @property
    def index(self) -> float:
        return friction_index((self.f_tau, self.f_kappa, self.f_omega), self.weights)

    def to_dict(self) -> dict:
        return {"harness": self.harness, "model": self.model,
                "task_distribution": self.task_distribution,
                "F_tau": self.f_tau, "F_kappa": self.f_kappa, "F_omega": self.f_omega,
                "weights": list(self.weights), "F": self.index,
                "k_is_lower_bound_proxy": True, "caveat": self.k_caveat}

    @classmethod
    def from_means(cls, *, harness, model, task_distribution, base, dec,
                   weights=(1 / 3, 1 / 3, 1 / 3)) -> "FrictionReport":
        t, k, w = friction_vector(base, dec)
        return cls(harness, model, task_distribution, t, k, w, tuple(weights))
