"""Calibration statistics for the experimental protocol (paper, Section 12.3,
metrics M1 to M3, and Table 6; validity threats of Section 12.5).

Everything here is stdlib. The Beta quantile is computed by bisection over the
regularized incomplete beta function (Lentz continued fraction), so no scipy.

Nothing in this module produces a result; it turns cohort counts into the
quantities the paper says must be measured: p_c(theta) with intervals, the
measured log likelihood ratios, calibration error, and operating points.
Operating points that the negative-control sample size cannot resolve are
reported as 'unresolvable', never extrapolated.
"""

from __future__ import annotations

import math
import re
from datetime import datetime, timezone
from typing import Optional, Sequence

from .scoring import ppv as _ppv

UNRESOLVABLE = "unresolvable"


# ---- Beta distribution ----------------------------------------------------

def _betacf(a: float, b: float, x: float) -> float:
    tiny, eps = 1e-300, 1e-14
    qab, qap, qam = a + b, a + 1.0, a - 1.0
    c, d = 1.0, 1.0 - qab * x / qap
    d = tiny if abs(d) < tiny else d
    d = 1.0 / d
    h = d
    for m in range(1, 1000):
        m2 = 2 * m
        aa = m * (b - m) * x / ((qam + m2) * (a + m2))
        d = 1.0 + aa * d
        d = tiny if abs(d) < tiny else d
        c = 1.0 + aa / c
        c = tiny if abs(c) < tiny else c
        d = 1.0 / d
        h *= d * c
        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))
        d = 1.0 + aa * d
        d = tiny if abs(d) < tiny else d
        c = 1.0 + aa / c
        c = tiny if abs(c) < tiny else c
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) < eps:
            break
    return h


def betainc(a: float, b: float, x: float) -> float:
    """Regularized incomplete beta I_x(a, b)."""
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0
    bt = math.exp(math.lgamma(a + b) - math.lgamma(a) - math.lgamma(b)
                  + a * math.log(x) + b * math.log1p(-x))
    if x < (a + 1.0) / (a + b + 2.0):
        return bt * _betacf(a, b, x) / a
    return 1.0 - bt * _betacf(b, a, 1.0 - x) / b


def beta_quantile(a: float, b: float, q: float) -> float:
    lo, hi = 0.0, 1.0
    for _ in range(200):
        mid = (lo + hi) / 2
        if betainc(a, b, mid) < q:
            lo = mid
        else:
            hi = mid
    return (lo + hi) / 2


def jeffreys_interval(k: int, n: int, conf: float = 0.95) -> tuple[float, float]:
    """Jeffreys interval for a binomial proportion, with the standard boundary
    convention (lower = 0 when k = 0, upper = 1 when k = n)."""
    if n <= 0 or not 0 <= k <= n:
        raise ValueError("need 0 <= k <= n and n > 0")
    alpha = 1.0 - conf
    a, b = k + 0.5, n - k + 0.5
    lo = 0.0 if k == 0 else beta_quantile(a, b, alpha / 2)
    hi = 1.0 if k == n else beta_quantile(a, b, 1 - alpha / 2)
    return lo, hi


def estimate_p(k: int, n: int) -> float:
    """Posterior mean under a Jeffreys prior, (k + 1/2)/(n + 1). Strictly inside
    (0,1), so it can be used as p_c(theta) without making one observation decisive
    (Property 1)."""
    if n <= 0 or not 0 <= k <= n:
        raise ValueError("need 0 <= k <= n and n > 0")
    return (k + 0.5) / (n + 1.0)


# ---- M1: per-indicator discrimination ------------------------------------

def measured_lambda(p_a: float, p_s: float, p_h: float) -> dict:
    """Both branches of Eq. (2): d1 (fired) and d0 (silent), against S and H."""
    for n, p in (("p_a", p_a), ("p_s", p_s), ("p_h", p_h)):
        if not 0.0 < p < 1.0:
            raise ValueError(f"{n}={p} must be strictly in (0,1)")
    return {
        "d1": {"A/S": math.log(p_a / p_s), "A/H": math.log(p_a / p_h)},
        "d0": {"A/S": math.log((1 - p_a) / (1 - p_s)),
               "A/H": math.log((1 - p_a) / (1 - p_h))},
    }


def removal_candidates(measured: dict, threshold: float = 0.3) -> list[str]:
    """M1: indicators whose measured |lambda| falls below `threshold` against BOTH
    alternatives (d1 branch) are proposed for removal. `measured` maps
    indicator id -> output of `measured_lambda`."""
    out = []
    for ind, m in sorted(measured.items()):
        d1 = m["d1"]
        if max(abs(d1["A/S"]), abs(d1["A/H"])) < threshold:
            out.append(ind)
    return out


# ---- M3: calibration ------------------------------------------------------

def brier(preds: Sequence[float], outcomes: Sequence[int]) -> float:
    if len(preds) != len(outcomes) or not preds:
        raise ValueError("preds and outcomes must be equal-length and non-empty")
    return sum((p - o) ** 2 for p, o in zip(preds, outcomes)) / len(preds)


def ece(preds: Sequence[float], outcomes: Sequence[int], bins: int = 10) -> float:
    """Expected calibration error with equal-width bins."""
    if len(preds) != len(outcomes) or not preds:
        raise ValueError("preds and outcomes must be equal-length and non-empty")
    n = len(preds)
    buckets: list[list[tuple[float, int]]] = [[] for _ in range(bins)]
    for p, o in zip(preds, outcomes):
        buckets[min(bins - 1, int(p * bins))].append((p, o))
    total = 0.0
    for b in buckets:
        if b:
            conf = sum(p for p, _ in b) / len(b)
            acc = sum(o for _, o in b) / len(b)
            total += len(b) / n * abs(conf - acc)
    return total


# ---- M2: classification ---------------------------------------------------

def roc_points(scores_pos: Sequence[float], scores_neg: Sequence[float]) -> list[tuple[float, float]]:
    """(FPR, TPR) pairs, one per distinct threshold, from (0,0) to (1,1)."""
    if not scores_pos or not scores_neg:
        raise ValueError("need both positive and negative scores")
    ths = sorted(set(scores_pos) | set(scores_neg), reverse=True)
    pts = [(0.0, 0.0)]
    for t in ths:
        pts.append((sum(s >= t for s in scores_neg) / len(scores_neg),
                    sum(s >= t for s in scores_pos) / len(scores_pos)))
    return pts


def auc(points: Sequence[tuple[float, float]]) -> float:
    return sum((x1 - x0) * (y0 + y1) / 2 for (x0, y0), (x1, y1) in zip(points, points[1:]))


def tpr_at_fpr(scores_pos: Sequence[float], scores_neg: Sequence[float],
               fpr_targets=(1e-1, 1e-2, 1e-3, 1e-4)) -> dict:
    """TPR at each target FPR. When n_neg < 1/fpr the negatives cannot resolve
    that operating point, so the entry is 'unresolvable' rather than a number
    extrapolated from too little data."""
    if not scores_pos or not scores_neg:
        raise ValueError("need both positive and negative scores")
    neg = sorted(scores_neg, reverse=True)
    n = len(neg)
    out: dict = {}
    for f in fpr_targets:
        if n < 1.0 / f:
            out[f] = UNRESOLVABLE
            continue
        k = int(math.floor(f * n))
        t = neg[k] if k < n else -math.inf   # at most k negatives score > t
        out[f] = sum(s > t for s in scores_pos) / len(scores_pos)
    return out


# ---- Table 6 --------------------------------------------------------------

def ppv_table(prevalences: Sequence[float], tpr: float, fprs: Sequence[float]) -> list[dict]:
    """Eq. (9) over a grid: the arithmetic that disciplines every claim."""
    return [{"prevalence": p, "tpr": tpr, "fpr": f, "ppv": _ppv(p, tpr, f)}
            for p in prevalences for f in fprs]


# ---- Section 12.5: corpus record -----------------------------------------

_COMMIT = re.compile(r"^[0-9a-f]{7,40}$")
HYPS = ("A", "S", "H")


def calibration_corpus_record(*, fabric_config_id: str, harnesses: list, models: list,
                              task_pool_id: str, surface: dict,
                              held_out_fabric_id: Optional[str] = None,
                              shelf_life_days: int = 90,
                              created_at: Optional[str] = None,
                              conf: float = 0.95) -> dict:
    """An 'ioaa-cal' record: the p_c(theta) surface with intervals, reusable and
    contestable (Section 12.5). `surface` maps indicator id -> {A|S|H: (k, n)}.
    `harnesses` are dicts with name, version, commit; `models` with name, version.
    """
    if not fabric_config_id or not task_pool_id:
        raise ValueError("fabric_config_id and task_pool_id are required")
    for h in harnesses:
        if not _COMMIT.match(str(h.get("commit", ""))):
            raise ValueError(f"harness {h.get('name')!r}: commit hash required (Section 12.5)")
        if not h.get("version"):
            raise ValueError(f"harness {h.get('name')!r}: version required")
    for m in models:
        if not m.get("name") or not m.get("version"):
            raise ValueError("every model needs name and version (model drift, Section 12.5)")
    if shelf_life_days <= 0:
        raise ValueError("shelf_life_days must be positive")

    cells: dict = {}
    for ind, row in surface.items():
        cell = {}
        for h in HYPS:
            k, n = row[h]
            lo, hi = jeffreys_interval(k, n, conf)
            cell[h] = {"k": k, "n": n, "p": estimate_p(k, n), "ci": [lo, hi]}
        ml = measured_lambda(cell["A"]["p"], cell["S"]["p"], cell["H"]["p"])
        cell["lambda"] = ml
        cells[ind] = cell
    return {
        "format": "ioaa-cal", "version": "0.1.0",
        "created_at": created_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "shelf_life_days": shelf_life_days,
        "fabric_config_id": fabric_config_id,
        "held_out_fabric_id": held_out_fabric_id,
        "harnesses": [dict(h) for h in harnesses],
        "models": [dict(m) for m in models],
        "task_pool_id": task_pool_id,
        "interval": {"method": "jeffreys", "conf": conf},
        "surface": cells,
    }
