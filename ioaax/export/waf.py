"""WAF / edge export (paper Table 9): session score for shaping, or the
degraded boolean `suspected_agentic`.

Deliberately conservative: the boolean is True only when an assessment exists,
the score is >= 60, the SPRT has not declared not-A, and the interpretation is
stated. A score of an uncalibrated model is a ranking, so the payload says so.
"""

from __future__ import annotations

from ._common import require_valid

SUSPECT_AAS = 60.0


def to_waf(doc: dict) -> dict:
    require_valid(doc)
    a = doc.get("assessment")
    if not a:
        return {"suspected_agentic": False, "session_score": None,
                "interpretation": None, "reason": "no assessment present"}
    ok = (a["aas"] >= SUSPECT_AAS and a["sprt"]["state"] != "declared_not_a"
          and a.get("interpretation") in ("ordinal_heuristic", "calibrated_probability"))
    return {
        "suspected_agentic": bool(ok),
        "session_score": a["aas"],
        "score_interval": a["aas_ci"],
        "interpretation": a["interpretation"],
        "prevalence_assumed": a["prevalence_assumed"],
        "note": "Attributes agency, not malice. Shape or divert on defender-owned "
                "assets only; do not block on this field alone.",
    }
