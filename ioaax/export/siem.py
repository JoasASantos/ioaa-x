"""SIEM / XDR enrichment fields (paper Table 9): ioaa.class, ioaa.aas, ioaa.tier.

Flat, ECS-friendly dotted keys. Degraded form: an alert tag `ioaa:A8.2`.
Only indicators that FIRED are enriched; outcome 0 is not an alert.
"""

from __future__ import annotations

from ._common import fired, require_valid


def to_siem_fields(doc: dict) -> dict:
    require_valid(doc)
    hits = fired(doc)
    out: dict = {
        "ioaa.ioaax_version": doc["ioaax_version"],
        "ioaa.indicator_count": len(hits),
        "ioaa.subclass": [i["subclass"] for i in hits],
        "ioaa.class": sorted({i["class"] for i in hits}),
        "ioaa.tier": [i["tier"] for i in hits],
        "ioaa.role": [i["role"] for i in hits],
        "tags": [f"ioaa:{i['subclass']}" for i in hits],
    }
    a = doc.get("assessment")
    if a:
        out["ioaa.aas"] = a["aas"]
        out["ioaa.aas_ci_low"], out["ioaa.aas_ci_high"] = a["aas_ci"]
        # Always shipped beside the score: a score without its interpretation
        # is the mistake this format exists to prevent.
        out["ioaa.interpretation"] = a["interpretation"]
        out["ioaa.prevalence_assumed"] = a["prevalence_assumed"]
        out["ioaa.sprt_state"] = a["sprt"]["state"]
    return out
