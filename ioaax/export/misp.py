"""MISP export: object template `ioaa-indicator` (paper Table 9).

Degraded form: a plain attribute whose comment carries subclass and lambda.
"""

from __future__ import annotations

from ._common import det_uuid, pseudonym, require_valid_indicator

TEMPLATE_UUID = det_uuid("misp-template", "ioaa-indicator")
TEMPLATE_VERSION = 1

_ATTRS = {
    "subclass": ("text", "Indicator identifier, e.g. A8.2"),
    "class": ("text", "Taxonomy class A1..A8"),
    "tier": ("text", "T1 discriminating, T2 suggestive, T3 contextual"),
    "role": ("text", "discriminating or gating"),
    "lambda-a-s": ("float", "Log likelihood ratio agent vs scripted (uncalibrated unless stated)"),
    "lambda-a-h": ("float", "Log likelihood ratio agent vs human"),
    "uncalibrated": ("boolean", "True while the likelihood ratios are design priors"),
    "redaction": ("text", "none, partial, full, presence_only"),
    "session-pseudonym": ("text", "One-way pseudonym of the session id"),
    "first-seen": ("datetime", "First observation"),
    "last-seen": ("datetime", "Last observation"),
}


def misp_object_template() -> dict:
    return {
        "name": "ioaa-indicator",
        "meta-category": "misc",
        "description": "Indicator of Agentic Attack: evidence about the nature of the "
                       "actor (autonomous reasoning system), not a verdict. "
                       "https://doi.org/10.20944/preprints202612.2561.v1",
        "version": TEMPLATE_VERSION,
        "uuid": TEMPLATE_UUID,
        "attributes": {
            k: {"misp-attribute": t, "ui-priority": 1 if k in ("subclass", "tier") else 0,
                "description": d, "multiple": False}
            for k, (t, d) in _ATTRS.items()
        },
        "requirements": {"required": ["subclass", "class", "tier"]},
    }


def to_misp_object(indicator: dict) -> dict:
    require_valid_indicator(indicator)
    vals: dict[str, object] = {
        "subclass": indicator["subclass"], "class": indicator["class"],
        "tier": indicator["tier"], "role": indicator["role"],
        "redaction": indicator["redaction"],
        "session-pseudonym": pseudonym(indicator["session_ref"]["session_id"]),
        "first-seen": indicator["observed"]["first_seen"],
        "last-seen": indicator["observed"]["last_seen"],
    }
    comment = f"IoAA {indicator['subclass']} tier {indicator['tier']}"
    d = indicator.get("discrimination")
    if d:
        vals["lambda-a-s"] = d["lambda_a_s"]
        vals["lambda-a-h"] = d["lambda_a_h"]
        vals["uncalibrated"] = d["uncalibrated"]
        comment += f" lambda_A/S={d['lambda_a_s']} lambda_A/H={d['lambda_a_h']}"
    attrs = [{
        "object_relation": k, "type": _ATTRS[k][0] if _ATTRS[k][0] != "float" else "float",
        "value": v if not isinstance(v, bool) else int(v), "to_ids": False,
        "comment": comment,
    } for k, v in vals.items()]
    return {
        "name": "ioaa-indicator", "meta-category": "misc",
        "template_uuid": TEMPLATE_UUID, "template_version": TEMPLATE_VERSION,
        "uuid": det_uuid("misp-object", indicator["indicator_id"]),
        "comment": "Evidence about the actor, not a verdict. " + comment,
        "Attribute": attrs,
        # Degraded form for a consumer with no template support.
        "degraded_attribute": {"type": "comment", "category": "Other",
                               "value": comment, "to_ids": False},
    }
