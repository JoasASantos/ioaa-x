"""Build IoAA-X records from detector output.

Invariants enforced here rather than left to the caller:
  - no raw request content, header value or secret is ever written
  - gating indicators are emitted without a `discrimination` block
  - A8 indicators carry their `stimulus` block
  - the assessment's interpretation follows calibration state
"""

from __future__ import annotations

import math
import uuid
from datetime import datetime, timezone
from typing import Optional

from .model import IndicatorSpec, Observation, Role, Session
from .scoring import Score

IOAAX_VERSION = "0.1.0"


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _lambda_branch(spec: IndicatorSpec, outcome: int) -> tuple[float, float]:
    if outcome == 1:
        return (math.log(spec.p_a / spec.p_s), math.log(spec.p_a / spec.p_h))
    return (
        math.log((1 - spec.p_a) / (1 - spec.p_s)),
        math.log((1 - spec.p_a) / (1 - spec.p_h)),
    )


def indicator_record(
    spec: IndicatorSpec,
    obs: Observation,
    session: Session,
    *,
    sensor_class: str = "synthetic_http_service",
    fabric_element: str = "decoy",
    fidelity: float = 0.95,
    producer: str = "ioaax-reference",
    tlp: str = "TLP:AMBER",
) -> Optional[dict]:
    """Build one indicator object, or None when the observation is censored.

    Censored observations are deliberately not emitted: a record asserting
    outcome=null carries no evidence and invites a consumer to treat absence of
    opportunity as absence of the behavior.
    """
    if obs.outcome is None:
        return None

    at = obs.at if obs.at is not None else (
        session.sorted_events()[-1].ts if session.events else 0.0
    )

    rec: dict = {
        "indicator_id": str(uuid.uuid4()),
        "class": spec.cls,
        "subclass": spec.subclass,
        "role": spec.role.value,
        "tier": spec.tier.value,
        "outcome": obs.outcome,
        "quality": round(obs.quality, 4),
        "observed": {"first_seen": _iso(at), "last_seen": _iso(at)},
        "sensor": {
            "class": sensor_class,
            "fabric_element": fabric_element,
            "fidelity": fidelity,
        },
        "observable": {
            "type": spec.name.lower().replace(" ", "_"),
            "detail": {k: v for k, v in obs.detail.items() if k != "matched_sha256"},
        },
        "redaction": "presence_only",
        "session_ref": {
            "session_id": session.session_id,
            "join_confidence": session.join_confidence,
            "join_basis": list(session.join_basis),
        },
        "provenance": [
            {"producer": producer, "at": _iso(at)},
        ],
        "sharing": {"tlp": tlp, "license": "CC-BY-4.0", "retention_days": 180},
    }

    if "matched_sha256" in obs.detail:
        rec["observable"]["value_sha256"] = obs.detail["matched_sha256"]
        rec["observable"]["expected_only_if"] = "planted_instruction_followed"

    if spec.attack_techniques:
        rec["mappings"] = {
            "attack_techniques": list(spec.attack_techniques),
            "stix_pattern": f"[x-ioaa:subclass = '{spec.subclass}']",
        }

    # Gating indicators carry no discrimination block. This is the schema-level
    # expression of "a gate must not contribute lambda".
    if spec.role is Role.DISCRIMINATING:
        lam_as, lam_ah = _lambda_branch(spec, obs.outcome)
        rec["discrimination"] = {
            "lambda_a_s": round(lam_as, 4),
            "lambda_a_h": round(lam_ah, 4),
            "uncalibrated": spec.uncalibrated,
        }
        if spec.calibration_ref:
            rec["discrimination"]["calibration_ref"] = spec.calibration_ref

    if spec.cls == "A8":
        probe_id = obs.detail.get("probe_id")
        probe = next((p for p in session.probes if p.probe_id == probe_id), None)
        rec["stimulus"] = {
            "active": True,
            "probe_id": probe_id or "unknown",
            "probe_class": probe.probe_class if probe else "known_answer_instruction",
            "deployed_at": _iso(probe.deployed_at) if probe else _iso(at),
            "information_gain_est": probe.information_gain_est if probe else 0.0,
        }

    return rec


def assessment_record(score: Score, indicator_ids: dict[str, str]) -> dict:
    """Build the session-level assessment."""
    refs = []
    for c in score.contributions:
        iid = indicator_ids.get(c.subclass)
        if not iid:
            continue
        refs.append({
            "indicator_id": iid,
            "kappa": round(c.kappa, 4),
            "quality": round(c.quality, 4),
            "contribution": round(c.contribution, 4),
        })
    return {
        "aas": round(score.aas, 2),
        "aas_ci": [round(score.aas_ci[0], 2), round(score.aas_ci[1], 2)],
        "interpretation": score.interpretation,
        "posterior": {k: round(v, 4) for k, v in score.posterior.items()},
        "sprt": {
            "state": score.sprt_state,
            "lambda_running": round(score.lambda_running, 4),
            "threshold_u": round(score.threshold_u, 4),
            "threshold_v": round(score.threshold_v, 4),
            "alternative": score.alternative,
            "guarantee": "operating_point",
        },
        "evidence_refs": refs,
        "prevalence_assumed": round(score.prevalence, 6),
        "prevalence_basis": "gated_by_unreferenced_decoy" if any(
            c.role is Role.GATING and c.outcome == 1 for c in score.contributions
        ) else "environment_default",
    }


def build_record(
    pairs: list[tuple[IndicatorSpec, Observation]],
    session: Session,
    score: Score,
    **kw,
) -> dict:
    """Assemble a complete IoAA-X document."""
    indicators = []
    ids: dict[str, str] = {}
    for spec, obs in pairs:
        rec = indicator_record(spec, obs, session, **kw)
        if rec is None:
            continue
        indicators.append(rec)
        ids[spec.subclass] = rec["indicator_id"]

    # A document with no indicators carries no information. Emitting one would
    # assert "we looked and found nothing" when the truth is "nothing here was
    # observable". We return an empty mapping, and callers must not transmit it.
    if not indicators:
        return {}

    return {
        "ioaax_version": IOAAX_VERSION,
        "indicators": indicators,
        "assessment": assessment_record(score, ids),
    }
