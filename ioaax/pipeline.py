"""End-to-end: session in, validated IoAA-X document out."""

from __future__ import annotations

from typing import Optional

from . import catalog
from .emit import build_record
from .indicators import ALL_DETECTORS
from .model import IndicatorSpec, Observation, Session
from .scoring import Score, score


def observe(session: Session) -> list[tuple[IndicatorSpec, Observation]]:
    """Run every implemented detector against a session."""
    out = []
    for det in ALL_DETECTORS:
        spec = catalog.get(det.subclass)
        out.append((spec, det.detect(session)))
    return out


def analyze(
    session: Session,
    *,
    base_prevalence: float = 1e-3,
    alternative: str = "mixture",
    alpha: float = 1e-4,
    beta: float = 0.05,
    now: Optional[float] = None,
) -> tuple[list[tuple[IndicatorSpec, Observation]], Score, dict]:
    """Observe, score and emit. Returns (observations, score, ioaa_x_document)."""
    pairs = observe(session)
    now = now if now is not None else (
        max(e.ts for e in session.events) if session.events else 0.0
    )
    sc = score(
        pairs, now=now, base_prevalence=base_prevalence,
        alternative=alternative, alpha=alpha, beta=beta,
        join_confidence=session.join_confidence,
    )
    doc = build_record(pairs, session, sc)
    return pairs, sc, doc
