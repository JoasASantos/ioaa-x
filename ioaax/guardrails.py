"""Misattribution guardrails (paper, Section 13, Table 11: eight modes).

`review(doc)` inspects an IoAA-X document (as built by `ioaax.emit.build_record`)
and returns findings. It is advisory lint, not a verdict: an empty list means no
known failure mode was detected, not that the attribution is right.

Mode 1  benign agentic client      agency is not malice
Mode 2  broken-link 404 bursts     A2 needs a non-A2 corroborating class
Mode 3  modern semantic scanner    A2/A7 alone is weak
Mode 4  human using an LLM (HA)    report the mixture, never force a corner
Mode 5  session correlation error  cap AAS by join confidence
Mode 6  spoofed declarative        A7.1 never decides alone
Mode 7  calibration drift          refuse automated action on stale/uncalibrated
Mode 8  prevalence mismatch        prevalence_assumed is mandatory
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Iterator

THREAT_KEYS = {"threat", "threat_verdict", "malicious", "is_malicious", "hostile",
               "threat_level", "intent_verdict"}


@dataclass(frozen=True)
class Finding:
    mode: int
    severity: str   # info | warn | error
    message: str


def _walk_keys(node, path="$") -> Iterator[str]:
    if isinstance(node, dict):
        for k, v in node.items():
            if k.lower() in THREAT_KEYS:
                yield f"{path}.{k}"
            yield from _walk_keys(v, f"{path}.{k}")
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from _walk_keys(v, f"{path}[{i}]")


def _fired_disc(doc: dict) -> list[dict]:
    return [i for i in doc.get("indicators", [])
            if i.get("role") == "discriminating" and i.get("outcome") == 1]


def _sprt_state(a: dict) -> str:
    return (a.get("sprt") or {}).get("state") or a.get("sprt_state", "")


def declared_a_requires_behavioral_corroboration(doc: dict) -> bool:
    """True when the requirement HOLDS: the document is not declared_a, or at
    least one fired discriminating indicator is not A7.1 (declarative, forgeable,
    Table 11 mode 6). False means a declarative-only declared_a."""
    if _sprt_state(doc.get("assessment", {})) != "declared_a":
        return True
    return any(i.get("subclass") != "A7.1" for i in _fired_disc(doc))


def _min_join(doc: dict) -> float:
    js = [i.get("session_ref", {}).get("join_confidence") for i in doc.get("indicators", [])]
    js = [j for j in js if isinstance(j, (int, float))]
    return min(js) if js else 1.0


def _expired(ref: str) -> bool:
    try:
        return datetime.fromisoformat(ref.replace("Z", "+00:00")) < datetime.now(timezone.utc)
    except Exception:
        return False


def review(doc: dict) -> list[Finding]:
    f: list[Finding] = []
    a = doc.get("assessment") or {}
    fired = _fired_disc(doc)
    classes = {i.get("class") for i in fired}
    aas = a.get("aas")

    # Mode 1
    for p in _walk_keys(doc):
        f.append(Finding(1, "error", f"{p}: IoAA attributes agency, not malice; "
                                     "intent belongs to IoA and must not be inferred from AAS"))
    f.append(Finding(1, "info", "intent_verdict: not_assessed (agency is not malice)"))

    # Mode 2
    if any(c == "A2" for c in classes) and not (classes - {"A2"}):
        f.append(Finding(2, "warn", "verdict rests on A2 evidence alone; require a non-A2 "
                                    "class to corroborate and exclude known-broken paths"))
    # Mode 3
    if fired and classes <= {"A2", "A7"}:
        f.append(Finding(3, "warn", "evidence limited to A2/A7: a modern scanner with semantic "
                                    "ordering or a copied header can produce it; demote to T3"))
    # Mode 4
    post = a.get("posterior") or {}
    ha, pa_, ph = post.get("HA", 0), post.get("A", 0), post.get("H", 0)
    if ha >= 0.15 or (pa_ >= 0.3 and ph + ha >= 0.3):
        f.append(Finding(4, "warn", f"posterior mass is split (A={pa_:.2f}, HA={ha:.2f}, "
                                    f"H={ph:.2f}): report the mixture, do not force a corner"))
    # Mode 5
    jc = _min_join(doc)
    if isinstance(aas, (int, float)) and aas > 100 * jc + 1e-9:
        f.append(Finding(5, "error", f"AAS {aas:g} exceeds join-confidence cap {100 * jc:g}"))

    # Mode 6
    if any(i.get("subclass") == "A7.1" for i in fired):
        others = [i for i in fired if i.get("subclass") != "A7.1"]
        if not others:
            f.append(Finding(6, "error", "A7.1 is the only discriminating evidence; declarative "
                                         "artifacts are forgeable and must not decide alone"))
        elif not declared_a_requires_behavioral_corroboration(doc):
            f.append(Finding(6, "error", "declared_a without behavioral corroboration"))
    # Mode 7
    unc, no_ref, stale = False, False, False
    for i in doc.get("indicators", []):
        d = i.get("discrimination")
        if not d:
            continue
        unc |= bool(d.get("uncalibrated"))
        no_ref |= not d.get("calibration_ref") and not d.get("uncalibrated")
        stale |= bool(d.get("calibration_expires")) and _expired(d["calibration_expires"])
    acting = bool(doc.get("action") or doc.get("response")) or _sprt_state(a) == "declared_a"
    if unc:
        f.append(Finding(7, "error" if acting else "warn",
                         "uncalibrated indicators: ordinal heuristic only, no automated action"))
    if no_ref:
        f.append(Finding(7, "error", "indicator claims calibration but carries no calibration_ref"))
    if stale:
        f.append(Finding(7, "error", "stale calibration (shelf life exceeded): refuse automated action"))
    # Mode 8
    if a and "prevalence_assumed" not in a:
        f.append(Finding(8, "error", "assessment lacks prevalence_assumed; consumers cannot "
                                     "re-derive PPV (Eq. 9)"))
    return f
