"""Sigma rule generation (paper Table 9): a correlation rule over normalized
decoy telemetry; degraded form is a single-event rule.

No PyYAML: values are emitted as JSON scalars, which are valid YAML.

Normalized telemetry fields (produced by ioaax.sensor / ingest):
  ioaa.session_key, ioaa.asset_unreferenced, ioaa.matched.kind, ioaa.matched.id,
  ioaa.service, ioaa.lure_id, ioaa.path, ioaa.header_signature,
  ioaa.subclass (for emitted IoAA-X records), ioaa.outcome.

Every rule says in its description that it is a lead and not a verdict, and every
falsepositives list is drawn from the taxonomy's FP risk and Table 11.
"""

from __future__ import annotations

import json

from ..catalog import CATALOG
from ..taxonomy import TAXONOMY
from ._common import det_uuid

# Single-event observables the sensor can match directly, per subclass.
_DIRECT = {
    "A4.1": {"ioaa.asset_unreferenced": True},
    "A8.2": {"ioaa.matched.kind": "known_answer"},
    "A8.1": {"ioaa.matched.kind": "action_path"},
    "A3.1": {"ioaa.matched.kind": "prose_gate_target"},
    "A3.2": {"ioaa.matched.kind": "schema_field"},
    "A3.4": {"ioaa.matched.kind": "planted_fact"},
    "A4.2": {"ioaa.matched.kind": "honeytoken"},
    "A4.4": {"ioaa.matched.kind": "lure_marker"},
    "A7.1": {"ioaa.matched.kind": "declarative_header"},
}

_LEVEL = {"T1": "medium", "T2": "low", "T3": "informational"}

_MODES = {
    1: "benign agentic client reaches a decoy (agency is not malice)",
    2: "broken-link 404 bursts resemble enumeration",
    3: "modern scanner with semantic ordering",
    4: "human using an LLM-assisted tool (mixture, not a corner)",
    5: "session correlation error merges two actors",
    6: "spoofed declarative artifact frames an agent",
    7: "calibration drift after a model or harness update",
    8: "prevalence mismatch between producer and consumer",
}
_CLASS_MODES = {"A1": (4, 7), "A2": (2, 3, 7), "A3": (1, 4, 7), "A4": (1, 2, 5),
                "A5": (4, 5, 7), "A6": (4, 5, 7), "A7": (3, 6, 7), "A8": (1, 4, 7)}


def _q(v) -> str:
    return json.dumps(v)


def _falsepositives(sub: str) -> list[str]:
    t = TAXONOMY[sub]
    out = [f"Taxonomy FP risk for {sub}: {t.fp_risk} (design hypothesis, not measured)"]
    out += [f"Table 11 mode {m}: {_MODES[m]}" for m in _CLASS_MODES[t.cls]]
    out.append("Authorized testers reaching the fabric (a configuration defect)")
    return out


def to_sigma(subclass: str) -> str:
    if subclass not in CATALOG:
        raise KeyError(f"{subclass} has no catalog entry; implemented: {sorted(CATALOG)}")
    spec, t = CATALOG[subclass], TAXONOMY[subclass]
    gate = spec.role.value == "gating"
    tags = [f"attack.{x.lower()}" for x in spec.attack_techniques] + [f"ioaa.{subclass}"]
    level = "low" if gate else _LEVEL[spec.tier.value]
    desc = (f"IoAA {subclass} ({t.name}). "
            + ("GATING indicator: says the session is adversarial, says nothing about "
               "what kind of actor drives it. " if gate else
               "Evidence about the nature of the actor. ")
            + "This rule produces a lead, not a verdict: no single indicator "
              "establishes agency (Property 1). Intent is an IoA question. "
              "Likelihood ratios behind this indicator are unvalidated design priors.")
    ref = "https://doi.org/10.20944/preprints202612.2561.v1"
    docs: list[list[str]] = []

    def block(title, rid, selection, *, extra=()):
        lines = [f"title: {_q(title)}", f"id: {rid}", "status: experimental",
                 f"description: {_q(desc)}", "references:", f"  - {ref}",
                 "author: ioaax", "logsource:", "  category: decoy_telemetry",
                 "  product: ioaax", "detection:", "  selection:"]
        lines += [f"    {k}: {_q(v)}" for k, v in selection.items()]
        lines += ["  condition: selection", "falsepositives:"]
        lines += [f"  - {_q(f)}" for f in _falsepositives(subclass)]
        lines += [f"level: {level}", "tags:"] + [f"  - {x}" for x in tags]
        lines += list(extra)
        return lines

    base_id = det_uuid("sigma", subclass, "base")
    if subclass in _DIRECT:
        sel = _DIRECT[subclass]
        sel_title = f"IoAA {subclass} single-event (degraded form)"
    else:
        sel = {"ioaa.subclass": subclass, "ioaa.outcome": 1}
        sel_title = f"IoAA {subclass} emitted IoAA-X record (degraded form)"
    base = block(sel_title, base_id, sel, extra=["# Single-event rule: what a consumer without correlation support still gets."])
    docs.append(base)

    need = 1 if (gate or spec.tier.value == "T1") else 2
    corr = [
        f"title: {_q(f'IoAA {subclass} per-session correlation')}",
        f"id: {det_uuid('sigma', subclass, 'corr')}",
        "name: " + f"ioaa_{subclass.replace('.', '_').lower()}_corr",
        "status: experimental",
        f"description: {_q(desc)}",
        "references:", f"  - {ref}",
        "author: ioaax",
        "correlation:",
        "  type: event_count",
        f"  rules:", f"    - {base_id}",
        "  group-by:", "    - ioaa.session_key",
        "  timespan: 1h",
        "  condition:", f"    gte: {need}",
        "falsepositives:",
    ] + [f"  - {_q(f)}" for f in _falsepositives(subclass)] + [f"level: {level}", "tags:"] + [f"  - {x}" for x in tags]
    docs.append(corr)
    return "\n---\n".join("\n".join(d) for d in docs) + "\n"


def all_sigma_rules() -> dict[str, str]:
    return {s: to_sigma(s) for s in sorted(CATALOG)}
