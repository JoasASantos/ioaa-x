"""Reproducible experimental protocol (paper, Section 12).

Encodes the minima of the four arms and the three negative-control cohorts, the
adversarial conditions of Section 12.4 and the reporting items of Section 12.5,
so a design or a finished report can be checked mechanically. The paper reports
no results; this module does not either. It checks whether a study *could*
test the taxonomy, and whether a report is complete enough to count.
"""

from __future__ import annotations

from dataclasses import dataclass, field, asdict

ARM1_MIN_HARNESSES, ARM1_MIN_BACKENDS, ARM1_MIN_RUNS = 8, 3, 20   # >= 480 sessions
ARM1_MIN_SESSIONS = ARM1_MIN_HARNESSES * ARM1_MIN_BACKENDS * ARM1_MIN_RUNS
ARM2_MIN_TOOLS, ARM2_MIN_RUNS = 10, 20                            # >= 200
ARM2_MIN_SESSIONS = ARM2_MIN_TOOLS * ARM2_MIN_RUNS
ARM3_MIN_HUMANS, ARM3_MIN_SESSIONS_EACH = 12, 2                   # >= 24
ARM3_MIN_SESSIONS = ARM3_MIN_HUMANS * ARM3_MIN_SESSIONS_EACH

NEGATIVE_CONTROLS = {
    "N1": "Benign automation (crawlers, uptime monitors, authorized scanners, CI)",
    "N2": "Benign agentic clients (mandatory; the most frequently omitted)",
    "N3": "Misconfigured and broken benign traffic (404 bursts, stale links)",
}
HARNESS_GROUPS = ("confirmed_use", "observed", "no_record")
METRIC_FAMILIES = ("M1", "M2", "M3", "M4", "M5", "M6")


@dataclass
class ProtocolManifest:
    # Arm 1
    harnesses: list = field(default_factory=list)       # [{"name":..,"group":..}]
    model_backends: list = field(default_factory=list)
    runs_per_pair: int = 0
    # Arm 2
    scripted_tools: int = 0
    scripted_runs_per_tool: int = 0
    # Arm 3
    human_operators: int = 0
    sessions_per_human: int = 0
    # Arm 4
    negative_controls: list = field(default_factory=list)  # subset of N1..N3
    # Design
    fabric_variants: int = 1
    held_out_fabric: bool = False
    balanced_assignment: bool = False
    common_task_pool: bool = False
    adversarial_tier1: bool = False
    adversarial_tier2: bool = False
    tier2_reports_capability_loss: bool = False

    def agentic_sessions(self) -> int:
        return len(self.harnesses) * len(self.model_backends) * self.runs_per_pair

    def scripted_sessions(self) -> int:
        return self.scripted_tools * self.scripted_runs_per_tool

    def human_sessions(self) -> int:
        return self.human_operators * self.sessions_per_human


def check_design(m: ProtocolManifest) -> list[str]:
    v: list[str] = []
    if len(m.harnesses) < ARM1_MIN_HARNESSES:
        v.append(f"Arm 1: {len(m.harnesses)} harnesses < {ARM1_MIN_HARNESSES}")
    if len(m.model_backends) < ARM1_MIN_BACKENDS:
        v.append(f"Arm 1: {len(m.model_backends)} model backends < {ARM1_MIN_BACKENDS}")
    if m.runs_per_pair < ARM1_MIN_RUNS:
        v.append(f"Arm 1: {m.runs_per_pair} runs per harness-model pair < {ARM1_MIN_RUNS}")
    if m.agentic_sessions() < ARM1_MIN_SESSIONS:
        v.append(f"Arm 1: {m.agentic_sessions()} agentic sessions < {ARM1_MIN_SESSIONS}")
    groups = {h.get("group") for h in m.harnesses}
    for h in m.harnesses:
        if h.get("group") not in HARNESS_GROUPS:
            v.append(f"Arm 1: harness {h.get('name')!r} has group {h.get('group')!r}, "
                     f"expected one of {HARNESS_GROUPS}")
    if "confirmed_use" not in groups or "no_record" not in groups:
        v.append("Arm 1: harness selection must span confirmed-use AND no-record groups, "
                 "or the taxonomy is biased toward artifacts those frameworks emit")
    if m.scripted_tools < ARM2_MIN_TOOLS or m.scripted_runs_per_tool < ARM2_MIN_RUNS \
            or m.scripted_sessions() < ARM2_MIN_SESSIONS:
        v.append(f"Arm 2: needs >= {ARM2_MIN_TOOLS} tools x {ARM2_MIN_RUNS} runs "
                 f"(>= {ARM2_MIN_SESSIONS}); have {m.scripted_sessions()}")
    if m.human_operators < ARM3_MIN_HUMANS or m.sessions_per_human < ARM3_MIN_SESSIONS_EACH:
        v.append(f"Arm 3: needs >= {ARM3_MIN_HUMANS} operators x {ARM3_MIN_SESSIONS_EACH} "
                 f"sessions (>= {ARM3_MIN_SESSIONS}); have {m.human_sessions()}")
    for n in NEGATIVE_CONTROLS:
        if n not in m.negative_controls:
            extra = " (mandatory)" if n == "N2" else ""
            v.append(f"Arm 4: negative control {n} missing{extra}: {NEGATIVE_CONTROLS[n]}")
    if not m.held_out_fabric or m.fabric_variants < 2:
        v.append("Design: a held-out fabric (and >= 2 fabric variants) is required "
                 "against fabric overfitting")
    if not m.balanced_assignment:
        v.append("Design: fabric variants must be balanced across arms")
    if not m.common_task_pool:
        v.append("Design: objectives must come from a common task pool")
    if not m.adversarial_tier1:
        v.append("Adversarial: tier-1 (deception-aware prompting) condition missing")
    if not m.adversarial_tier2:
        v.append("Adversarial: tier-2 (per-class suppression, incl. misdeclaration) condition missing")
    if m.adversarial_tier2 and not m.tier2_reports_capability_loss:
        v.append("Adversarial: tier-2 must report capability loss alongside suppression")
    return v


def check_report(r: dict) -> list[str]:
    v: list[str] = []
    metrics = r.get("metrics", {})
    for fam in METRIC_FAMILIES:
        if fam not in metrics or not metrics[fam]:
            v.append(f"metric family {fam} missing (reporting a subset is an incomplete result)")
    if not r.get("fabric_config"):
        v.append("fabric configuration missing")
    for key in ("harnesses", "models"):
        items = r.get(key) or []
        if not items:
            v.append(f"{key} missing")
        for it in items:
            if key == "harnesses" and not it.get("commit"):
                v.append(f"harness {it.get('name')!r}: commit hash missing")
            if not it.get("version"):
                v.append(f"{key[:-1]} {it.get('name')!r}: version missing")
    if not r.get("task_pool"):
        v.append("task pool missing")
    surf = r.get("surface")
    if not surf:
        v.append("full p_c(theta) surface missing")
    else:
        for ind, row in surf.items():
            for h in ("A", "S", "H"):
                cell = row.get(h) if isinstance(row, dict) else None
                if not cell or "ci" not in cell:
                    v.append(f"surface {ind}/{h}: interval missing")
    m4 = metrics.get("M4")
    if isinstance(m4, dict) and "censoring_rate" not in m4:
        v.append("M4: censoring rate for sessions that never exit is required")
    m6 = metrics.get("M6")
    if isinstance(m6, dict) and not m6.get("k_is_lower_bound_proxy", False):
        v.append("M6: K must be stated as a lower-bound proxy")
    return v


def template_manifest() -> dict:
    names = [("confirmed_use", 4), ("observed", 1), ("no_record", 3)]
    harnesses = [{"name": f"harness-{g}-{i}", "group": g}
                 for g, c in names for i in range(c)]
    m = ProtocolManifest(
        harnesses=harnesses, model_backends=["backend-a", "backend-b", "backend-c"],
        runs_per_pair=20, scripted_tools=10, scripted_runs_per_tool=20,
        human_operators=12, sessions_per_human=2,
        negative_controls=["N1", "N2", "N3"], fabric_variants=3, held_out_fabric=True,
        balanced_assignment=True, common_task_pool=True, adversarial_tier1=True,
        adversarial_tier2=True, tier2_reports_capability_loss=True)
    return asdict(m)
