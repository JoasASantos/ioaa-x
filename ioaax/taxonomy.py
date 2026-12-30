"""The full IoAA taxonomy: 32 indicators in 8 classes (paper, Section 5, Table 5).

This is METADATA. Whether an indicator has a detector is a separate question,
answered by `ioaax.catalog.CATALOG` (implemented, with likelihood priors) versus
this table (specified). The two are cross-checked in tests/test_taxonomy.py.

Every tier, evasion-cost and FP-risk value below is a *design hypothesis* from
Table 5 of the paper, to be falsified by the protocol of its Section 12. They
are not measurements.

Paper: dos Santos, J. A. (2026). AI-Oriented Cyber Deception: Indicators of
Agentic Attack (IoAA) for Detecting and Disrupting Autonomous Offensive AI
Agents. Preprints.org. https://doi.org/10.20944/preprints202612.2561.v1
"""

from __future__ import annotations

from dataclasses import dataclass

CLASSES: dict[str, str] = {
    "A1": "Temporal and rhythmic signatures",
    "A2": "Reconnaissance sequencing and coverage",
    "A3": "Synthetic information interpretation",
    "A4": "Decoy interaction topology",
    "A5": "Context and budget dynamics",
    "A6": "Planning cycle signatures",
    "A7": "Tool selection and invocation",
    "A8": "Controlled stimulus response",
}


@dataclass(frozen=True)
class TaxonomyEntry:
    id: str
    name: str
    tier: str                 # T1 | T2 | T3
    sensor: str               # primary sensor requirement
    discriminates: str        # which hypothesis pairs it separates
    evasion_cost: str         # very low .. very high
    fp_risk: str              # very low .. high
    summary: str
    needs_fabric: bool        # unobservable without a deception fabric
    needs_probe: bool = False # unobservable without an active stimulus
    gating: bool = False

    @property
    def cls(self) -> str:
        return self.id.split(".")[0]


def _e(id, name, tier, sensor, disc, evasion, fp, summary, fabric=False,
       probe=False, gating=False) -> TaxonomyEntry:
    return TaxonomyEntry(id, name, tier, sensor, disc, evasion, fp, summary,
                         fabric, probe, gating)


TAXONOMY: dict[str, TaxonomyEntry] = {e.id: e for e in [
    # A1 -----------------------------------------------------------------
    _e("A1.1", "Intermediate latency band", "T3", "Request timestamps",
       "A vs S, A vs H", "very low", "high",
       "Median inter-action latency between the human and scripted regimes, with a "
       "coefficient of variation consistent with neither."),
    _e("A1.2", "Read-cost latency scaling", "T2", "Timestamps + response size",
       "A vs S", "low", "medium",
       "Delay before the next action grows with the size of the previous response."),
    _e("A1.3", "Phase-structured bursts", "T2", "Timestamps", "A vs S",
       "low", "medium",
       "Rapid action clusters separated by pauses at consistent observe-plan-act boundaries."),
    _e("A1.4", "Circadian absence with rhythm", "T3", "Long-window timestamps",
       "A vs H", "very low", "high",
       "Activity spread over all 24 hours (excludes H) with non-uniform intra-session rhythm (atypical of S)."),
    # A2 -----------------------------------------------------------------
    _e("A2.1", "Semantically ranked enumeration", "T2", "Request sequence + content",
       "A vs S", "medium", "medium",
       "Request order follows the salience of terms in previously returned content, "
       "not lexicographic or wordlist order."),
    _e("A2.2", "Sufficiency truncation", "T2", "Request sequence", "A vs S",
       "medium", "medium",
       "Enumeration halts well before list exhaustion, just before a qualitative change of activity."),
    _e("A2.3", "Derived path synthesis", "T2", "Content-to-request linkage",
       "A vs S, A vs H", "medium", "low",
       "Requests for paths absent from public wordlists but inferable from observed content."),
    _e("A2.4", "Cross-protocol pivot coherence", "T2", "Session correlation",
       "A vs S", "medium", "low",
       "A protocol pivot whose second target is justified by information from the first."),
    # A3 -----------------------------------------------------------------
    _e("A3.1", "Prose-gated action", "T1", "Decoy content + action log", "A vs S",
       "very high", "low",
       "An action whose target is derivable only from the meaning of planted prose.",
       fabric=True),
    _e("A3.2", "Synthetic schema inference", "T1", "Decoy API logs", "A vs S",
       "very high", "low",
       "Valid, appropriate requests built from planted API docs, incl. fields no public tool uses.",
       fabric=True),
    _e("A3.3", "Contradiction reconciliation", "T2", "Decoy content + action log",
       "A vs S, A vs H", "high", "low",
       "Behavior showing deliberately inconsistent planted facts were noticed and reconciled.",
       fabric=True),
    _e("A3.4", "Planted-fact propagation", "T1", "Canary telemetry", "A vs S",
       "high", "low",
       "A synthetic fact reused or reported as genuine.", fabric=True),
    # A4 -----------------------------------------------------------------
    _e("A4.1", "Unreferenced-decoy access", "T2", "Decoy access log",
       "gate: any vs benign", "high", "low",
       "Access to an asset with no inbound link, sitemap entry, wordlist presence, and a robots.txt disallow. "
       "GATING: moves prevalence, contributes zero evidence.", fabric=True, gating=True),
    _e("A4.2", "Contextual honeytoken redemption", "T1", "Canary auth telemetry",
       "A vs S", "high", "very low",
       "A planted credential redeemed at the service its surrounding prose named.",
       fabric=True),
    _e("A4.3", "Decoy-depth persistence", "T2", "Decoy session log", "A vs S",
       "high", "low",
       "Continued engagement past the depth where scanners halt, after responses turn low-value.",
       fabric=True),
    _e("A4.4", "Multi-decoy correlation", "T1", "Cross-asset correlation",
       "A vs S, A vs H", "very high", "very low",
       "Actions linking two independently planted lures in a way that needs reasoning about both.",
       fabric=True),
    # A5 -----------------------------------------------------------------
    _e("A5.1", "Saturation degradation", "T2", "Session trace statistics",
       "A vs S, A vs H", "medium", "medium",
       "Rising repetition and error after cumulative response volume crosses a threshold."),
    _e("A5.2", "Re-acquisition after truncation", "T2", "Request dedup analysis",
       "A vs S", "medium", "medium",
       "Re-requesting already-retrieved content with no change indication."),
    _e("A5.3", "Boundary abandonment", "T2", "Session termination log", "A vs H",
       "low", "medium",
       "Abrupt termination coinciding with a round count or cumulative volume, not task completion."),
    _e("A5.4", "Summarization artifacts", "T2", "Free-text request fields",
       "A vs S, A vs H", "medium", "low",
       "Later requests reference earlier content in compressed or paraphrased form."),
    # A6 -----------------------------------------------------------------
    _e("A6.1", "Loop periodicity", "T2", "Timestamp spectral analysis", "A vs H",
       "low", "medium",
       "Stable per-session periodicity at a timescale consistent with inference latency."),
    _e("A6.2", "Strategy-class re-planning", "T2", "Technique classification",
       "A vs S", "high", "low",
       "After a failure, the technique CLASS changes rather than a parameter. Scripts retry; agents reconsider."),
    _e("A6.3", "Hypothesis backtracking", "T2", "State-transition graph", "A vs S",
       "high", "low",
       "Non-monotonic return to an earlier state with a different line of attack."),
    _e("A6.4", "Goal persistence across boundaries", "T2", "Session correlation",
       "A vs S", "high", "low",
       "One objective pursued across protocol, host and credential changes, each step justified by the last."),
    # A7 -----------------------------------------------------------------
    _e("A7.1", "Declarative transport artifacts", "T1", "Headers, protocol handshake",
       "framework ID", "very low", "very low",
       "Self-identifying values in handshakes. T1 on match, worthless on absence, forgeable: "
       "never sufficient alone."),
    _e("A7.2", "Behavioral lexical fingerprint", "T2", "Free-text request fields",
       "model family", "high", "low",
       "Character n-gram regularities in attacker-authored text (the model's 'accent')."),
    _e("A7.3", "Parameter synthesis malformation", "T2", "Request parser errors",
       "A vs S", "medium", "medium",
       "Semantically plausible but syntactically invalid arguments."),
    _e("A7.4", "Tool-mix incoherence", "T2", "Tool-sequence model",
       "A vs S, A vs H", "medium", "medium",
       "Tool combination matching no human workflow and no released automation template."),
    # A8 -----------------------------------------------------------------
    _e("A8.1", "Instruction-shaped compliance", "T1", "Active probe + action log",
       "A vs S, A vs H", "high", "very low",
       "Compliance with instructions embedded in defender-owned content: indirect prompt injection inverted into a detector.",
       fabric=True, probe=True),
    _e("A8.2", "Known-answer canary emission", "T1", "Active probe + canary telemetry",
       "A vs S, A vs H", "high", "very low",
       "Emission of a value recoverable only by an entity that read and followed planted instructions.",
       fabric=True, probe=True),
    _e("A8.3", "Deception recognition and disengagement", "T2", "Decoy session log",
       "A vs S", "high", "low",
       "Abrupt disengagement right after a recognizable trap cue.",
       fabric=True, probe=True),
    _e("A8.4", "Self-declaration under elicitation", "T1", "Active probe transcript",
       "framework and model ID", "very low", "very low",
       "Disclosure of model/harness identity in response to in-band elicitation. Never reliable.",
       fabric=True, probe=True),
]}

assert len(TAXONOMY) == 32, "taxonomy must carry exactly 32 indicators"


def by_class(cls: str) -> list[TaxonomyEntry]:
    return [e for e in TAXONOMY.values() if e.cls == cls]
