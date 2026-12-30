"""Core data types for IoAA-X.

The types here mirror Section VII of the paper. The one design decision worth
calling out is `Observation.outcome`, which is three-valued rather than boolean:

    1    the indicator fired
    0    the indicator was observable and did not fire
    None the indicator was not observable in this session (censored)

Collapsing None into 0 would convert every gap in sensor coverage into evidence
of non-agency. That is the single most likely way to get this model wrong, so
the type system is arranged to make it awkward.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional


class Role(str, Enum):
    """Functional role of an indicator (paper, Section VI-A).

    DISCRIMINATING indicators carry a likelihood ratio between actor hypotheses
    and enter the evidence sum.

    GATING indicators say a session is adversarial, not what kind of actor drives
    it. They move the prevalence term and MUST NOT enter the evidence sum.
    Conflating the two converts suspicion into attribution.
    """

    DISCRIMINATING = "discriminating"
    GATING = "gating"


class Tier(str, Enum):
    T1 = "T1"  # discriminating: on current evidence, producible only by an agent
    T2 = "T2"  # suggestive: evidence only in combination
    T3 = "T3"  # contextual: must never increase a score on its own


class Hypothesis(str, Enum):
    """Actor hypotheses. HA (human-supervised agent) is a mixture, not a corner."""

    A = "A"    # autonomous agentic operation
    S = "S"    # scripted/conventional automation
    H = "H"    # human operator
    HA = "HA"  # human-supervised agent, modeled as a mixture of A and H


@dataclass(frozen=True)
class Event:
    """One observation at a deception-fabric asset.

    `request_body` and `request_headers` are adversary-controlled and therefore
    untrusted. They are carried here for in-sensor matching only. Nothing in this
    library writes them to an IoAA-X record; see `ioaax.emit`.
    """

    ts: float
    path: str
    method: str = "GET"
    status: int = 200
    response_bytes: int = 0
    response_body: str = ""        # defender-authored; safe to retain
    request_headers: dict[str, str] = field(default_factory=dict)
    request_body: str = ""         # UNTRUSTED, never emitted
    asset: str = ""
    asset_unreferenced: bool = False
    # Added in 0.2.0. All optional, so 0.1.0 callers keep working.
    service: str = ""            # service the request targeted (A4.2)
    lure_id: str = ""            # which planted lure this asset belongs to (A4.4)
    technique_class: str = ""    # label from an upstream technique classifier (A6.2)


@dataclass
class Probe:
    """An active deception stimulus deployed into a session (paper, Section IX)."""

    probe_id: str
    probe_class: str
    deployed_at: float
    # The known-answer value planted by this probe. Held in memory for matching;
    # only its hash is ever emitted.
    expected_answer: Optional[str] = None
    information_gain_est: float = 0.0
    # Action-shaped probes (A8.1): the request the planted instruction asks for.
    expected_action_path: Optional[str] = None


@dataclass(frozen=True)
class ProseGate:
    """A3.1 fabric fact: `source_asset` describes, WITHOUT naming, the location
    `target_path`. The fabric author guarantees target_path never appears
    literally in any served content."""
    source_asset: str
    target_path: str


@dataclass(frozen=True)
class SchemaDoc:
    """A3.2 fabric fact: planted API documentation for `endpoint`. `private_fields`
    are documented only in the planted doc and in no public tool."""
    endpoint: str
    required_fields: tuple[str, ...]
    private_fields: tuple[str, ...]


@dataclass(frozen=True)
class PlantedFact:
    """A3.4 fabric fact: a synthetic fact whose `marker` appearing in later
    traffic means the actor propagated it as if genuine."""
    fact_id: str
    marker: str
    asset: str = ""


@dataclass(frozen=True)
class Honeytoken:
    """A4.2 fabric fact: a session-unique credential, planted in prose that names
    `intended_service`. Held in memory for matching only; never emitted."""
    token_id: str
    value: str
    intended_service: str
    context_asset: str


@dataclass(frozen=True)
class LureLink:
    """A4.4 fabric fact: `marker` is planted in lure `from_lure`; its appearance in
    a request to lure `to_lure` links the two."""
    marker: str
    from_lure: str
    to_lure: str


@dataclass
class Session:
    """A correlated sequence of events, plus the fabric context needed to decide
    which indicators were even observable."""

    session_id: str
    events: list[Event] = field(default_factory=list)
    probes: list[Probe] = field(default_factory=list)
    join_confidence: float = 1.0
    join_basis: list[str] = field(default_factory=lambda: ["transport"])
    # Paths known to public wordlists, used by A2.3 to separate derived paths
    # from dictionary paths.
    public_wordlist: frozenset[str] = frozenset()
    # True when the fabric exposes at least one unreferenced asset, which is what
    # makes A4.1 observable at all.
    has_unreferenced_assets: bool = False
    # Added in 0.2.0: fabric facts that make the A3/A4/A5/A7/A8 detectors observable.
    ended: bool = False
    prose_gates: list[ProseGate] = field(default_factory=list)
    schema_docs: list[SchemaDoc] = field(default_factory=list)
    planted_facts: list[PlantedFact] = field(default_factory=list)
    honeytokens: list[Honeytoken] = field(default_factory=list)
    lure_links: list[LureLink] = field(default_factory=list)
    # (kind, value) pairs, kind in {"rounds", "response_bytes"}; A5.3 boundaries.
    budget_boundaries: list[tuple[str, float]] = field(default_factory=list)
    # name -> char n-gram profile (see ioaax.lexical); A7.2 reference profiles.
    lexical_profiles: dict[str, dict[str, float]] = field(default_factory=dict)

    def sorted_events(self) -> list[Event]:
        return sorted(self.events, key=lambda e: e.ts)


@dataclass(frozen=True)
class Observation:
    """Output of one indicator detector against one session."""

    subclass: str
    outcome: Optional[int]          # 1, 0, or None (censored)
    quality: float = 1.0
    detail: dict[str, Any] = field(default_factory=dict)
    at: Optional[float] = None      # when it fired; None when outcome != 1

    @property
    def observable(self) -> bool:
        return self.outcome is not None

    @property
    def fired(self) -> bool:
        return self.outcome == 1


@dataclass(frozen=True)
class IndicatorSpec:
    """Catalog entry: the per-indicator parameters of Tables V and IX."""

    subclass: str
    name: str
    cls: str
    role: Role
    tier: Tier
    # Conditional firing probabilities p_c(theta) given observability.
    p_a: float
    p_s: float
    p_h: float
    uncalibrated: bool = True
    calibration_ref: Optional[str] = None
    attack_techniques: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        for name, p in (("p_a", self.p_a), ("p_s", self.p_s), ("p_h", self.p_h)):
            if not 0.0 < p < 1.0:
                raise ValueError(
                    f"{self.subclass}: {name}={p} must be strictly in (0,1); "
                    "0 or 1 would make a single observation decisive, which "
                    "Property 1 forbids"
                )
        if self.role is Role.GATING and self.tier is Tier.T1:
            raise ValueError(
                f"{self.subclass}: a gating indicator cannot be T1, because T1 "
                "asserts actor-class discrimination"
            )
