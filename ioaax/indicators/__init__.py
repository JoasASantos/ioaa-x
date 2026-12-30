"""Reference detectors for 17 IoAA indicators (16 discriminating, 1 gating)."""

from .a1_2_read_cost_latency import ReadCostLatency
from .a1_4_circadian_rhythm import CircadianRhythm
from .a2_1_semantic_enumeration import SemanticEnumeration
from .a2_3_derived_path import DerivedPathSynthesis
from .a3_1_prose_gated_action import ProseGatedAction
from .a3_2_schema_inference import SyntheticSchemaInference
from .a3_4_planted_fact_propagation import PlantedFactPropagation
from .a4_1_unreferenced_decoy import UnreferencedDecoyAccess
from .a4_2_honeytoken_redemption import ContextualHoneytokenRedemption
from .a4_4_multi_decoy_correlation import MultiDecoyCorrelation
from .a5_3_boundary_abandonment import BoundaryAbandonment
from .a6_2_strategy_replanning import StrategyReplanning
from .a7_1_declarative_artifacts import DeclarativeArtifacts, load_signatures
from .a7_2_lexical_fingerprint import LexicalFingerprint
from .a8_1_instruction_compliance import InstructionCompliance
from .a8_2_known_answer_canary import KnownAnswerCanary
from .a8_3_deception_disengagement import DeceptionDisengagement
from .base import Detector, sha256_hex

ALL_DETECTORS = [
    # 0.1.0 reference four (order is stable)
    ReadCostLatency(),
    DerivedPathSynthesis(),
    UnreferencedDecoyAccess(),
    KnownAnswerCanary(),
    # 0.2.0
    CircadianRhythm(),
    SemanticEnumeration(),
    ProseGatedAction(),
    SyntheticSchemaInference(),
    PlantedFactPropagation(),
    ContextualHoneytokenRedemption(),
    MultiDecoyCorrelation(),
    BoundaryAbandonment(),
    StrategyReplanning(),
    DeclarativeArtifacts(),
    LexicalFingerprint(),
    InstructionCompliance(),
    DeceptionDisengagement(),
]

__all__ = [
    "Detector", "sha256_hex", "ALL_DETECTORS", "load_signatures",
    "ReadCostLatency", "DerivedPathSynthesis",
    "UnreferencedDecoyAccess", "KnownAnswerCanary",
    "CircadianRhythm", "SemanticEnumeration", "ProseGatedAction",
    "SyntheticSchemaInference", "PlantedFactPropagation",
    "ContextualHoneytokenRedemption", "MultiDecoyCorrelation",
    "BoundaryAbandonment", "StrategyReplanning", "DeclarativeArtifacts",
    "LexicalFingerprint", "InstructionCompliance", "DeceptionDisengagement",
]
