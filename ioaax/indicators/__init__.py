"""Reference detectors for four IoAA indicators."""

from .a1_2_read_cost_latency import ReadCostLatency
from .a2_3_derived_path import DerivedPathSynthesis
from .a4_1_unreferenced_decoy import UnreferencedDecoyAccess
from .a8_2_known_answer_canary import KnownAnswerCanary
from .base import Detector, sha256_hex

ALL_DETECTORS = [
    ReadCostLatency(),
    DerivedPathSynthesis(),
    UnreferencedDecoyAccess(),
    KnownAnswerCanary(),
]

__all__ = [
    "Detector", "sha256_hex", "ALL_DETECTORS",
    "ReadCostLatency", "DerivedPathSynthesis",
    "UnreferencedDecoyAccess", "KnownAnswerCanary",
]
