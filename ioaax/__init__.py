"""IoAA-X reference implementation.

A reference implementation of Indicators of Agentic Attack (IoAA) and the
IoAA-X interchange format, accompanying the paper "AI-Oriented Cyber Deception:
Indicators of Agentic Attack (IoAA) for Detecting and Disrupting Autonomous
Offensive AI Agents".

This is a specification artifact, not a production detector. Every likelihood
ratio in the default catalog is an elicited design prior published so that it
can be falsified. The scorer will refuse to describe its output as a
probability until those priors are replaced by measurements.
"""

__version__ = "0.1.0"
IOAAX_VERSION = "0.1.0"

from .model import (  # noqa: E402
    Event, Hypothesis, IndicatorSpec, Observation, Probe, Role, Session, Tier,
)
from .pipeline import analyze, observe  # noqa: E402
from .scoring import Score, ppv, score, sprt_thresholds  # noqa: E402
from .validate import ValidationError, assert_valid, validate  # noqa: E402

__all__ = [
    "__version__", "IOAAX_VERSION",
    "Event", "Probe", "Session", "Observation", "IndicatorSpec",
    "Role", "Tier", "Hypothesis",
    "observe", "analyze",
    "score", "Score", "ppv", "sprt_thresholds",
    "validate", "assert_valid", "ValidationError",
]
