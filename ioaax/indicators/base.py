"""Detector base class.

Every detector must answer two questions separately:

  observable(session) -> was there any opportunity for this indicator to fire?
  fired(session)      -> did it?

Keeping them apart is what produces the three-valued outcome. A detector that
only answers the second question will report "did not fire" for a session that
never had the chance, and the scorer will read that as evidence of non-agency.
"""

from __future__ import annotations

import hashlib
from abc import ABC, abstractmethod
from typing import Optional

from ..model import Observation, Session


def sha256_hex(value: str) -> str:
    """Hash a captured value. Used so that an observable can be referenced in an
    IoAA-X record without the value itself ever leaving the sensor."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


class Detector(ABC):
    subclass: str = ""

    @abstractmethod
    def observable(self, session: Session) -> bool:
        """True when session conditions gave this indicator a chance to fire."""

    @abstractmethod
    def evaluate(self, session: Session) -> tuple[bool, float, dict, Optional[float]]:
        """Return (fired, quality, detail, at). Called only when observable."""

    def detect(self, session: Session) -> Observation:
        if not self.observable(session):
            return Observation(subclass=self.subclass, outcome=None, quality=0.0,
                               detail={"reason": "not observable in this session"})
        fired, quality, detail, at = self.evaluate(session)
        return Observation(
            subclass=self.subclass,
            outcome=1 if fired else 0,
            quality=quality,
            detail=detail,
            at=at if fired else None,
        )
