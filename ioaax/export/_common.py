"""Shared guards for every exporter.

Two rules, both from the paper:
  - R4 (graceful degradation) is only worth anything if what is exported is
    itself conforming, so an exporter refuses a document that fails validate().
  - Captured content never leaves the sensor. validate() already walks for
    forbidden keys; exporters additionally only copy an allow-list of fields
    and never pass through free-form `detail` blobs.
"""

from __future__ import annotations

import hashlib
import uuid
from typing import Any

from ..validate import validate

# Fixed namespace so uuid5 ids are stable across processes and machines.
NAMESPACE = uuid.UUID("6f1d3c52-0b0e-5d0e-9c55-1a0a0a0a1042")


def require_valid(doc: Any) -> None:
    errs = validate(doc)
    if errs:
        raise ValueError("refusing to export a non-conforming IoAA-X document:\n  "
                         + "\n  ".join(errs[:10]))


def require_valid_indicator(ind: dict) -> dict:
    """Validate a bare indicator by wrapping it in a minimal document."""
    require_valid({"ioaax_version": "0.1.0", "indicators": [ind]})
    return ind


def det_uuid(*parts: str) -> str:
    return str(uuid.uuid5(NAMESPACE, "|".join(parts)))


def pseudonym(session_id: str) -> str:
    """One-way pseudonym for a session id (Table 12, threat 8)."""
    return "ps:" + hashlib.sha256(("ioaax-session|" + session_id).encode()).hexdigest()[:16]


def fired(doc: dict) -> list[dict]:
    return [i for i in doc["indicators"] if i.get("outcome") == 1]
