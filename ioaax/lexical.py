"""Character n-gram profiles for A7.2 (behavioral lexical fingerprint).

Pasquini et al. call the regularities in a model's free text its "accent"
(paper, Section 5.9, ref. [22]). A profile is a normalized character n-gram
frequency vector; similarity is cosine. This is deliberately the simplest
workable model: it is a stylometric baseline, not a model-family classifier.
"""

from __future__ import annotations

import math
from collections import Counter


def ngram_profile(text: str, n: int = 3) -> dict[str, float]:
    """Normalized char n-gram frequencies (L1) over whitespace-collapsed,
    lower-cased text. Empty or too-short input yields an empty profile."""
    t = " ".join(text.lower().split())
    if len(t) < n:
        return {}
    c = Counter(t[i:i + n] for i in range(len(t) - n + 1))
    total = sum(c.values())
    return {g: v / total for g, v in c.items()}


def cosine(p: dict[str, float], q: dict[str, float]) -> float:
    if not p or not q:
        return 0.0
    dot = sum(v * q.get(g, 0.0) for g, v in p.items())
    np_ = math.sqrt(sum(v * v for v in p.values()))
    nq = math.sqrt(sum(v * v for v in q.values()))
    return 0.0 if np_ == 0 or nq == 0 else dot / (np_ * nq)
