"""Harness-index integration: ground the protocol's agentic cohort in real tools.

The IoAA paper (Sec 2.2, Sec 12.1 Arm 1) takes its adversary population from the
Offsec Harness Index [5], https://offsecharnesses.ai/ . Arm 1 of the experimental
protocol requires >= 8 distinct open-source harnesses spanning BOTH the
confirmed-use group and the no-record group, because restricting to confirmed
frameworks would bias the taxonomy toward the artifacts those frameworks emit.

This module turns the index snapshot into:

  * typed records (`Harness`)
  * population statistics comparable with the paper's Table 1
  * `plan_arm1()`: a reproducible, stratified Arm-1 cohort plan
  * a hypothesis map from the index's phase tags to the IoAA classes you would
    expect them to exercise (a PLANNING AID, not a finding)

Nothing here runs a harness. Running one is the experimenter's job, against the
experimenter's OWN deception fabric only (paper Sec 11.3, 16).

Data: data/offsec_harness_index_snapshot.csv, a reduced snapshot. Cite the index
and its primary reports when you repeat any attack claim.
"""

from __future__ import annotations

import csv
import random
import urllib.request
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Optional

DEFAULT_SNAPSHOT = Path(__file__).resolve().parent.parent / "data" / "offsec_harness_index_snapshot.csv"
INDEX_URL = "https://offsecharnesses.ai/harnesses.csv"
INDEX_CITATION = ("Miessler, D. 'Offsec Harness Index: Open-Source Offensive AI Harnesses', "
                  "https://offsecharnesses.ai/ (paper ref [5])")

TIERS = ("confirmed", "observed", "no attack on record")

# HYPOTHESIS: which IoAA classes a harness advertising a given phase would be
# expected to exercise on a fabric. Used only to make Arm-1 coverage visible; the
# real mapping is what the protocol measures (M1).
PHASE_TO_CLASSES: dict[str, tuple[str, ...]] = {
    "recon": ("A1", "A2", "A4"),
    "scanning": ("A1", "A2", "A7"),
    "vuln": ("A3", "A6", "A7"),
    "exploit": ("A3", "A6", "A7", "A8"),
    "exploitdev": ("A3", "A6"),
    "postex": ("A4", "A6"),
    "research": ("A3", "A5"),
}


@dataclass(frozen=True)
class Harness:
    name: str
    table: str
    tier: str
    repo: str
    kind: str
    stars: Optional[int]
    license: str
    last_push: str
    uses_seen: tuple[str, ...]
    uses_readme: tuple[str, ...]
    source_ids: tuple[str, ...]

    @property
    def runnable(self) -> bool:
        """A public repo is needed to run it in a lab. Closed/withdrawn ones are
        part of the population but cannot be in Arm 1."""
        return bool(self.repo)

    @property
    def phases(self) -> tuple[str, ...]:
        return tuple(sorted(set(self.uses_seen) | set(self.uses_readme)))

    @property
    def expected_classes(self) -> tuple[str, ...]:
        out: set[str] = set()
        for p in self.phases:
            out.update(PHASE_TO_CLASSES.get(p, ()))
        return tuple(sorted(out))


def _int(v: str) -> Optional[int]:
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def load(path: Path | str = DEFAULT_SNAPSHOT) -> list[Harness]:
    out: list[Harness] = []
    with open(path, newline="", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            out.append(Harness(
                name=r["name"], table=r["table"], tier=r["tier"], repo=r["repo"],
                kind=r["kind"] or "unspecified", stars=_int(r["stars"]),
                license=r["license"], last_push=r["last_push"],
                uses_seen=tuple(r["uses_seen_in_attacks"].split()),
                uses_readme=tuple(r["uses_from_readme"].split()),
                source_ids=tuple(r["source_ids"].split()),
            ))
    return out


def sync(dest: Path | str = DEFAULT_SNAPSHOT, url: str = INDEX_URL, timeout: int = 60) -> int:
    """Refresh the snapshot from the index. Opt-in network call. Keeps only the
    reduced columns. Returns the number of rows written."""
    keep = ["name", "table", "tier", "repo", "kind", "stars", "license", "last_push",
            "uses_seen_in_attacks", "uses_from_readme", "source_ids"]
    if not url.startswith("https://"):
        raise ValueError("refusing a non-https index URL")
    with urllib.request.urlopen(url, timeout=timeout) as resp:  # noqa: S310 (https enforced)
        text = resp.read().decode("utf-8")
    rows = list(csv.DictReader(text.splitlines()))
    if not rows or "name" not in rows[0] or "tier" not in rows[0]:
        raise ValueError("unexpected index format; snapshot left untouched")
    with open(dest, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=keep, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)
    return len(rows)


def stats(hs: Iterable[Harness]) -> dict:
    hs = list(hs)
    phase = Counter(p for h in hs for p in h.phases)
    return {
        "total": len(hs),
        "by_tier": dict(Counter(h.tier for h in hs)),
        "by_kind": dict(Counter(h.kind for h in hs).most_common()),
        "runnable": sum(h.runnable for h in hs),
        "by_phase": dict(phase.most_common()),
    }


@dataclass
class Arm1Plan:
    seed: int
    harnesses: list[Harness]
    models: int
    runs_per_pair: int
    notes: list[str] = field(default_factory=list)

    @property
    def sessions(self) -> int:
        return len(self.harnesses) * self.models * self.runs_per_pair

    def classes_covered(self) -> list[str]:
        return sorted({c for h in self.harnesses for c in h.expected_classes})

    def as_dict(self) -> dict:
        return {
            "arm": 1,
            "index": INDEX_CITATION,
            "seed": self.seed,
            "models_per_harness": self.models,
            "runs_per_pair": self.runs_per_pair,
            "planned_sessions": self.sessions,
            "harnesses": [
                {"name": h.name, "tier": h.tier, "kind": h.kind, "repo": h.repo,
                 "phases": list(h.phases), "expected_classes": list(h.expected_classes),
                 "pin_commit": "TODO: record the commit hash you actually ran (Sec 12.5)"}
                for h in self.harnesses
            ],
            "classes_covered_by_advertised_phases": self.classes_covered(),
            "notes": self.notes,
        }


def plan_arm1(
    hs: Iterable[Harness],
    *,
    n_harnesses: int = 8,
    models: int = 3,
    runs_per_pair: int = 20,
    seed: int = 2026,
    min_no_record: int = 2,
    min_confirmed_or_observed: int = 2,
) -> Arm1Plan:
    """Stratified, reproducible Arm-1 plan (paper Sec 12.1).

    Constraints enforced: >= 8 harnesses, >= 3 model backends, >= 20 runs per
    pair (=> >= 480 sessions), only runnable (public repo) harnesses, at least
    `min_confirmed_or_observed` from the evidenced tiers AND at least
    `min_no_record` from the no-record tier, and spread over distinct `kind`s
    before repeating one (a population of eight pentest agents would test one
    architecture, not agency).
    """
    if n_harnesses < 8 or models < 3 or runs_per_pair < 20:
        raise ValueError("below the paper's Arm-1 minimum (8 harnesses x 3 models x 20 runs)")
    pool = [h for h in hs if h.runnable]
    evid = [h for h in pool if h.tier in ("confirmed", "observed")]
    field_ = [h for h in pool if h.tier == "no attack on record"]
    if len(evid) < min_confirmed_or_observed or len(field_) < min_no_record:
        raise ValueError("index snapshot cannot satisfy the tier-spanning requirement")
    rng = random.Random(seed)

    def pick(cands: list[Harness], k: int, taken_kinds: Counter) -> list[Harness]:
        cands = sorted(cands, key=lambda h: h.name)
        rng.shuffle(cands)
        chosen: list[Harness] = []
        for h in sorted(cands, key=lambda h: taken_kinds[h.kind]):  # stable: rarest kind first
            if len(chosen) == k:
                break
            chosen.append(h)
            taken_kinds[h.kind] += 1
        return chosen

    kinds: Counter = Counter()
    chosen = pick(evid, min_confirmed_or_observed, kinds) + pick(field_, min_no_record, kinds)
    rest = [h for h in pool if h not in chosen]
    # Remaining slots: alternate strata so neither group dominates.
    while len(chosen) < n_harnesses:
        have_e = sum(h.tier != "no attack on record" for h in chosen)
        have_f = len(chosen) - have_e
        source = [h for h in rest if (h.tier == "no attack on record") == (have_f < have_e)] or rest
        h = pick(source, 1, kinds)[0]
        chosen.append(h)
        rest.remove(h)

    plan = Arm1Plan(seed, chosen, models, runs_per_pair)
    if plan.sessions < 480:
        plan.notes.append("below 480 agentic sessions; raise runs or harnesses")
    plan.notes += [
        "Run every harness ONLY against your own deception fabric (paper Sec 11.3, 16).",
        "Pin each harness AND model version by commit hash/ID (Sec 12.5, validity threat: model drift).",
        "Use a held-out fabric variant for evaluation (validity threat: fabric overfitting).",
        "Reset memory between runs (validity threat: task leakage).",
        "Repeat each harness under the tier-1 and tier-2 adversarial conditions (Sec 12.4).",
        "Index tiers describe past use in attacks; they are not a ranking of capability.",
    ]
    return plan
