# Architecture

Five planes, four trust boundaries (paper §6, Figure 2). The blue return path (P4 → P1) is what makes the
fabric a **measurement instrument** instead of a passive trap.

```
 adversary ──▶ P1 Deception Fabric ──▶ P2 Sensor ──▶ P3 Normalize/Correlate ──▶ P4 Inference ──▶ P5 Response/Exchange
 (unknown)     ioaax.fabric            ioaax.sensor   ioaax.ingest + safe        indicators,        ioaax.ladder
               synthetic services,     match-before-  session join confidence,   scoring, probes    ioaax.export, emit
               honeytokens, prose      redact, no     untrusted-data tagging     (ioaax.probes)     IoAA-X, STIX, Sigma…
                  ▲                    secrets stored
                  └────────── stimulus selection, Eq. 10-11 / Alg. 1 ◀─────────────┘
```

| Boundary | Invariant | Implemented by |
|---|---|---|
| B1 | All adversary input untrusted. Sensor unprivileged, read-only, caps dropped, egress denied | `sensor.py`, `deploy/` |
| B2 | One-way, authenticated sensor → control plane. Sensor holds no datastore credential | `transport.py` |
| B3 | Captured content is data, never instruction. Model output schema-constrained and re-validated | `safe.py` |
| B4 | No response above R1 without a deterministic policy decision. Human approval above R3 (strict) | `ladder.py` |

P4 and P5 are separate so inference stays auditable: the **score** comes from evidence, the **action** from
score + policy, and the two decisions are logged separately.

## Data flow in this repo
`fabric build` → manifest + site → `sensor serve` → JSONL (ids and hashes only) → `ingest` rebuilds `Session`
(join confidence 0.75 transport, 0.90 with canary linkage, −0.10 if stitched over a gap) → `pipeline.analyze`
→ IoAA-X document → `validate` → `guardrails.review` → `ladder.decide` / `export.*`.

## Modeling, in one screen
Hypotheses {A, S, H, HA}. Per indicator `(p_a, λ)` ⇒ `p_s`, `p_h` derived. Eq. 1-4 weighted, correlation-discounted,
time-decayed log-evidence; Eq. 5-6 posterior and **AAS**; Eq. 7 composite alternative ¬A = {S, H}; Eq. 8 SPRT operating
points (not guarantees); Eq. 9 PPV. Gates only move prevalence. Censored indicators vanish from the sum.
