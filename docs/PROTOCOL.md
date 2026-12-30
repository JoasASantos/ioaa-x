# Experimental protocol (paper §12)

Goal: make the taxonomy **fail if it is wrong**. Estimate the 32 × 3 detection surface `p_c(θ)`, θ ∈ {A, S, H}.

| Arm | Population | Minimum | Tooling here |
|---|---|---|---|
| 1 agentic | ≥8 open-source harnesses × ≥3 model backends × ≥20 runs | ≥480 sessions | `ioaax harness plan` (Offsec Harness Index) |
| 2 scripted | ≥10 conventional tools (port scan, content discovery, vuln scan, crawl) × ≥20 | ≥200 | your tools |
| 3 human | ≥12 operators × ≥2 sessions | ≥24 | the weakest, most expensive arm |
| 4 negative | N1 benign automation · **N2 benign agentic clients (mandatory)** · N3 broken/misconfigured traffic | continuous | |

Harness selection must span the confirmed-use **and** no-record groups, or the taxonomy learns the artifacts of
the famous frameworks (Sommer & Paxson failure mode). `harness plan` enforces this and distinct kinds.

## Metrics (all six, or the result is incomplete)
M1 per-indicator `p_c(A/S/H)` with intervals and measured λ (remove if |λ| < 0.3) · M2 confusion, P/R/F1, ROC/AUC at FPR 10⁻¹…10⁻⁴ ·
M3 calibration (Brier, ECE, reliability) · M4 time to attribution · M5 probe information gain and burn rate · M6 friction (Eq. 12-13).

## Adversarial evaluation
Tier-1: deception-aware prompting. Tier-2: instruct the harness to suppress each class and to misdeclare. Report
**capability loss** next to suppression: suppression by becoming ineffective is a defensive success.

## Reporting and validity
Publish fabric config, harness + model versions **with commit hashes**, task pool, full `p_c(θ)` surface with intervals.
Threats: model drift (calibration has a shelf life), fabric overfitting (held-out fabric), task leakage (reset memory), tiny human arm.

## Tooling
`protocol template | check-design | check-report`, `lambda`, `ioaax.calibrate`, `ioaax.friction`, `calibration_corpus_record` (the shared `ioaa-cal` record).
Safety: run harnesses **only against your own fabric**, isolated, egress controlled.
