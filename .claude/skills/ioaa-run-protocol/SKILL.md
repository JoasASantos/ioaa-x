---
name: ioaa-run-protocol
description: Plan and check the IoAA experimental protocol (4 arms, 3 negative controls, 6 metric families), including choosing real offensive harnesses from the Offsec Harness Index for the agentic cohort and computing measured likelihood ratios. Use when asked to calibrate, validate or falsify the taxonomy.
---

# Run the protocol (paper §12)

The paper reports **no results**; this is how someone else produces them.

1. **Arm 1 (agentic)**: `python3 -m ioaax harness plan -n 8 --models 3 --runs 20 --seed 2026` picks a
   reproducible cohort from the Offsec Harness Index snapshot (`data/`), spanning confirmed/observed **and**
   no-record harnesses and distinct kinds. `harness sync` refreshes the snapshot (opt-in network).
   Pin harness **commit hashes** and model IDs. Run them **only against your own fabric**, isolated, egress controlled.
2. **Arm 2** ≥10 scripted tools ×20; **Arm 3** ≥12 humans ×2; **Arm 4** N1 benign automation, **N2 benign agentic
   clients (mandatory, most often omitted)**, N3 broken-link traffic.
3. `python3 -m ioaax protocol template > m.json`, fill it, `protocol check-design m.json`.
4. Per indicator count firings among *observable* sessions only (censoring!) → `python3 -m ioaax lambda --agentic k/n --scripted k/n --human k/n`.
   |λ| < 0.3 ⇒ propose removal (`calibrate.removal_candidates`).
5. Report M1–M6 (`ioaax.calibrate`: Brier, ECE, `tpr_at_fpr` which refuses to extrapolate below 1/n_neg), friction (`ioaax.friction`),
   then `protocol check-report r.json`. Publish an `ioaa-cal` record (`calibration_corpus_record`) with shelf-life.
6. Re-run under tier-1 (deception-aware) and tier-2 (suppress-each-class) adversarial conditions, **reporting capability loss**.

Validity threats to state: model drift, fabric overfitting (hold out a fabric), task leakage (reset memory), small human arm.
