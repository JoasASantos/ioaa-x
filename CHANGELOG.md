# Changelog

## 0.2.0 — 2026-12-30
Toolkit release. IoAA-X **format** stays 0.1.0 (additive only).
* Reference: paper DOI 10.20944/preprints202612.2561.v1, `CITATION.cff`, `docs/PAPER_MAP.md`, `docs/REFERENCES.md`.
* Taxonomy: all 32 indicators as data (`ioaax/taxonomy.py`); `ioaax catalog`.
* Detectors: 4 → 17 (the 13 added are exactly those with λ priors in the paper's Table 7).
* Harness Index integration (`ioaax/harnesses.py`, `data/`): population stats, reproducible Arm-1 cohort planning.
* Tooling: fabric generator + lint, sensor, ingest, signed transport, safe-analysis (B3), exporters (STIX, Sigma, MISP, SIEM, WAF, OpenC2),
  probe selection (Eq. 10-11, Alg. 1), response ladder, friction, calibration stats, protocol checker, false-positive guardrails.
* Validator: A7.1 can never carry a verdict alone (Table 11 mode 6).
* Claude Code skills (`.claude/skills/`), `CLAUDE.md`, docs, CI, container hardening.
* Demo numbers shifted (A2.1 now runs on the demo sessions); README updated.
