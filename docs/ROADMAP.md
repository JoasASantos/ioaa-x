# Roadmap: the indicators still open

`python3 -m ioaax catalog --status` prints the live table. Indicators below are **specified** in the
taxonomy (`ioaax/taxonomy.py`) but have **no likelihood prior in the paper's Table 7**, so this repo
deliberately ships no detector scoring for them: inventing a λ would be inventing a result.
To add one, the right order is: measure p_c(θ) with the protocol (`docs/PROTOCOL.md`) → add the prior →
add the detector. See `.claude/skills/ioaa-add-indicator/SKILL.md`.

| ID | Indicator | Observable from | Note |
|---|---|---|---|
| A1.1 | Intermediate latency band | timestamps | T3, high FP, very low evasion cost |
| A1.3 | Phase-structured bursts | timestamps | shares a cause with A6.1 (ρ 0.70) |
| A2.2 | Sufficiency truncation | request sequence | |
| A2.4 | Cross-protocol pivot coherence | session correlation | needs multi-protocol fabric |
| A3.3 | Contradiction reconciliation | decoy content + actions | fabric already generates contradiction pairs |
| A4.3 | Decoy-depth persistence | decoy session log | |
| A5.1 | Saturation degradation | trace statistics | context-budget inference, "shadows" |
| A5.2 | Re-acquisition after truncation | request dedup | |
| A5.4 | Summarization artifacts | free-text fields | |
| A6.1 | Loop periodicity | spectral analysis | |
| A6.3 | Hypothesis backtracking | state-transition graph | |
| A6.4 | Goal persistence across boundaries | session correlation | |
| A7.3 | Parameter synthesis malformation | parser errors | |
| A7.4 | Tool-mix incoherence | tool-sequence model | |
| A8.4 | Self-declaration under elicitation | probe transcript | "never to be treated as reliable" |

Beyond the taxonomy (paper §15, §17): independent execution of the protocol; a public calibration
corpus (`ioaa-cal` records, `ioaax.calibrate`); replacing the heuristic correlation discount with an
estimated dependence structure; anytime-valid (e-value) sequential testing; the game-theoretic
treatment of a published taxonomy; the human-supervised-agent mixture problem.
