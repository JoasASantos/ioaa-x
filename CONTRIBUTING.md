# Contributing

Disagreement with the taxonomy is the point. Best contributions: **falsify** something (a negative-control run, a
measured λ, a case where an indicator fires on a benign cohort).

* Stdlib only; Python ≥ 3.10. `python3 -m unittest discover -s tests` must pass.
* New detector: follow `.claude/skills/ioaa-add-indicator/SKILL.md`. Positive + scripted-negative + human-negative + censored tests.
* Never add a λ that is not from the paper or from a published protocol run. State `p_a` priors as priors.
* No behavior that reaches outside the defender's perimeter (`docs/ETHICS.md`). Such PRs are closed.
* Keep README claims honest: no probabilities, no "detects AI agents" without the controls.
* Cite the preprint (`CITATION.cff`) and, for harness claims, the Offsec Harness Index primary reports.
