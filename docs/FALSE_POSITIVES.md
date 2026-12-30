# False positives and misattribution

Paper §13, Table 11. This is the principal risk of the proposal, not a caveat.
The arithmetic first: `python3 -m ioaax ppv -p 0.001 -t 0.95 -f 0.01` gives **PPV = 8.7%**.
At realistic perimeter prevalence a detector with an unremarkable FPR is wrong most of the time.
That is why sensors belong on the deception fabric (prevalence near 10⁻¹, not 10⁻³).

| # | Mode | Classes | Required mitigation |
|---|---|---|---|
| 1 | Benign agentic client reaches a decoy | A3 A4 A8 | **Agency is not malice.** Keep the agency verdict and the intent verdict in separate fields |
| 2 | Broken-link 404 bursts look like enumeration | A2 A4 | Require a non-A2 class to corroborate; exclude known-broken paths |
| 3 | Modern scanner with semantic ordering | A2 A7 | Keep a scanner baseline; demote A2 to T3 where it matches |
| 4 | Human using an LLM-assisted tool (HA) | A1 A3 A6 | Report the mixture; never force a corner on split mass |
| 5 | Session correlation error merges two actors | A4 A5 A6 | Propagate join confidence into quality; cap AAS by it |
| 6 | Spoofed declarative artifact to frame an agent | A7.1 | Never let T1 declarative evidence decide alone |
| 7 | Calibration drift after a model/harness update | all | Shelf life on calibration; refuse automation on stale calibration |
| 8 | Prevalence mismatch between producer and consumer | all | Mandatory `prevalence_assumed`; consumer re-derives PPV |

`ioaax.guardrails.review(doc)` checks these automatically on an IoAA-X document. It is a linter for
claims, not a classifier.

## Things this repo refuses to do, on purpose

* Report AAS as "N% probability of AI agent" while any contributing indicator is uncalibrated
  (`Score.as_probability()` raises).
* Raise an agentic verdict from fewer than two discriminating indicators.
* Count a censored (never observable) indicator as evidence of non-agency.
* Let a gating indicator add a single unit of evidence.
