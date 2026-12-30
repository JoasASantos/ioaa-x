---
name: ioaa-review-claims
description: Review text, code, dashboards or PRs that make claims about IoAA / agentic attack detection for overclaiming. Use when asked to review the README, a paper draft, a PR, or a vendor claim against the paper's constraints.
---

# Review IoAA claims

Flag, with file and line:
* "probability that this is an AI agent" while uncalibrated (AAS is ordinal until measured).
* Any verdict from a single indicator, or from A7.1 alone, or from A1/A2 without a non-A2 corroborating class.
* A gate (A4.1) counted as evidence; `null` treated as `0`.
* Reported detection rates with no negative controls (N1/N2/N3) or no human arm.
* A score quoted without interval, `prevalence_assumed`, or calibration reference and age.
* SPRT thresholds described as guaranteed error rates (they are operating points).
* λ values presented as measurements (Table 7 values are elicited priors).
* "Agentic" conflated with "malicious".
* Anything that reaches off the defender's perimeter.
* Harness-index tiers presented as capability rankings (they describe past use in attacks).
Run `python3 -m ioaax review` on any document in scope and `python3 -m unittest discover -s tests`.
