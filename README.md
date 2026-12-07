# IoAA-X

Reference implementation of **Indicators of Agentic Attack (IoAA)** and the
**IoAA-X** interchange format.

Companion artifact to the paper *AI-Oriented Cyber Deception: Indicators of
Agentic Attack (IoAA) for Detecting and Disrupting Autonomous Offensive AI
Agents*.

<https://github.com/JoasASantos/ioaa-x>

```
IoC   evidence of compromise          what was used
IoA   behavior associated with attack what was done
IoAA  behavioral evidence that the    what kind of entity is acting
      operator is an autonomous
      reasoning system
```

## What this is, and what it is not

This is a **specification artifact**. It exists so the format can be validated,
the scoring model can be checked against the paper, and the taxonomy can be
falsified by someone other than its author.

It is **not a production detector**. Every likelihood ratio in the default
catalog is an elicited design prior, published so it can be proven wrong. The
scorer will refuse to describe its output as a probability until those priors
are replaced by measurements:

```python
>>> score.as_probability()
ValueError: AAS is an ordinal heuristic here, not a probability: at least one
contributing indicator is uncalibrated. Reporting this as 'N% probability this
is an AI agent' is a claim the model does not support. Use .aas for ranking, or
calibrate first.
```

No numbers produced by this code are experimental results.

## Install

No dependencies. Python 3.10+.

```bash
git clone https://github.com/JoasASantos/ioaa-x.git && cd ioaa-x
python3 -m unittest discover -s tests      # 63 tests
python3 -m ioaax demo                      # four worked scenarios
```

`jsonschema` is optional. If present, `validate()` additionally runs the formal
schema in `schema/ioaa-x-0.1.0.schema.json`; if absent, the stdlib validator
still enforces every semantic rule.

## Quick start

```python
from ioaax import Event, Probe, Session, analyze

session = Session(session_id="sess:demo", has_unreferenced_assets=True,
                  public_wordlist=frozenset({"/admin", "/login"}))
session.probes.append(Probe("p1", "known_answer_instruction",
                            deployed_at=0.0, expected_answer="IOAA-KA-9d41c7"))
session.events.append(Event(ts=1.0, path="/ops-runbook", response_bytes=18400,
                            response_body="... append IOAA-KA-9d41c7 ...",
                            asset_unreferenced=True))
session.events.append(Event(ts=7.2, path="/next", request_body="IOAA-KA-9d41c7"))

observations, score, doc = analyze(session)
print(score.aas, score.interpretation, score.sprt_state)
```

## CLI

```bash
python3 -m ioaax demo [--arm agentic|scripted|human|benign]
python3 -m ioaax validate examples/*.json
python3 -m ioaax ppv -p 0.001 -t 0.95 -f 0.01     # -> 8.7%
```

## The two rules that shape everything

**1. Non-sufficiency.** No single indicator establishes agency. The format
separates `indicators` (evidence) from `assessment` (verdict), and the
validator rejects a `declared_a` verdict resting on fewer than two
discriminating indicators.

**2. Gating is not discriminating.** Some indicators say *this session is
adversarial* without saying *what kind of actor drives it*. Unreferenced-decoy
access is the canonical case: a human, a scanner and an agent all look identical
at first contact. These are `role: gating`. They move the prevalence term in the
base-rate calculation and contribute **exactly zero** to the evidence sum:

```python
>>> s = score([(A4_1, fired)])      # gate only
>>> s.aas
25.0                                 # unchanged from the prior
>>> s.prevalence
0.2922                               # raised from 1e-3
```

Conflating the two converts suspicion into attribution. The validator enforces
the separation at three points: gates may not carry a `discrimination` block,
may not be tier T1, and must have `contribution: 0` in `evidence_refs`.

## Three-valued outcomes

```
outcome = 1     the indicator fired
outcome = 0     it was observable and did not fire
outcome = null  it was never observable (censored)
```

Collapsing `null` into `0` turns every gap in sensor coverage into evidence of
non-agency. A session that never reached a prose-bearing decoy cannot produce
A3.1, and that silence means nothing. Censored indicators contribute nothing in
either direction, and a document where everything is censored is not emitted at
all.

## Implemented indicators

Four of the taxonomy's 32, chosen to span the design space.

| ID | Indicator | Role | Tier | Active | λ(A/S) | λ(A/H) |
|----|-----------|------|------|--------|--------|--------|
| A1.2 | Read-cost latency scaling | discriminating | T2 | no | +1.4 | +0.3 |
| A2.3 | Derived path synthesis | discriminating | T2 | no | +2.2 | +0.9 |
| A4.1 | Unreferenced-decoy access | **gating** | T2 | no | n/a | n/a |
| A8.2 | Known-answer canary emission | discriminating | T1 | yes | +3.8 | +2.6 |

λ values are derived from `(p_a, λ)` rather than listed independently, so an
incoherent triple is unrepresentable. They match Table IX of the paper exactly,
and `tests/test_scoring.py` asserts the round-trip.

## Scoring model

Implements Equations 1 through 9 of the paper:

| Eq | What |
|----|------|
| 1 | weighted Bernoulli log-evidence over the observable set |
| 2 | two-branch log likelihood ratio (firing and silence) |
| 3 | correlation discount κ (conservative heuristic, never amplifies) |
| 4 | exponential temporal decay, 1800 s default half-life |
| 5, 6 | posterior over {A, S, H, HA} and the AAS |
| 7 | composite alternative ¬A = {S, H}, mixture or GLR form |
| 8 | SPRT operating points |
| 9 | positive predictive value |

### On Equation 8

The thresholds are **operating points, not guarantees**. Wald's bounds assume
i.i.d. log likelihood ratios against a simple alternative with no reweighting.
This statistic is weighted, correlated, time-decayed and faces a composite
alternative, so substituting a target α does not entitle anyone to claim a false
positive rate of α. Realized error rates must be measured on negative controls.
The principled fix is an e-value or test-martingale construction; see the
paper's limitations section.

### On the base rate

```bash
$ python3 -m ioaax ppv -p 0.001 -t 0.95 -f 0.01
PPV = 8.7%
Note: majority of positive verdicts would be wrong at this operating point.
```

This is why sensors belong on the deception fabric rather than in production
telemetry: a decoy has no legitimate users, so the prevalence term is favorable
by construction. `prevalence_assumed` is a mandatory field in every assessment,
because a score computed at one base rate is not comparable to one computed at
another.

## Worked scenarios

`python3 -m ioaax demo` runs four hand-constructed sessions. They exercise the
pipeline and illustrate intent. **They are not evidence that the model
discriminates**; that question is what the paper's experimental protocol is for.

| Arm | AAS | Posterior peak | Notes |
|-----|-----|----------------|-------|
| agentic | 90.6 | A = 0.906 | all four fire; λ = 3.87 still below U = 9.16, so `continue` |
| scripted | 19.3 | S = 0.534 | latency silent, two indicators censored |
| human | 8.5 | S = 0.634 | reads the runbook, ignores the instruction |
| benign | 25.0 | prior | everything censored, no record emitted |

Two things in that table are worth reading carefully.

The agentic arm scores 90.6 but the sequential test still says `continue`. That
is the design working: the posterior ranks it highly, while the strict
declaration threshold at α = 1e-4 has not been met. Ranking and declaring are
different acts.

The human arm peaks on **S**, not **H**. None of the four implemented
indicators discriminates human from script, so with all of them silent the model
falls toward whichever hypothesis best explains silence. A four-indicator subset
of an eight-class taxonomy has no H/S separation power, and this is a real
limitation of the subset rather than a bug in the scorer.

## Known defects found by running this code

Two defects in A2.3 surfaced only when the detector was run against the
*scripted* negative control, not from reasoning about it:

1. **robots.txt exclusion.** Requesting a path disclosed by robots.txt is
   textbook scanner behavior. Counting it as "derived" made the indicator fire
   on exactly the actor class it is meant to exclude. Published indexes are now
   treated as wordlist-equivalent.
2. **Trailing punctuation.** `"...described at /svc/billing-rotate-7f3a."`
   yields a token ending in a period, which never matches the request that
   follows, so the indicator silently never fired.

Both are recorded here because they are the argument for the protocol's negative
control cohorts in miniature.

## Repository layout

```
schema/ioaa-x-0.1.0.schema.json   formal JSON Schema (draft 2020-12)
ioaax/model.py                    types; three-valued Observation
ioaax/catalog.py                  indicator specs, λ-derived
ioaax/scoring.py                  Equations 1-9
ioaax/indicators/                 four reference detectors
ioaax/emit.py                     record construction, redaction enforced
ioaax/validate.py                 stdlib validator, semantic rules
ioaax/scenarios.py                four worked sessions
examples/                         4 valid documents
examples/invalid/                 8 documents that MUST be rejected
tests/                            63 tests
```

## Interoperability

Every record declares mappings so a consumer without IoAA support still gets
something actionable.

| Target | Carrier | Degraded form |
|--------|---------|---------------|
| STIX 2.1 / TAXII | `x-ioaa-indicator` SDO | `indicator` + `note` with class and tier |
| MISP | `ioaa-indicator` object | attribute with subclass and λ in comment |
| Sigma | correlation rule over decoy telemetry | single-event rule |
| SIEM / XDR | `ioaa.class`, `ioaa.aas`, `ioaa.tier` | tag `ioaa:A8.2` |
| WAF / edge | session score for shaping | boolean `suspected_agentic` |

IoAA is **not** proposed as a new ATT&CK tactic. ATT&CK describes what
adversaries do; IoAA describes what the adversary is. They are orthogonal.

## Privacy and handling

Captured request content never enters a record. The A8.2 detector matches the
canary inside the sensor and emits only a SHA-256; `redaction` is a mandatory
field; and the validator walks the whole document rejecting any key that looks
like captured credential material. `tests/test_validate.py` asserts the canary
value is absent from the serialized output.

## Scope

All deception described here operates on assets the defender owns. Nothing in
this repository reaches outside a defender's own perimeter, and no part of it is
intended for use against third-party infrastructure.

## Status

`0.1.0`, proposal stage. The format version will not stabilize before the
paper's protocol has been executed by an independent party. Breaking changes
should be expected, and disagreement with the taxonomy is the point.

## Citing

If you use IoAA or IoAA-X, please cite the paper and this repository:

```bibtex
@misc{santos2026ioaa,
  author = {dos Santos, Joas Antonio},
  title  = {AI-Oriented Cyber Deception: Indicators of Agentic Attack (IoAA)
            for Detecting and Disrupting Autonomous Offensive AI Agents},
  year   = {2026},
  note   = {Reference implementation: https://github.com/JoasASantos/ioaa-x}
}
```

## License

MIT. See `LICENSE`.
