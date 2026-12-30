# Paper ↔ code map

Reference: J. A. dos Santos, *AI-Oriented Cyber Deception: Indicators of Agentic Attack (IoAA) for
Detecting and Disrupting Autonomous Offensive AI Agents*, Preprints.org, 24 Dec 2026,
[doi:10.20944/preprints202612.2561.v1](https://doi.org/10.20944/preprints202612.2561.v1)
(not peer-reviewed, CC BY 4.0). The paper reports **no experimental results**; neither does this repo.

| Paper | Content | Code |
|---|---|---|
| §3.3, Table 3 | Actor classes A / S / H (+HA mixture) | `ioaax/model.py` `Hypothesis` |
| §4.1 | Definition 1, tuple ι, Properties 1–3 | `ioaax/validate.py`, `emit.py` |
| §4.3 | Tiers T1/T2/T3 | `model.Tier`, `taxonomy.py` |
| §5, Table 5 | 32 indicators, 8 classes | `ioaax/taxonomy.py` |
| §5.1 | Gating vs discriminating | `model.Role`, `scoring.prevalence_from_gates` |
| Table 7 | Default λ priors | `ioaax/catalog.py` |
| §5.3–5.10 | Indicator definitions | `ioaax/indicators/` |
| §6 / Fig. 2 | Five planes, boundaries B1–B4 | `sensor.py`, `ingest.py`, `transport.py`, `safe.py`, `ladder.py`, `deploy/` |
| §6.1 | Deception fabric properties | `ioaax/fabric/` |
| Eq. 1–9 | AAS, SPRT, PPV | `ioaax/scoring.py` |
| Eq. 10–11, Alg. 1 | Information-gain probing | `ioaax/probes.py` |
| §10, Table 8, Listing 1 | IoAA-X format | `schema/`, `emit.py`, `validate.py` |
| Table 9 | STIX / MISP / Sigma / SIEM / WAF / OpenC2 | `ioaax/export/` |
| §11, Table 10 | Response ladder R0–R5 | `ioaax/ladder.py` |
| Eq. 12–13 | Friction vector and index | `ioaax/friction.py` |
| §12 | Protocol, controls, metrics M1–M6 | `ioaax/protocol.py`, `calibrate.py`, `harnesses.py` |
| §13, Table 11 | Eight false-positive modes | `ioaax/guardrails.py` |
| §14, Table 12 | Threats to the apparatus | `docs/THREAT_MODEL.md` |
| §16 | Ethics, perimeter confinement | `docs/ETHICS.md` |
| §2.2, Table 1, ref [5] | Harness population | `ioaax/harnesses.py`, `data/` |

## Known inconsistency in the paper

Figure 2's invariant B4 says no response above R3 runs without human approval, while Table 10 lists
only R5 as "policy + human". `ioaax.ladder.Policy(strict_b4=True)` (default) follows the stricter
reading. Set `strict_b4=False` for the table's reading.
