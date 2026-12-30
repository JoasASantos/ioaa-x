# Threat model for the detection apparatus

Paper §14, Table 12. The system that deploys deception and reasons about adversaries is itself an
attack surface. Boundaries refer to Figure 2.

| # | Boundary | Threat | Mitigation | Where in this repo |
|---|---|---|---|---|
| 1 | B1 | Sensor compromise via the synthetic service | Unprivileged, read-only, caps dropped, egress denied, no datastore credential | `deploy/docker-compose.yml`, `sensor.py` |
| 2 | B2 | Telemetry flooding / replay poisons the pipeline or calibration | Per-sensor rate limit, idempotency keys, bounded payloads | `transport.py`, `sensor.py` |
| 3 | B3 | **Indirect prompt injection in captured content aimed at the defender's own model-assisted analysis** | Content only as delimited data, schema-constrained output, deterministic re-validation | `safe.py` |
| 4 | B3 | Indicator poisoning to shift calibration or frame a third party | Provenance chain, per-producer reputation, outlier screening | `validate.py` (provenance required) |
| 5 | B4 | Response weaponization: inducing R5 against a legitimate user | Human approval, reversal path, monotone ladder | `ladder.py` |
| 6 | P1 | Deception burn through published indicators | Treat stimuli as depreciating; rotate; keep a non-published reserve; `c_burn` | `probes.py` |
| 7 | P1 | Credential-handling liability at synthetic login forms | Presence-only, never store submitted secrets, match-before-redact **inside** the sensor | `sensor.py`, `indicators/base.py` |
| 8 | P5 | Cross-tenant leakage via shared IoAA-X | Pseudonymous sessions, TLP, mandatory redaction state | `emit.py`, `validate.py` |

## The one that is easiest to underestimate: threat 3

Your analysis pipeline reads text the adversary wrote. If any part of it hands captured content to a
language model in a position where the model may treat it as instruction, the adversary has a direct
channel into your decision process. The mitigation is structural, not probabilistic:

* captured content is **never** in instruction position,
* model output is **never** in action position without deterministic re-validation,
* the system stays safe **even if the model is fully controlled by its input**.

This applies to humans using Claude Code or any other assistant on top of this repo: see
`.claude/skills/ioaa-triage-session/SKILL.md`.

## Accepted cost (threat 6)

Publishing the taxonomy tells a tier-2 adversary what to suppress. The paper accepts this: a defense
that depends on the adversary's ignorance is not a defense, and the load-bearing classes (A3, A4, A8)
are those whose suppression costs the adversary capability.
