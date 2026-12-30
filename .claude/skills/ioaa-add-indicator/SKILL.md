---
name: ioaa-add-indicator
description: Add or change an IoAA indicator detector (one of the 32 in the taxonomy) in this repo. Use when asked to implement A1.1-A8.4, add a detector, or add a likelihood prior. Enforces three-valued outcomes, gate/discriminate split, redaction and negative-control tests.
---

# Add an IoAA indicator

Read first: `docs/PATTERNS.md`, `ioaax/taxonomy.py` (the entry), `ioaax/indicators/base.py`,
and one existing detector close to yours (`a2_3_derived_path.py` passive, `a8_2_known_answer_canary.py` active).

## Gate before writing code
1. Is it in `TAXONOMY`? If not, it is a taxonomy proposal, not a detector. Write an issue first.
2. Does the paper (Table 7) give it a λ? If **no**, do not invent one. Ship the metadata only, and
   point to `docs/PROTOCOL.md` to measure `p_c(θ)` first. A made-up λ is a made-up result.
3. Is it **gating** or **discriminating**? A gate must not carry λ, must not be T1, contributes 0.

## Steps
1. `ioaax/indicators/aX_Y_name.py`, subclass `Detector`. Implement `observable()` and `evaluate()` **separately**:
   `observable()` false → outcome `None` (censored), never `0`.
2. Never put captured content (request body, header value, token, marker) in `detail`. Match inside the
   detector; emit counts or `sha256_hex(value)` only.
3. Add the λ row to `_TABLE7_EXTRA` in `ioaax/catalog.py` **with the paper's numbers**; `p_a` is your own
   prior and must be stated as such. Tier comes from the taxonomy.
4. Register in `ioaax/indicators/__init__.py` (`ALL_DETECTORS`, keep existing order).
5. Docstring: the paper section, what makes it observable, and its false-positive modes (Table 11).
6. Tests (all three, always): positive (agentic), **negative (scripted AND human-like)**, **censored**.
   Plus: no raw value in `json.dumps(analyze(session)[2])`.
7. `python3 -m unittest discover -s tests`, then `python3 -m ioaax catalog` shows ●.

## Do not
Count absence as evidence when absence is uninformative (A7.1). Make a detector rely on a framework's
user-agent string (it dies on rename; Property 3). Add a third-party-reaching behavior.
