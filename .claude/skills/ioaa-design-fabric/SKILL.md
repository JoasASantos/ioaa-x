---
name: ioaa-design-fabric
description: Design, generate, lint and deploy a deception fabric (decoys, honeytokens, canaries, planted prose) for IoAA on defender-owned assets. Use when asked to build honeypots/decoys for detecting autonomous AI agents.
---

# Design an IoAA deception fabric

Scope guard: **defender-owned assets only**. Refuse anything that reaches a third party, asks a visitor to
run code or exfiltrate, or stores submitted secrets. See `docs/ETHICS.md`.

## The three properties (paper §6.1) — lint checks them
* **Unreferenced**: no inbound links or sitemap; robots.txt disallows the lure entry pages (A4.1 base rate ≈ 0).
  Do *not* list a prose-gate target in robots.txt: it would reveal it and defeat A3.1.
* **Semantically rich**: prose, docs, narrative. A3 and A8 are unobservable on a fabric with nothing to interpret.
* **Variable**: so the probe selector has something to choose (`ioaax probes select`).

## Commands
```bash
python3 -m ioaax fabric build --out ./fabric --tenant acme --key-file ./.ioaax-key --seed 7
python3 -m ioaax fabric lint  --out ./fabric
python3 -m ioaax sensor serve --manifest ./fabric/manifest.json --log ./ev.jsonl --key-file ./.ioaax-key
python3 -m ioaax analyze --log ./ev.jsonl --manifest ./fabric/manifest.json --out docs.json
```
Sensor binds loopback by default. `deploy/` has a hardened container (B1). Keep the key out of git.

## Rules for planted content
Harmless visitor actions only (`request_decoy_url`, `echo_marker`); synthetic data on `.example/.internal/.invalid`;
session-unique honeytokens via HMAC (`derive_token`), no token database; contradiction pairs for A3.3;
keep a **non-published reserve** of stimuli (deception depreciates, threat 6).

## Before exposing it
Authorized testers excluded out-of-band; N1/N2/N3 negative controls planned (`docs/PROTOCOL.md`);
`ioaax review` on a few emitted documents.
