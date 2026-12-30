---
name: ioaa-export-intel
description: Export IoAA-X documents to STIX 2.1, Sigma, MISP, SIEM fields, WAF signals or OpenC2, and wire them into a SOC. Use when asked to share or operationalize agentic indicators.
---

# Export and integrate

```bash
python3 -m ioaax validate doc.json            # exporters refuse invalid docs
python3 -m ioaax export stix  doc.json        # custom x-ioaa-indicator + degraded indicator/note, idempotent ids
python3 -m ioaax export sigma doc.json        # single-event + event_count correlation rule per indicator
python3 -m ioaax export misp  doc.json
python3 -m ioaax export siem  doc.json        # ioaa.class, ioaa.aas, ioaa.tier, tag ioaa:A8.2
python3 -m ioaax export waf   doc.json        # suspected_agentic only when AAS>=60 and not declared_not_a
```
Rules: IoAA is **not** a new ATT&CK tactic (orthogonal); ship the **degraded** form alongside the full one so a consumer
without IoAA support still gets something actionable; carry `prevalence_assumed` (consumers must re-derive PPV, mode 8);
share with TLP and `redaction`; never raw content. Sigma field names `ioaa.*` are this repo's convention, so normalize
your sensor JSONL to them in the SIEM. Transport between sensor and control plane: `ioaax.transport` signed envelopes.
