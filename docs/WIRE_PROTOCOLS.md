# Wire protocols and formats

| Protocol | Where | Spec |
|---|---|---|
| **IoAA-X document** | everywhere | `schema/ioaa-x-0.1.0.schema.json`, paper §10, Table 8. Additive in 0.2.0 (format version unchanged) |
| **Sensor event (JSONL)** | sensor → ingest | one object per line: `ts, session_key` (HMAC pseudonym, never an IP), `path, method, status, response_bytes, asset, asset_unreferenced, service, lure_id`, `headers_declared{names,signatures}`, `credential_presence{has_*}`, `matched[{kind,id,sha256}]`. **Never** bodies, cookies, authorization or submitted secrets |
| **Signed envelope** | sensor → control plane (B2) | `ioaax.transport`: HMAC-SHA256 over canonical JSON, `sensor_id`, `seq`, idempotency key, size cap (256 KiB), replay window (300 s), constant-time compare, forbidden-key scan |
| **Probe** | P4 → P1 | `ioaax.probes.Stimulus`; deployed per-session only, bounded by `k_max`; admissible set = defender perimeter |
| **Canary / honeytoken** | P1 | `HMAC(key, tenant|session|purpose)` ⇒ no token datastore; only `id + sha256` leave the sensor |
| **STIX 2.1 / TAXII 2.1** | P5 → TIP | custom `x-ioaa-indicator` + degraded `indicator` + `note`, uuid5 ids (idempotent) |
| **MISP** | P5 | object template `ioaa-indicator` (`ioaax.export.misp_object_template()`) |
| **Sigma** | P5 → SIEM | `ioaax export sigma` (field names `ioaa.*` are this repo's convention) |
| **SIEM/XDR** | P5 | `ioaa.class`, `ioaa.aas`, `ioaa.tier`, tag `ioaa:A8.2` |
| **WAF/edge** | P5 | `{suspected_agentic, session_score}` |
| **OpenC2** | P5 | ladder decision → deny/redirect scoped to a session; refuses off-perimeter destinations and R5 without human approval |
| **Calibration corpus** `ioaa-cal` | community | `calibrate.calibration_corpus_record`: fabric id, harness/model versions + commit hashes, task pool, `p_c(θ)` + intervals, `created_at`, `shelf_life_days` |
| **LLM triage output** | analyst tooling (B3) | closed schema, enum fields only, no action-shaped fields; re-validated by `deterministic_revalidate` |
