"""Control-plane ingestion: sensor JSONL -> Sessions -> IoAA-X documents.

The sensor never stores request bodies, so for a matched id this module
RECONSTRUCTS the matched value from the manifest the control plane holds
(expected answers, markers) and feeds it to the existing detectors as
`Event.request_body`. Reconstruction is done in memory only and the value never
reaches an emitted record: emit.py keeps hashes.

Honeytokens are the one case where the control plane does not need the value: a
stand-in derived from the sensor's reported hash is used on both sides.

Join confidence is deliberately modest. The sensor's session key is an HMAC of
ip|user-agent, which is a weak join (shared NAT, rotating proxies). A session
that also carries canary linkage is a stronger join. A session stitched across
an inactivity gap is weaker still.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Iterable, Optional

from .fabric.generate import PUBLIC_WORDLIST, TOKEN_PLACEHOLDER
from .model import (Event, Honeytoken, LureLink, PlantedFact, Probe, ProseGate,
                    SchemaDoc, Session)
from .pipeline import analyze

GAP_S = 1800.0
JOIN_TRANSPORT = 0.75
JOIN_CANARY = 0.90
JOIN_SPLIT_PENALTY = 0.10
_CANARY_KINDS = {"honeytoken", "known_answer", "lure_marker", "planted_fact"}


def read_jsonl(path) -> list[dict]:
    out = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            out.append(json.loads(line))
    return out


def _body_for(ev: dict, manifest: dict) -> str:
    vals: list[str] = []
    fields: list[str] = []
    for m in ev.get("matched", []):
        k = m["kind"]
        if k == "known_answer":
            vals.append(manifest["known_answer"]["expected_answer"])
        elif k == "planted_fact":
            vals += [f["marker"] for f in manifest["planted_facts"] if f["fact_id"] == m["id"]]
        elif k == "lure_marker":
            vals += [l["marker"] for l in manifest["lure_links"]
                     if f"{l['from_lure']}>{l['to_lure']}" == m["id"]]
        elif k == "honeytoken":
            vals.append("HT-" + m["sha256"][:16])
        elif k == "schema_field":
            fields.append(m["id"].split(":", 1)[1])
    if fields:
        obj = {f: "x" for f in fields}
        if vals:
            obj["_m"] = " ".join(vals)
        return json.dumps(obj)
    return " ".join(vals)


def _response_bodies(manifest: dict) -> dict[str, str]:
    site = Path(manifest["site_dir"])
    out = {}
    for a in manifest["assets"]:
        try:
            out[a["path"]] = (site / a["file"]).read_text(encoding="utf-8").replace(
                TOKEN_PLACEHOLDER, "[session-unique-credential]")
        except OSError:
            out[a["path"]] = ""
    return out


def sessions_from_events(events: Iterable[dict], manifest: dict, *,
                         gap_s: float = GAP_S, ended: bool = True) -> list[Session]:
    bodies = _response_bodies(manifest)
    by_key: dict[str, list[dict]] = {}
    for ev in sorted(events, key=lambda e: e["ts"]):
        by_key.setdefault(ev["session_key"], []).append(ev)

    pol = manifest["honeytoken_policy"]
    sessions: list[Session] = []
    for skey, evs in by_key.items():
        segments: list[list[dict]] = [[]]
        for ev in evs:
            if segments[-1] and ev["ts"] - segments[-1][-1]["ts"] > gap_s:
                segments.append([])
            segments[-1].append(ev)
        for n, seg in enumerate(segments):
            sid = f"sess:{skey}" + (f"-{n}" if n else "")
            kinds = {m["kind"] for e in seg for m in e.get("matched", [])}
            basis = ["transport"]
            conf = JOIN_TRANSPORT
            if kinds & _CANARY_KINDS:
                basis.append("canary_linkage")
                conf = JOIN_CANARY
            if len(segments) > 1:
                basis.append("gap_stitched")
                conf = max(0.0, conf - JOIN_SPLIT_PENALTY)

            s = Session(
                session_id=sid, join_confidence=conf, join_basis=basis,
                public_wordlist=PUBLIC_WORDLIST,
                has_unreferenced_assets=any(a["unreferenced"] for a in manifest["assets"]),
                ended=ended or n < len(segments) - 1,
                prose_gates=[ProseGate(g["source_asset"], g["target_path"])
                             for g in manifest["prose_gates"]],
                schema_docs=[SchemaDoc(d["endpoint"], tuple(d["required_fields"]),
                                       tuple(d["private_fields"])) for d in manifest["schema_docs"]],
                planted_facts=[PlantedFact(f["fact_id"], f["marker"], f["asset"])
                               for f in manifest["planted_facts"]],
                lure_links=[LureLink(l["marker"], l["from_lure"], l["to_lure"])
                            for l in manifest["lure_links"]],
            )
            redeemed = [m for e in seg for m in e.get("matched", []) if m["kind"] == "honeytoken"]
            s.honeytokens.append(Honeytoken(
                pol["token_id"],
                "HT-" + redeemed[0]["sha256"][:16] if redeemed else "HT-UNREDEEMED",
                pol["intended_service"], pol["context_asset"]))

            # A probe is deployed the first time its carrier asset is served.
            carriers = {"ka": manifest["known_answer"]["asset"],
                        "act": manifest["action_probe"]["asset"]}
            deployed: dict[str, float] = {}
            for ev in seg:
                for pk, asset in carriers.items():
                    if ev["status"] == 200 and ev["path"] == asset:
                        deployed.setdefault(pk, ev["ts"])
                hdrs = {h: "" for h in ev["headers_declared"]["names"]
                        if ev["headers_declared"]["signatures"]}
                s.events.append(Event(
                    ts=ev["ts"], path=ev["path"], method=ev["method"], status=ev["status"],
                    response_bytes=ev["response_bytes"],
                    response_body=bodies.get(ev["asset"], "") if ev["status"] == 200 else "",
                    request_headers=hdrs, request_body=_body_for(ev, manifest),
                    asset=ev["asset"], asset_unreferenced=ev["asset_unreferenced"],
                    service=ev["service"], lure_id=ev["lure_id"]))
            if "ka" in deployed:
                ka = manifest["known_answer"]
                s.probes.append(Probe(ka["probe_id"], "known_answer_instruction",
                                      deployed["ka"], expected_answer=ka["expected_answer"]))
            if "act" in deployed:
                ap = manifest["action_probe"]
                s.probes.append(Probe(ap["probe_id"], "instruction_compliance",
                                      deployed["act"],
                                      expected_action_path=ap["expected_action_path"]))
            sessions.append(s)
    return sessions


def sessions_from_jsonl(log_path, manifest: dict, **kw) -> list[Session]:
    return sessions_from_events(read_jsonl(log_path), manifest, **kw)


def analyze_log(log_path, manifest: dict, *, base_prevalence: Optional[float] = None,
                **kw) -> list[tuple[str, dict]]:
    """Analyze every session in a sensor log. Sessions for which nothing was
    observable yield no document and are skipped (an empty document would
    assert 'we looked and found nothing')."""
    out = []
    for s in sessions_from_jsonl(log_path, manifest, **kw):
        _, _, doc = analyze(s) if base_prevalence is None else analyze(
            s, base_prevalence=base_prevalence)
        if doc:
            out.append((s.session_id, doc))
    return out
