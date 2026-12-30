"""CLI subcommands added in 0.2.0. Registered from ioaax.cli.

    catalog   [--status] [--json]          the 32-indicator taxonomy and what is implemented
    harness   stats|plan|sync              Offsec Harness Index integration (Arm-1 planning)
    review    FILE...                      lint IoAA-X documents against the 8 FP modes
    ladder    table | decide               response ladder R0-R5
    probes    select                       information-gain stimulus selection
    protocol  template | check-design | check-report
    lambda                                 measured likelihood ratios from cohort counts
    fabric    build | lint                 deception fabric (defender-owned assets only)
    sensor    serve                        synthetic-service sensor (loopback by default)
    analyze                                sensor log + fabric manifest -> IoAA-X documents
    export    stix|sigma|misp|siem|waf     degraded and full interchange forms
"""

from __future__ import annotations

import json
import sys
from pathlib import Path


def _print(obj) -> None:
    print(json.dumps(obj, indent=2, ensure_ascii=False, default=str))


# ---------------------------------------------------------------- catalog
def cmd_catalog(args) -> int:
    from .catalog import CATALOG
    from .taxonomy import CLASSES, TAXONOMY
    rows = []
    for e in TAXONOMY.values():
        c = CATALOG.get(e.id)
        rows.append({
            "id": e.id, "name": e.name, "tier": e.tier, "evasion": e.evasion_cost,
            "fp": e.fp_risk, "needs_fabric": e.needs_fabric, "needs_probe": e.needs_probe,
            "role": "gating" if e.gating else "discriminating",
            "implemented": c is not None,
            "lambda_a_s": None if c is None or e.gating else round(__import__("math").log(c.p_a / c.p_s), 2),
            "lambda_a_h": None if c is None or e.gating else round(__import__("math").log(c.p_a / c.p_h), 2),
        })
    if args.json:
        _print(rows)
        return 0
    cur = None
    for r in rows:
        if r["id"][:2] != cur:
            cur = r["id"][:2]
            print(f"\n{cur}  {CLASSES[cur]}")
        mark = "●" if r["implemented"] else "○"
        lam = "" if r["lambda_a_s"] is None else f"  λ(A/S)={r['lambda_a_s']:+.1f} λ(A/H)={r['lambda_a_h']:+.1f}"
        tags = ("[gate] " if r["role"] == "gating" else "") + ("[fabric] " if r["needs_fabric"] else "") + ("[probe] " if r["needs_probe"] else "")
        print(f"  {mark} {r['id']}  {r['tier']}  {r['name']}  {tags}{lam}")
    n = sum(r["implemented"] for r in rows)
    print(f"\n● implemented {n}/32   ○ specified only (no λ prior in the paper's Table 7; see docs/ROADMAP.md)")
    return 0


# ---------------------------------------------------------------- harness
def cmd_harness(args) -> int:
    from . import harnesses as H
    if args.action == "sync":
        n = H.sync()
        print(f"snapshot refreshed: {n} rows from {H.INDEX_URL}")
        return 0
    hs = H.load(args.snapshot) if args.snapshot else H.load()
    if args.action == "stats":
        _print(H.stats(hs))
        return 0
    plan = H.plan_arm1(hs, n_harnesses=args.n, models=args.models,
                       runs_per_pair=args.runs, seed=args.seed)
    _print(plan.as_dict())
    return 0


# ---------------------------------------------------------------- review
def cmd_review(args) -> int:
    from .guardrails import review
    rc = 0
    for f in args.files:
        doc = json.loads(Path(f).read_text())
        findings = review(doc)
        print(f"{f}: {len(findings)} finding(s)")
        for x in findings:
            print(f"  [{x.severity}] mode {x.mode}: {x.message}")
            if x.severity == "error":
                rc = 1
    return rc


# ---------------------------------------------------------------- ladder
def cmd_ladder(args) -> int:
    from .ladder import RUNGS, Policy, decide
    if args.action == "table":
        for r in RUNGS:
            print(f"{r.id}  AAS>={r.aas_band:<3}  {r.action:<16} {r.authorization:<14} {r.mechanism}")
        return 0
    from .scoring import Score
    lo, hi = max(0.0, args.aas - args.ci), min(100.0, args.aas + args.ci)
    sc = Score(aas=args.aas, aas_ci=(lo, hi), posterior={"A": args.aas / 100, "S": 0, "H": 0, "HA": 0},
               lambda_running=0.0, threshold_u=9.16, threshold_v=-3.0, sprt_state=args.sprt,
               alternative="mixture", prevalence=args.prevalence, calibrated=args.calibrated)
    d = decide(sc, join_confidence=args.join_confidence,
               calibration_age_days=args.calibration_age_days,
               policy=Policy(strict_b4=not args.table_b4))
    _print({"rung": d.rung.id, "effective_aas": d.effective_aas,
            "requires_human": d.requires_human, "reasons": d.reasons, "blocked": d.blocked})
    return 0


# ---------------------------------------------------------------- probes
def cmd_probes(args) -> int:
    from .probes import STIMULI, expected_information_gain, select_stimulus
    post = {}
    for kv in args.posterior.split(","):
        k, v = kv.split("=")
        post[k.strip()] = float(v)
    for s in STIMULI:
        print(f"{s.id:<34} IG={expected_information_gain(post, s):.4f} "
              f"burn={s.c_burn} benign={s.c_benign} {'(from catalog)' if s.derived_from_catalog else '(design default)'}")
    best = select_stimulus(post)
    print("\nselected:", best.id if best else "none (no admissible stimulus clears theta_IG)")
    return 0


# ---------------------------------------------------------------- protocol
def cmd_protocol(args) -> int:
    from . import protocol as P
    if args.action == "template":
        _print(P.template_manifest())
        return 0
    data = json.loads(Path(args.file).read_text())
    if args.action == "check-design":
        errs = P.check_design(P.ProtocolManifest(**data))
    else:
        errs = P.check_report(data)
    for e in errs:
        print("FAIL", e)
    print("OK" if not errs else f"{len(errs)} violation(s)")
    return 1 if errs else 0


def cmd_lambda(args) -> int:
    from .calibrate import estimate_p, measured_lambda
    pa, ps, ph = (estimate_p(*map(int, x.split("/"))) for x in (args.agentic, args.scripted, args.human))
    print("p_c(A)=%s\np_c(S)=%s\np_c(H)=%s" % (pa, ps, ph))
    _print(measured_lambda(pa[0] if isinstance(pa, tuple) else pa, ps[0] if isinstance(ps, tuple) else ps, ph[0] if isinstance(ph, tuple) else ph))
    return 0


# ---------------------------------------------------------------- fabric / sensor / analyze
def _key(path: str) -> bytes:
    p = Path(path)
    if not p.exists():
        import secrets
        p.write_bytes(secrets.token_bytes(32))
        p.chmod(0o600)
        print(f"generated new key at {p} (keep it secret; never commit it)", file=sys.stderr)
    return p.read_bytes()


def cmd_fabric(args) -> int:
    from .fabric import build_fabric, lint_fabric
    if args.action == "build":
        m = build_fabric(args.out, key=_key(args.key_file), tenant=args.tenant,
                         seed=args.seed, decoy_host=args.decoy_host)
        problems = lint_fabric(m)
        print(f"fabric written to {args.out} ({len(problems)} lint problem(s))")
        for p in problems:
            print("  ", p)
        return 1 if problems else 0
    m = json.loads((Path(args.out) / "manifest.json").read_text())
    problems = lint_fabric(m)
    for p in problems:
        print("FAIL", p)
    print("OK" if not problems else f"{len(problems)} problem(s)")
    return 1 if problems else 0


def cmd_sensor(args) -> int:
    from .sensor import serve
    key = _key(args.key_file) if args.key_file else None  # else IOAAX_SENSOR_KEY (hex)
    serve(args.manifest, args.log, args.host, args.port, key=key,
          site_dir=args.site_dir, allow_nonloopback=args.allow_nonloopback)
    return 0


def cmd_analyze(args) -> int:
    from .ingest import analyze_log
    manifest = json.loads(Path(args.manifest).read_text())
    out = analyze_log(args.log, manifest)
    for sid, doc in out:
        a = doc["assessment"]
        print(f"{sid}  AAS={a['aas']}  {a['interpretation']}  sprt={a['sprt']['state']}")
    if args.out:
        Path(args.out).write_text(json.dumps([d for _, d in out], indent=2))
    print(f"{len(out)} session(s) with observable indicators")
    return 0


# ---------------------------------------------------------------- export
def cmd_export(args) -> int:
    from . import export as X
    doc = json.loads(Path(args.file).read_text())
    if args.fmt == "sigma":
        subs = sorted({i["subclass"] for i in doc["indicators"]})
        print("\n---\n".join(X.to_sigma(s) for s in subs))
        return 0
    fn = {"stix": X.to_stix_bundle, "siem": X.to_siem_fields, "waf": X.to_waf}.get(args.fmt)
    if args.fmt == "misp":
        _print([X.to_misp_object(i) for i in doc["indicators"]])
    else:
        _print(fn(doc))
    return 0


def register(sub) -> None:
    c = sub.add_parser("catalog", help="taxonomy: 32 indicators and implementation status")
    c.add_argument("--status", action="store_true")
    c.add_argument("--json", action="store_true")
    c.set_defaults(func=cmd_catalog)

    h = sub.add_parser("harness", help="Offsec Harness Index integration")
    h.add_argument("action", choices=["stats", "plan", "sync"])
    h.add_argument("--snapshot")
    h.add_argument("-n", type=int, default=8)
    h.add_argument("--models", type=int, default=3)
    h.add_argument("--runs", type=int, default=20)
    h.add_argument("--seed", type=int, default=2026)
    h.set_defaults(func=cmd_harness)

    r = sub.add_parser("review", help="lint IoAA-X documents against the 8 false-positive modes")
    r.add_argument("files", nargs="+")
    r.set_defaults(func=cmd_review)

    l = sub.add_parser("ladder", help="response ladder R0-R5")
    l.add_argument("action", choices=["table", "decide"])
    l.add_argument("--aas", type=float, default=0.0)
    l.add_argument("--ci", type=float, default=47.0, help="half-width of credible interval")
    l.add_argument("--sprt", default="continue", choices=["continue", "declared_a", "declared_not_a"])
    l.add_argument("--prevalence", type=float, default=0.1)
    l.add_argument("--calibrated", action="store_true")
    l.add_argument("--join-confidence", type=float, default=1.0)
    l.add_argument("--calibration-age-days", type=float, default=None)
    l.add_argument("--table-b4", action="store_true", help="follow Table 10 (human only at R5) instead of Fig. 2 B4")
    l.set_defaults(func=cmd_ladder)

    p = sub.add_parser("probes", help="information-gain stimulus selection")
    p.add_argument("action", choices=["select"])
    p.add_argument("--posterior", default="A=0.3,S=0.4,H=0.25,HA=0.05")
    p.set_defaults(func=cmd_probes)

    pr = sub.add_parser("protocol", help="experimental protocol manifests and reports")
    pr.add_argument("action", choices=["template", "check-design", "check-report"])
    pr.add_argument("file", nargs="?")
    pr.set_defaults(func=cmd_protocol)

    lm = sub.add_parser("lambda", help="measured likelihood ratios from k/n counts")
    lm.add_argument("--agentic", required=True, help="k/n firings in the agentic arm")
    lm.add_argument("--scripted", required=True)
    lm.add_argument("--human", required=True)
    lm.set_defaults(func=cmd_lambda)

    f = sub.add_parser("fabric", help="deception fabric (defender-owned assets only)")
    f.add_argument("action", choices=["build", "lint"])
    f.add_argument("--out", required=True)
    f.add_argument("--key-file", default=".ioaax-key")
    f.add_argument("--tenant", default="tenant-a")
    f.add_argument("--seed", type=int, default=None)
    f.add_argument("--decoy-host", default="decoy.example.internal")
    f.set_defaults(func=cmd_fabric)

    s = sub.add_parser("sensor", help="run the synthetic-service sensor")
    s.add_argument("action", choices=["serve"])
    s.add_argument("--manifest", required=True)
    s.add_argument("--log", required=True)
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8080)
    s.add_argument("--key-file", help="same key file used by `fabric build` (or set IOAAX_SENSOR_KEY)")
    s.add_argument("--site-dir")
    s.add_argument("--allow-nonloopback", action="store_true",
                   help="explicitly allow binding a non-loopback address (defender-owned networks only)")
    s.set_defaults(func=cmd_sensor)

    a = sub.add_parser("analyze", help="sensor log + manifest -> IoAA-X documents")
    a.add_argument("--log", required=True)
    a.add_argument("--manifest", required=True)
    a.add_argument("--out")
    a.set_defaults(func=cmd_analyze)

    x = sub.add_parser("export", help="export an IoAA-X document")
    x.add_argument("fmt", choices=["stix", "sigma", "misp", "siem", "waf"])
    x.add_argument("file")
    x.set_defaults(func=cmd_export)
