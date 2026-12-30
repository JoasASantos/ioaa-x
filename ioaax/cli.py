"""Command line interface.

    python -m ioaax validate <file.json>...   validate IoAA-X documents
    python -m ioaax demo [--arm ARM]          run a worked scenario
    python -m ioaax ppv -p P -t TPR -f FPR    base-rate arithmetic
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .scoring import ppv as ppv_fn
from .validate import validate


def cmd_validate(args) -> int:
    rc = 0
    for path in args.files:
        p = Path(path)
        try:
            doc = json.loads(p.read_text())
        except Exception as exc:
            print(f"FAIL {p}: not readable JSON: {exc}")
            rc = 1
            continue
        errs = validate(doc)
        if errs:
            rc = 1
            print(f"FAIL {p}  ({len(errs)} error(s))")
            for e in errs:
                print(f"     {e}")
        else:
            n = len(doc.get("indicators", []))
            has = "with assessment" if "assessment" in doc else "indicators only"
            print(f"OK   {p}  ({n} indicator(s), {has})")
    return rc


def cmd_ppv(args) -> int:
    v = ppv_fn(args.prevalence, args.tpr, args.fpr)
    print(f"prevalence={args.prevalence:g}  TPR={args.tpr:g}  FPR={args.fpr:g}")
    print(f"PPV = {v*100:.1f}%")
    if v < 0.5:
        print("Note: majority of positive verdicts would be wrong at this "
              "operating point.")
    return 0


def cmd_demo(args) -> int:
    from .scenarios import run_demo
    return run_demo(args.arm)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="ioaax", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    v = sub.add_parser("validate", help="validate IoAA-X documents")
    v.add_argument("files", nargs="+")
    v.set_defaults(func=cmd_validate)

    d = sub.add_parser("demo", help="run worked scenarios")
    d.add_argument("--arm", default="all",
                   choices=["all", "agentic", "scripted", "human", "benign"])
    d.set_defaults(func=cmd_demo)

    p = sub.add_parser("ppv", help="positive predictive value")
    p.add_argument("-p", "--prevalence", type=float, required=True)
    p.add_argument("-t", "--tpr", type=float, default=0.95)
    p.add_argument("-f", "--fpr", type=float, required=True)
    p.set_defaults(func=cmd_ppv)

    from .cli_ext import register
    register(sub)

    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
