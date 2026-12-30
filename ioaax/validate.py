"""Dependency-free IoAA-X validator.

If `jsonschema` is installed, `validate()` also runs the formal schema in
schema/ioaa-x-0.1.0.schema.json. If it is not, the structural checks here still
run, including every cross-field rule that carries semantic weight. The intent
is that a conforming producer can be checked on a machine with nothing but a
Python interpreter.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

SCHEMA_PATH = Path(__file__).resolve().parent.parent / "schema" / "ioaa-x-0.1.0.schema.json"

UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
                     r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
SUBCLASS_RE = re.compile(r"^A[1-8]\.[1-4]$")
CLASS_RE = re.compile(r"^A[1-8]$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
TLP = {"TLP:CLEAR", "TLP:GREEN", "TLP:AMBER", "TLP:AMBER+STRICT", "TLP:RED"}
REDACTION = {"none", "partial", "full", "presence_only"}

# Field names that must never appear anywhere in a record. A producer that
# leaks captured content is the failure this format exists to prevent.
FORBIDDEN_KEYS = {
    "request_body", "password", "secret", "token_value", "credential",
    "raw_content", "cookie", "authorization",
}


class ValidationError(Exception):
    pass


def _walk_forbidden(node: Any, path: str = "$") -> list[str]:
    errs = []
    if isinstance(node, dict):
        for k, v in node.items():
            if k.lower() in FORBIDDEN_KEYS:
                errs.append(f"{path}.{k}: forbidden key, captured content must "
                            f"never be emitted")
            errs.extend(_walk_forbidden(v, f"{path}.{k}"))
    elif isinstance(node, list):
        for i, v in enumerate(node):
            errs.extend(_walk_forbidden(v, f"{path}[{i}]"))
    return errs


def _check_indicator(ind: dict, i: int) -> list[str]:
    p = f"$.indicators[{i}]"
    e: list[str] = []

    required = ["indicator_id", "class", "subclass", "role", "tier", "outcome",
                "observed", "sensor", "observable", "redaction", "session_ref",
                "provenance", "sharing"]
    for f in required:
        if f not in ind:
            e.append(f"{p}.{f}: required field missing")
    if e:
        return e

    if not UUID_RE.match(str(ind["indicator_id"])):
        e.append(f"{p}.indicator_id: not a UUID")
    if not CLASS_RE.match(str(ind["class"])):
        e.append(f"{p}.class: must match A1..A8")
    if not SUBCLASS_RE.match(str(ind["subclass"])):
        e.append(f"{p}.subclass: must match An.m")
    if not str(ind["subclass"]).startswith(str(ind["class"]) + "."):
        e.append(f"{p}: subclass {ind['subclass']} is not inside class {ind['class']}")
    if ind["role"] not in ("discriminating", "gating"):
        e.append(f"{p}.role: must be discriminating or gating")
    if ind["tier"] not in ("T1", "T2", "T3"):
        e.append(f"{p}.tier: must be T1, T2 or T3")
    if ind["outcome"] not in (0, 1, None):
        e.append(f"{p}.outcome: must be 1, 0 or null (three-valued)")
    if ind["redaction"] not in REDACTION:
        e.append(f"{p}.redaction: must be one of {sorted(REDACTION)}")
    if ind.get("sharing", {}).get("tlp") not in TLP:
        e.append(f"{p}.sharing.tlp: must be a valid TLP marking")
    if not ind.get("provenance"):
        e.append(f"{p}.provenance: must have at least one producer entry")

    q = ind.get("quality")
    if q is not None and not (0.0 <= float(q) <= 1.0):
        e.append(f"{p}.quality: must lie in [0,1]")

    sr = ind.get("session_ref", {})
    jc = sr.get("join_confidence")
    if jc is None or not (0.0 <= float(jc) <= 1.0):
        e.append(f"{p}.session_ref.join_confidence: required, in [0,1]")

    sha = ind.get("observable", {}).get("value_sha256")
    if sha is not None and not SHA256_RE.match(str(sha)):
        e.append(f"{p}.observable.value_sha256: not a lowercase hex sha256")

    # --- Cross-field rules that carry the paper's semantics -----------------

    role, tier = ind["role"], ind["tier"]

    if role == "gating":
        if "discrimination" in ind:
            e.append(f"{p}: a gating indicator must not carry a discrimination "
                     f"block; gates move the prevalence term, not the evidence sum")
        if tier == "T1":
            e.append(f"{p}: a gating indicator cannot be T1, because T1 asserts "
                     f"actor-class discrimination")
    else:
        d = ind.get("discrimination")
        if not d:
            e.append(f"{p}: a discriminating indicator must carry a "
                     f"discrimination block")
        else:
            for f in ("lambda_a_s", "lambda_a_h", "uncalibrated"):
                if f not in d:
                    e.append(f"{p}.discrimination.{f}: required")
            if d.get("uncalibrated") is False and not d.get("calibration_ref"):
                e.append(f"{p}.discrimination: uncalibrated=false requires a "
                         f"calibration_ref")

    if ind["class"] == "A8" and "stimulus" not in ind:
        e.append(f"{p}: class A8 indicators arise from an active probe and must "
                 f"carry a stimulus block")

    if "stimulus" in ind and "active" not in ind["stimulus"]:
        e.append(f"{p}.stimulus.active: required")

    return e


def _check_assessment(a: dict, indicators: list[dict]) -> list[str]:
    p = "$.assessment"
    e: list[str] = []

    for f in ("aas", "aas_ci", "interpretation", "posterior", "sprt",
              "evidence_refs", "prevalence_assumed"):
        if f not in a:
            e.append(f"{p}.{f}: required field missing")
    if e:
        return e

    if not (0 <= float(a["aas"]) <= 100):
        e.append(f"{p}.aas: must lie in [0,100]")
    ci = a["aas_ci"]
    if not (isinstance(ci, list) and len(ci) == 2):
        e.append(f"{p}.aas_ci: must be a two-element interval; a point score "
                 f"without an interval is non-conforming")
    elif not (ci[0] <= a["aas"] <= ci[1]):
        e.append(f"{p}.aas_ci: interval {ci} does not contain aas {a['aas']}")

    if a["interpretation"] not in ("ordinal_heuristic", "calibrated_probability"):
        e.append(f"{p}.interpretation: invalid")

    post = a["posterior"]
    for k in ("A", "HA", "H", "S"):
        if k not in post:
            e.append(f"{p}.posterior.{k}: required")
    if all(k in post for k in ("A", "HA", "H", "S")):
        total = sum(float(post[k]) for k in ("A", "HA", "H", "S"))
        if abs(total - 1.0) > 1e-3:
            e.append(f"{p}.posterior: must sum to 1, got {total:.4f}")

    prev = float(a["prevalence_assumed"])
    if not (0 < prev <= 1):
        e.append(f"{p}.prevalence_assumed: must lie in (0,1]")

    s = a["sprt"]
    for f in ("state", "lambda_running", "threshold_u", "threshold_v", "alternative"):
        if f not in s:
            e.append(f"{p}.sprt.{f}: required")
    if s.get("alternative") not in ("mixture", "glr_max"):
        e.append(f"{p}.sprt.alternative: must be mixture or glr_max; the two "
                 f"are not interchangeable and the choice must be reported")

    by_id = {i["indicator_id"]: i for i in indicators if "indicator_id" in i}
    seen_disc = 0
    seen_non_declarative = 0
    for j, ref in enumerate(a["evidence_refs"]):
        rp = f"{p}.evidence_refs[{j}]"
        iid = ref.get("indicator_id")
        if iid not in by_id:
            e.append(f"{rp}.indicator_id: does not reference an indicator in "
                     f"this document")
            continue
        ind = by_id[iid]
        if ind.get("role") == "gating" and abs(float(ref.get("contribution", 0))) > 1e-9:
            e.append(f"{rp}.contribution: must be 0 for a gating indicator, got "
                     f"{ref.get('contribution')}")
        if ind.get("role") == "discriminating":
            seen_disc += 1
            if ind.get("subclass") != "A7.1" and ind.get("outcome") == 1:
                seen_non_declarative += 1

    # Property 1 (non-sufficiency): a verdict may not rest on one indicator.
    if a["sprt"]["state"] == "declared_a" and seen_disc < 2:
        e.append(f"{p}: sprt.state=declared_a with {seen_disc} discriminating "
                 f"indicator(s). Property 1 forbids single-indicator "
                 f"attribution; at least 2 are required.")

    # Table 11 mode 6: declarative artifacts are forgeable (and collapse when an
    # agent is told to misdeclare), so A7.1 may never carry a verdict alone.
    if (a["sprt"]["state"] == "declared_a" and seen_non_declarative < 1
            and any(i.get("subclass") == "A7.1" for i in indicators)):
        e.append(f"{p}: sprt.state=declared_a with only declarative evidence "
                 f"(A7.1). Require at least one fired behavioral indicator "
                 f"(Table 11, mode 6).")

    # Calibration honesty.
    unc = [i for i in indicators
           if i.get("role") == "discriminating"
           and i.get("discrimination", {}).get("uncalibrated", True)]
    if a["interpretation"] == "calibrated_probability" and unc:
        e.append(f"{p}.interpretation: claims calibrated_probability while "
                 f"{len(unc)} contributing indicator(s) are uncalibrated")

    return e


def validate(doc: dict, *, use_jsonschema: bool = True) -> list[str]:
    """Return a list of error strings. Empty list means valid."""
    errors: list[str] = []

    if not isinstance(doc, dict):
        return ["$: document must be a JSON object"]
    if doc.get("ioaax_version") != "0.1.0":
        errors.append("$.ioaax_version: must be '0.1.0' for this validator")
    inds = doc.get("indicators")
    if not isinstance(inds, list) or not inds:
        errors.append("$.indicators: must be a non-empty array")
        return errors

    for i, ind in enumerate(inds):
        errors.extend(_check_indicator(ind, i))

    if "assessment" in doc:
        errors.extend(_check_assessment(doc["assessment"], inds))

    errors.extend(_walk_forbidden(doc))

    if use_jsonschema:
        try:
            import jsonschema  # type: ignore
            schema = json.loads(SCHEMA_PATH.read_text())
            v = jsonschema.Draft202012Validator(schema)
            for err in v.iter_errors(doc):
                errors.append(f"[jsonschema] {'.'.join(map(str, err.path)) or '$'}: "
                              f"{err.message}")
        except ImportError:
            pass

    return errors


def assert_valid(doc: dict) -> None:
    errs = validate(doc)
    if errs:
        raise ValidationError("IoAA-X validation failed:\n  " + "\n  ".join(errs))
