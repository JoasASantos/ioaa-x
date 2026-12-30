"""STIX 2.1 export (paper Table 9).

Full-fidelity carrier: custom SDO `x-ioaa-indicator`.
Degraded carrier (what a consumer with no IoAA support still gets):
  `indicator` with pattern [x-ioaa:subclass = 'A8.2'], a `note` carrying class
  and tier, and `relationship` objects tying them together.

Ids are uuid5 over stable inputs, so exporting the same document twice yields
byte-identical bundles. Session ids are pseudonymised.
"""

from __future__ import annotations

from ..validate import TLP
from ._common import det_uuid, fired, pseudonym, require_valid

_TLP_MARKINGS = {
    "TLP:CLEAR": "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9",
    "TLP:GREEN": "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da",
    "TLP:AMBER": "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82",
    "TLP:RED": "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed",
}
_TLP_NAMES = {"TLP:CLEAR": "TLP:WHITE", "TLP:GREEN": "TLP:GREEN",
              "TLP:AMBER": "TLP:AMBER", "TLP:RED": "TLP:RED"}
_TLP_CREATED = "2017-01-20T00:00:00.000Z"


def _ts(iso: str) -> str:
    # "2026-12-05T14:22:07Z" -> STIX millisecond form
    return iso[:-1] + ".000Z" if iso.endswith("Z") and "." not in iso else iso


def _marking(tlp: str) -> tuple[str, list[dict]]:
    """Return (marking id, extra marking-definition objects to include)."""
    if tlp in _TLP_MARKINGS:
        mid = _TLP_MARKINGS[tlp]
        return mid, [{
            "type": "marking-definition", "spec_version": "2.1", "id": mid,
            "created": _TLP_CREATED, "definition_type": "tlp",
            "name": _TLP_NAMES[tlp],
            "definition": {"tlp": _TLP_NAMES[tlp].split(":")[1].lower()},
        }]
    if tlp not in TLP:
        raise ValueError(f"unknown TLP marking {tlp!r}")
    # TLP:AMBER+STRICT has no STIX 2.1 standard object: use a statement marking
    # rather than silently downgrading it to AMBER.
    mid = "marking-definition--" + det_uuid("marking", tlp)
    return mid, [{
        "type": "marking-definition", "spec_version": "2.1", "id": mid,
        "created": _TLP_CREATED, "definition_type": "statement",
        "name": tlp, "definition": {"statement": tlp},
    }]


def to_stix_bundle(doc: dict) -> dict:
    require_valid(doc)
    objects: list[dict] = []
    marking_ids: dict[str, str] = {}
    sess_ref = None

    for ind in doc["indicators"]:
        tlp = ind["sharing"]["tlp"]
        if tlp not in marking_ids:
            mid, defs = _marking(tlp)
            marking_ids[tlp] = mid
            objects.extend(defs)
        mid = marking_ids[tlp]
        iid = ind["indicator_id"]
        created = _ts(ind["observed"]["first_seen"])
        modified = _ts(ind["observed"]["last_seen"])
        sub = ind["subclass"]
        pseud = pseudonym(ind["session_ref"]["session_id"])
        sess_ref = sess_ref or pseud

        disc = ind.get("discrimination")
        custom = {
            "type": "x-ioaa-indicator", "spec_version": "2.1",
            "id": "x-ioaa-indicator--" + det_uuid("x-ioaa", iid),
            "created": created, "modified": modified,
            "subclass": sub, "class": ind["class"], "tier": ind["tier"],
            "role": ind["role"], "outcome": ind["outcome"],
            "redaction": ind["redaction"],
            "session_ref": {"pseudonym": pseud,
                            "join_confidence": ind["session_ref"]["join_confidence"]},
            "object_marking_refs": [mid],
        }
        if disc:                       # gates carry no discrimination block
            custom["lambda_a_s"] = disc["lambda_a_s"]
            custom["lambda_a_h"] = disc["lambda_a_h"]
            custom["uncalibrated"] = disc["uncalibrated"]
            if disc.get("calibration_ref"):
                custom["calibration_ref"] = disc["calibration_ref"]

        pattern = f"[x-ioaa:subclass = '{sub}']"
        degraded = {
            "type": "indicator", "spec_version": "2.1",
            "id": "indicator--" + det_uuid("indicator", iid),
            "created": created, "modified": modified,
            "name": f"IoAA {sub}: {ind['observable']['type']}",
            "description": ("Degraded form of an Indicator of Agentic Attack. "
                            "Evidence about the nature of the actor, not a verdict "
                            "and not a statement of intent."),
            "indicator_types": ["anomalous-activity"],
            "pattern": pattern, "pattern_type": "stix",
            "valid_from": created,
            "labels": [f"ioaa:{sub}", f"ioaa-tier:{ind['tier']}", f"ioaa-role:{ind['role']}"],
            "object_marking_refs": [mid],
        }
        note = {
            "type": "note", "spec_version": "2.1",
            "id": "note--" + det_uuid("note", iid),
            "created": created, "modified": modified,
            "content": f"IoAA class {ind['class']}, subclass {sub}, tier {ind['tier']}, "
                       f"role {ind['role']}. Requires corroboration; see x-ioaa-indicator.",
            "object_refs": [degraded["id"]],
            "object_marking_refs": [mid],
        }
        rels = [
            _rel("related-to", degraded["id"], custom["id"], created, modified, mid),
        ]
        objects.extend([custom, degraded, note, *rels])

    return {
        "type": "bundle",
        "id": "bundle--" + det_uuid("bundle", *[i["indicator_id"] for i in doc["indicators"]]),
        "objects": objects,
    }


def _rel(kind: str, src: str, dst: str, created: str, modified: str, mid: str) -> dict:
    return {
        "type": "relationship", "spec_version": "2.1",
        "id": "relationship--" + det_uuid("rel", kind, src, dst),
        "created": created, "modified": modified,
        "relationship_type": kind, "source_ref": src, "target_ref": dst,
        "object_marking_refs": [mid],
    }
