"""OpenC2 command mapping for the response ladder (paper Table 9, Table 10).

Duck-typed on a ladder decision: `.rung.id` (or `.rung` as 'R2'), a session
reference (`.session_id`, `.session_ref`, or `.session`), and optionally
`.destination`, `.requires_human`, `.human_approved`.

Perimeter confinement (paper 11.3, 16): every command is scoped to one session
and, when it names a destination, the destination must lie inside the defender
perimeter. Nothing here can address a third party.
"""

from __future__ import annotations

from typing import Any

DEFAULT_PERIMETER = (".internal", ".example", ".invalid", ".local", ".test",
                     "localhost", "127.0.0.1", "::1")

_MAP = {
    "R0": ("query", "observe: full capture, no modification"),
    "R1": ("query", "enrich and alert"),
    "R2": ("update", "tarpit: progressive latency on decoy responses"),
    "R3": ("redirect", "synthetic maze: navigable synthetic surface"),
    "R4": ("update", "canary seeding: session-unique credentials in decoys"),
    "R5": ("redirect", "shadow routing to an isolated clone"),
}


def _get(obj: Any, *names: str) -> Any:
    for n in names:
        v = obj.get(n) if isinstance(obj, dict) else getattr(obj, n, None)
        if v is not None:
            return v
    return None


def to_openc2(decision: Any, *, perimeter: tuple[str, ...] = DEFAULT_PERIMETER) -> dict:
    rung = _get(decision, "rung")
    rid = rung if isinstance(rung, str) else _get(rung, "id", "name")
    if rid not in _MAP:
        raise ValueError(f"unknown rung {rid!r}")
    sref = _get(decision, "session_id", "session_ref", "session")
    if isinstance(sref, dict):
        sref = sref.get("session_id")
    if not sref:
        raise ValueError("a decision must carry a session reference: commands are session-scoped")

    if _get(decision, "requires_human") or rid == "R5":
        if not _get(decision, "human_approved"):
            raise ValueError(f"{rid} requires human approval before a command is issued")

    action, desc = _MAP[rid]
    args: dict = {"x-ioaa:rung": rid, "x-ioaa:description": desc,
                  "x-ioaa:scope": "defender_owned_assets_only"}
    dest = _get(decision, "destination")
    if dest:
        host = str(dest).split("://")[-1].split("/")[0].split(":")[0]
        if not any(host == p or host.endswith(p) for p in perimeter):
            raise ValueError(f"destination {dest!r} is outside the defender perimeter")
        args["x-ioaa:destination"] = dest
    if action == "redirect" and not dest:
        raise ValueError(f"{rid} redirect requires a defender-owned destination")

    return {
        "action": action,
        "target": {"x-ioaa:session": str(sref)},
        "args": args,
    }
