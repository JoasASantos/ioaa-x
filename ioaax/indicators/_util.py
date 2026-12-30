"""Helpers shared by detectors. Matching happens here, inside the sensor; the
values matched on never leave the detector (only hashes and counts do)."""

from __future__ import annotations

from ..model import Event


def haystack(e: Event) -> str:
    """Everything adversary-controlled in one event, for in-sensor matching only."""
    return " ".join([e.path, e.request_body, *(e.request_headers or {}).values()])


def first_read(events: list[Event], asset: str) -> Event | None:
    """First event that fetched `asset` (matched on asset name or path)."""
    for e in events:
        if asset and (e.asset == asset or e.path == asset) and e.status < 400:
            return e
    return None
