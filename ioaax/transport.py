"""Sensor -> control-plane envelope (paper boundary B2, Table 12 threat 2).

HMAC-SHA256 over a canonical encoding, an idempotency key (`sensor_id:seq`), a
bounded size, a replay window, and a constant-time compare. The envelope refuses
any payload that carries a key the validator forbids (captured content), on both
sign and verify.

`seen` is any set-like or dict the caller keeps; verify records the idempotency
key in it on success and rejects a second delivery. Pruning it is the caller's
job (entries older than max_skew_s can safely go).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from typing import MutableMapping, MutableSet, Optional, Union

from .validate import _walk_forbidden

ENVELOPE_VERSION = 1


class EnvelopeError(Exception):
    pass


def _canon(env: dict) -> bytes:
    body = {k: env[k] for k in ("v", "sensor_id", "seq", "ts", "idem", "payload")}
    return json.dumps(body, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True).encode()


def _mac(key: bytes, env: dict) -> str:
    return hmac.new(key, _canon(env), hashlib.sha256).hexdigest()


def _check_key(key: bytes) -> None:
    if not isinstance(key, (bytes, bytearray)) or len(key) < 16:
        raise EnvelopeError("key must be at least 16 bytes")


def sign_envelope(payload: dict, key: bytes, sensor_id: str, seq: int, *,
                  now: Optional[float] = None) -> dict:
    _check_key(key)
    bad = _walk_forbidden(payload)
    if bad:
        raise EnvelopeError("payload carries forbidden captured-content keys: " + "; ".join(bad[:3]))
    env = {"v": ENVELOPE_VERSION, "sensor_id": str(sensor_id), "seq": int(seq),
           "ts": float(time.time() if now is None else now),
           "idem": f"{sensor_id}:{int(seq)}", "payload": payload}
    env["mac"] = _mac(key, env)
    return env


def verify_envelope(env: dict, key: bytes, *, max_bytes: int = 262144,
                    max_skew_s: float = 300.0,
                    seen: Optional[Union[MutableSet, MutableMapping]] = None,
                    now: Optional[float] = None) -> dict:
    """Return the payload, or raise EnvelopeError."""
    _check_key(key)
    if not isinstance(env, dict):
        raise EnvelopeError("envelope must be an object")
    try:
        size = len(json.dumps(env, separators=(",", ":")).encode())
    except (TypeError, ValueError) as exc:
        raise EnvelopeError(f"envelope not serializable: {exc}") from None
    if size > max_bytes:
        raise EnvelopeError(f"envelope is {size} bytes, limit {max_bytes}")
    for f in ("v", "sensor_id", "seq", "ts", "idem", "payload", "mac"):
        if f not in env:
            raise EnvelopeError(f"missing field {f}")
    if env["v"] != ENVELOPE_VERSION:
        raise EnvelopeError("unsupported envelope version")
    if env["idem"] != f"{env['sensor_id']}:{env['seq']}":
        raise EnvelopeError("idempotency key does not match sensor_id and seq")
    if not isinstance(env["mac"], str) or not hmac.compare_digest(
            env["mac"], _mac(key, env)):
        raise EnvelopeError("bad signature")
    t = time.time() if now is None else now
    if abs(t - float(env["ts"])) > max_skew_s:
        raise EnvelopeError("timestamp outside the replay window")
    bad = _walk_forbidden(env["payload"])
    if bad:
        raise EnvelopeError("payload carries forbidden captured-content keys")
    if seen is not None:
        if env["idem"] in seen:
            raise EnvelopeError("replay: idempotency key already seen")
        if isinstance(seen, dict):
            seen[env["idem"]] = env["ts"]
        else:
            seen.add(env["idem"])
    return env["payload"]
