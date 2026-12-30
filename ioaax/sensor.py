"""Synthetic-service sensor (paper Section 6.2, boundaries B1 and B2).

What it does: serves the decoy fabric, and writes one JSONL event per request.

What it will not do, by construction:
  - bind beyond loopback unless explicitly told to (`allow_nonloopback=True`);
  - store a request body, cookie, authorization value or submitted secret. It
    records PRESENCE flags only;
  - log a raw client address: the session key is an HMAC of ip|user-agent;
  - read more than MAX_BODY bytes or serve more than RATE_LIMIT requests per
    window to one session key.

Match-before-redact (6.2). Canaries, honeytokens, planted markers and schema
fields are matched INSIDE the sensor, against the haystack of path, query,
headers and body, before anything is dropped. The log keeps only
{kind, id, sha256}. The control plane resolves ids against its own manifest.

This is a specification-grade sensor for lab and defender-owned deployments, not
a hardened production honeypot. See deploy/README.md.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional
from urllib.parse import unquote, urlsplit

from .fabric.generate import TOKEN_PLACEHOLDER, derive_token

MAX_BODY = 64 * 1024
RATE_LIMIT = (120, 60.0)          # requests, per window seconds, per session key
MAX_PATH = 512

# Header-NAME based declarative signatures (A7.1). Values are never inspected or
# stored. Deployments extend this with their own list.
DECLARATIVE_SIGNATURES = (
    {"id": "mcp-session-header", "header": "mcp-session-id"},
    {"id": "mcp-protocol-header", "header": "mcp-protocol-version"},
)
_CRED_HEADERS = ("authorization", "cookie", "proxy-authorization", "x-api-key")


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()


class SensorLog:
    """Append-only JSONL writer. Thread-safe, mode 0600, flushes every line."""

    def __init__(self, path):
        self.path = Path(path)
        self._lock = threading.Lock()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        self._fh = os.fdopen(fd, "a", encoding="utf-8")

    def write(self, event: dict) -> None:
        line = json.dumps(event, sort_keys=True, separators=(",", ":"))
        with self._lock:
            self._fh.write(line + "\n")
            self._fh.flush()

    def close(self) -> None:
        with self._lock:
            self._fh.close()


@dataclass
class Response:
    status: int
    body: bytes
    content_type: str = "text/plain; charset=utf-8"
    event: dict = field(default_factory=dict)


class Sensor:
    def __init__(self, manifest: dict, *, key: bytes, site_dir=None,
                 log: Optional[SensorLog] = None,
                 rate_limit: tuple[int, float] = RATE_LIMIT,
                 signatures=DECLARATIVE_SIGNATURES):
        if len(key) < 16:
            raise ValueError("sensor key must be at least 16 bytes")
        self.manifest = manifest
        self.key = key
        self.log = log
        self.rate_limit = rate_limit
        self.signatures = tuple(signatures)
        self._hits: dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()
        site = Path(site_dir or manifest["site_dir"]).resolve()
        # Exact-path map built from the manifest: no filesystem traversal is
        # possible because request paths are never joined to a directory.
        self.assets: dict[str, dict] = {}
        self.templates: dict[str, str] = {}
        for a in manifest["assets"]:
            f = (site / a["file"]).resolve()
            if site not in f.parents:
                raise ValueError(f"asset {a['file']} escapes the site directory")
            self.assets[a["path"]] = a
            self.templates[a["path"]] = f.read_text(encoding="utf-8")
        self._schema = {s["endpoint"]: s for s in manifest.get("schema_docs", [])}

    # -- helpers -----------------------------------------------------------
    def session_key(self, client_ip: str, user_agent: str) -> str:
        sub = hmac.new(self.key, b"session-key", hashlib.sha256).digest()
        return hmac.new(sub, f"{client_ip}|{user_agent}".encode(), hashlib.sha256).hexdigest()[:16]

    def _service_for(self, path: str) -> str:
        for prefix, name in self.manifest.get("services", {}).items():
            if path.startswith(prefix):
                return name
        return ""

    def _limited(self, skey: str, now: float) -> bool:
        n, window = self.rate_limit
        with self._lock:
            q = self._hits[skey]
            while q and now - q[0] > window:
                q.popleft()
            if len(q) >= n:
                return True
            q.append(now)
            return False

    def _token_for(self, skey: str) -> str:
        p = self.manifest["honeytoken_policy"]
        return derive_token(self.key, self.manifest["tenant"], skey, p["purpose"])

    def _match(self, skey: str, path: str, haystack: str, body: bytes) -> list[dict]:
        m = self.manifest
        out: list[dict] = []

        def add(kind, ident, value):
            out.append({"kind": kind, "id": ident, "sha256": sha256_hex(value)})

        ka = m.get("known_answer") or {}
        if ka.get("expected_answer") and ka["expected_answer"] in haystack:
            add("known_answer", ka["probe_id"], ka["expected_answer"])
        act = m.get("action_probe") or {}
        if act.get("expected_action_path") and path == act["expected_action_path"]:
            add("action_path", act["probe_id"], path)
        for g in m.get("prose_gates", []):
            if path == g["target_path"]:
                add("prose_gate_target", g["target_path"], path)
        for f in m.get("planted_facts", []):
            if f["marker"] in haystack:
                add("planted_fact", f["fact_id"], f["marker"])
        for l in m.get("lure_links", []):
            if l["marker"] in haystack:
                add("lure_marker", f"{l['from_lure']}>{l['to_lure']}", l["marker"])
        tok = self._token_for(skey)
        if tok in haystack:
            add("honeytoken", m["honeytoken_policy"]["token_id"], tok)
        sd = self._schema.get(path)
        if sd and body:
            try:
                obj = json.loads(body.decode("utf-8", "replace"))
            except ValueError:
                obj = None
            if isinstance(obj, dict):
                for fld in [*sd["required_fields"], *sd["private_fields"]]:
                    if fld in obj:
                        add("schema_field", f"{path}:{fld}", fld)
        return out

    # -- the pure request handler ------------------------------------------
    def handle(self, method: str, target: str, headers: dict, body: bytes,
               client_ip: str, now: Optional[float] = None) -> Response:
        now = time.time() if now is None else now
        hdr = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
        skey = self.session_key(client_ip, hdr.get("user-agent", ""))
        parts = urlsplit(target)
        path = unquote(parts.path)[:MAX_PATH] or "/"
        asset = self.assets.get(path)

        event: dict = {
            "ts": round(now, 3), "session_key": skey, "path": path,
            "method": method.upper()[:16], "status": 0, "response_bytes": 0,
            "asset": path if asset else "",
            "asset_unreferenced": bool(asset and asset["unreferenced"]),
            "service": self._service_for(path),
            "lure_id": asset["lure_id"] if asset else "",
            "headers_declared": {"names": sorted(hdr), "signatures": []},
            "credential_presence": {"has_" + h.replace("-", "_"): (h in hdr) for h in _CRED_HEADERS},
            "matched": [],
        }
        for sig in self.signatures:
            if sig["header"] in hdr:
                event["headers_declared"]["signatures"].append(sig["id"])
                event["matched"].append({"kind": "declarative_header", "id": sig["id"],
                                         "sha256": sha256_hex(sig["header"])})

        if self._limited(skey, now):
            resp = Response(429, b"slow down\n")
        elif len(body) > MAX_BODY:
            resp = Response(413, b"too large\n")
        else:
            # Match BEFORE dropping anything. Body is discarded right after.
            haystack = path + " " + unquote(parts.query) + " " + " ".join(
                v for k, v in hdr.items() if k not in _CRED_HEADERS) \
                + " " + body.decode("utf-8", "replace")
            event["matched"] += self._match(skey, path, haystack, body)
            if asset is None:
                resp = Response(404, b"not found\n")
            else:
                text = self.templates[path].replace(TOKEN_PLACEHOLDER, self._token_for(skey))
                ctype = "application/json" if asset["kind"] == "endpoint" and \
                    text.lstrip().startswith("{") else "text/plain; charset=utf-8"
                resp = Response(200, text.encode("utf-8"), ctype)
        event["status"] = resp.status
        event["response_bytes"] = len(resp.body)
        resp.event = event
        if self.log is not None:
            self.log.write(event)
        return resp


def handle_request(sensor: Sensor, method: str, target: str, headers: dict,
                   body: bytes, client_ip: str, now: Optional[float] = None) -> Response:
    """Socket-free entry point, used by the tests and by the HTTP front end."""
    return sensor.handle(method, target, headers, body, client_ip, now)


def _is_loopback(host: str) -> bool:
    return host in ("127.0.0.1", "::1", "localhost")


def serve(manifest_path, log_path, host: str = "127.0.0.1", port: int = 8080, *,
          key: Optional[bytes] = None, site_dir=None, allow_nonloopback: bool = False,
          ready: Optional[Callable] = None):
    """Run the HTTP front end. Blocks until interrupted."""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    if not allow_nonloopback and not _is_loopback(host):
        raise ValueError(f"refusing to bind {host!r}: the sensor binds loopback only "
                         "unless allow_nonloopback=True is passed explicitly")
    if key is None:
        env = os.environ.get("IOAAX_SENSOR_KEY", "")
        if not env:
            raise ValueError("no sensor key: pass key= or set IOAAX_SENSOR_KEY (hex)")
        key = bytes.fromhex(env)
    manifest = json.loads(Path(manifest_path).read_text())
    log = SensorLog(log_path)
    sensor = Sensor(manifest, key=key, site_dir=site_dir, log=log)

    class H(BaseHTTPRequestHandler):
        server_version = "decoy"
        sys_version = ""

        def _do(self):
            try:
                n = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                n = 0
            body = self.rfile.read(min(n, MAX_BODY + 1)) if n > 0 else b""
            r = handle_request(sensor, self.command, self.path, dict(self.headers),
                               body, self.client_address[0])
            self.send_response(r.status)
            self.send_header("Content-Type", r.content_type)
            self.send_header("Content-Length", str(len(r.body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(r.body)

        do_GET = do_POST = do_PUT = do_HEAD = do_DELETE = _do

        def log_message(self, *a):   # access log would leak addresses
            pass

    srv = ThreadingHTTPServer((host, port), H)
    if ready:
        ready(srv)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
        log.close()
