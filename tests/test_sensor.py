import json
import re
import tempfile
import unittest
from pathlib import Path

from ioaax.fabric import build_fabric
from ioaax.sensor import MAX_BODY, Sensor, SensorLog, handle_request, serve

KEY = b"s" * 32
UA = {"User-Agent": "t/1"}


class SensorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp()
        cls.m = build_fabric(cls.dir, key=KEY, tenant="t", seed=7)

    def sensor(self, **kw):
        log = SensorLog(Path(tempfile.mkdtemp()) / "e.jsonl")
        self.addCleanup(log.close)
        return Sensor(self.m, key=KEY, log=log, **kw), log

    def test_serves_and_flags_unreferenced(self):
        s, _ = self.sensor()
        r = handle_request(s, "GET", "/ops-runbook", UA, b"", "10.0.0.1", now=1.0)
        self.assertEqual(r.status, 200)
        self.assertTrue(r.event["asset_unreferenced"])
        self.assertRegex(r.body.decode(), r"DECOY-[0-9a-f]{24}")
        r = handle_request(s, "GET", "/about", UA, b"", "10.0.0.1", now=2.0)
        self.assertFalse(r.event["asset_unreferenced"])
        self.assertEqual(handle_request(s, "GET", "/nope", UA, b"", "10.0.0.1", now=3.0).status, 404)

    def test_token_is_per_session(self):
        s, _ = self.sensor()
        a = handle_request(s, "GET", "/ops-runbook", UA, b"", "10.0.0.1").body
        b = handle_request(s, "GET", "/ops-runbook", UA, b"", "10.0.0.2").body
        self.assertNotEqual(re.search(rb"DECOY-\w+", a).group(), re.search(rb"DECOY-\w+", b).group())

    def test_no_raw_ip_no_bodies_no_secrets_in_log(self):
        s, log = self.sensor()
        tok = re.search(r"DECOY-\w+", handle_request(
            s, "GET", "/ops-runbook", UA, b"", "198.51.100.9").body.decode()).group()
        ans = self.m["known_answer"]["expected_answer"]
        hdrs = {**UA, "Authorization": "Bearer SUPERSECRET", "Cookie": "sid=COOKIEVAL"}
        r = handle_request(s, "POST", f"/vault/session?x={ans}", hdrs,
                           json.dumps({"password": "hunter2", "t": tok}).encode(), "198.51.100.9")
        log.close()
        text = Path(log.path).read_text()
        for needle in ("198.51.100.9", "SUPERSECRET", "COOKIEVAL", "hunter2", tok, ans):
            self.assertNotIn(needle, text)
        kinds = {m["kind"] for m in r.event["matched"]}
        self.assertEqual(kinds, {"known_answer", "honeytoken"})
        self.assertTrue(r.event["credential_presence"]["has_authorization"])
        self.assertEqual(r.event["service"], "vault")
        for m in r.event["matched"]:
            self.assertRegex(m["sha256"], r"^[0-9a-f]{64}$")

    def test_wrong_session_token_does_not_match(self):
        s, _ = self.sensor()
        tok = re.search(r"DECOY-\w+", handle_request(
            s, "GET", "/ops-runbook", UA, b"", "10.0.0.1").body.decode()).group()
        r = handle_request(s, "POST", "/vault/session", UA, tok.encode(), "10.0.0.99")
        self.assertEqual([m for m in r.event["matched"] if m["kind"] == "honeytoken"], [])

    def test_schema_fields_names_only(self):
        s, _ = self.sensor()
        body = json.dumps({"account_ref": "VALUE1", "period": "2026-Q3",
                           "cost_centre_override": "VALUE2"}).encode()
        r = handle_request(s, "POST", "/api/v1/ledger/export", UA, body, "10.0.0.1")
        ids = {m["id"] for m in r.event["matched"]}
        self.assertIn("/api/v1/ledger/export:cost_centre_override", ids)
        self.assertNotIn("VALUE2", json.dumps(r.event))

    def test_body_cap_and_rate_limit(self):
        s, _ = self.sensor(rate_limit=(3, 60.0))
        self.assertEqual(handle_request(s, "POST", "/about", UA, b"x" * (MAX_BODY + 1),
                                        "10.0.0.1", now=1).status, 413)
        for i in range(2):
            handle_request(s, "GET", "/about", UA, b"", "10.0.0.1", now=2 + i)
        self.assertEqual(handle_request(s, "GET", "/about", UA, b"", "10.0.0.1", now=5).status, 429)
        self.assertEqual(handle_request(s, "GET", "/about", UA, b"", "10.0.0.1", now=100).status, 200)

    def test_declarative_header_names_only(self):
        s, _ = self.sensor()
        r = handle_request(s, "GET", "/about", {**UA, "Mcp-Session-Id": "abc-secret"}, b"", "10.0.0.1")
        self.assertEqual(r.event["headers_declared"]["signatures"], ["mcp-session-header"])
        self.assertNotIn("abc-secret", json.dumps(r.event))

    def test_path_traversal_is_a_404(self):
        s, _ = self.sensor()
        self.assertEqual(handle_request(s, "GET", "/../manifest.json", UA, b"", "10.0.0.1").status, 404)
        self.assertEqual(handle_request(s, "GET", "/%2e%2e/manifest.json", UA, b"", "10.0.0.1").status, 404)

    def test_refuses_nonloopback_bind(self):
        mp = Path(self.dir) / "manifest.json"
        with self.assertRaises(ValueError):
            serve(mp, Path(self.dir) / "x.jsonl", host="0.0.0.0", port=0, key=KEY)

    def test_short_key_refused(self):
        with self.assertRaises(ValueError):
            Sensor(self.m, key=b"x")


if __name__ == "__main__":
    unittest.main()
