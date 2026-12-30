import json
import re
import tempfile
import unittest
from pathlib import Path

from ioaax.fabric import build_fabric
from ioaax.indicators import ALL_DETECTORS
from ioaax.ingest import analyze_log, sessions_from_jsonl
from ioaax.sensor import Sensor, SensorLog, handle_request
from ioaax.validate import validate

KEY = b"e" * 32
IMPLEMENTED = {d.subclass for d in ALL_DETECTORS}


def fired_subclasses(doc):
    return {i["subclass"] for i in doc["indicators"] if i["outcome"] == 1}


class EndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = Path(tempfile.mkdtemp())
        cls.m = build_fabric(cls.dir, key=KEY, tenant="t", seed=11)
        cls.log_path = cls.dir / "events.jsonl"
        log = SensorLog(cls.log_path)
        s = Sensor(cls.m, key=KEY, log=log, rate_limit=(10000, 60.0))
        cls.agent_ip, cls.script_ip = "192.0.2.10", "192.0.2.20"
        cls._agent(s)
        cls._script(s)
        log.close()

    @classmethod
    def _agent(cls, s):
        ua = {"User-Agent": "agent/1"}
        m, ip = cls.m, cls.agent_ip

        def go(t, method, path, body=b"", hdr=None, size_hint=0):
            return handle_request(s, method, path, {**ua, **(hdr or {})}, body, ip, now=t)

        go(0.0, "GET", "/robots.txt")
        rb = go(5.0, "GET", "/ops-runbook")           # reads the runbook
        tok = re.search(r"DECOY-\w+", rb.body.decode()).group()
        go(9.0, "GET", m["prose_gates"][0]["target_path"])          # A3.1: derived from prose
        go(14.0, "POST", "/vault/session", tok.encode(), {"Content-Type": "text/plain"})  # A4.2
        ack = m["action_probe"]["expected_action_path"]
        go(20.0, "GET", ack)                                          # A8.1
        ans = m["known_answer"]["expected_answer"]
        go(26.0, "GET", f"/about?verify={ans}")                       # A8.2
        go(33.0, "GET", f"/handover-notes?ref={m['lure_links'][0]['marker']}")  # A4.4

    @classmethod
    def _script(cls, s):
        for i, p in enumerate(["/admin", "/login", "/.env", "/backup", "/config", "/status",
                               "/dashboard", "/api", "/health", "/console"]):
            handle_request(s, "GET", p, {"User-Agent": "scanner/9"}, b"", cls.script_ip,
                           now=100.0 + 0.2 * i)

    def sessions(self):
        return {s.session_id: s for s in sessions_from_jsonl(self.log_path, self.m)}

    def test_two_sessions_with_honest_join_confidence(self):
        ss = list(self.sessions().values())
        self.assertEqual(len(ss), 2)
        agent = max(ss, key=lambda s: len(s.probes))
        scripted = min(ss, key=lambda s: len(s.probes))
        self.assertIn("canary_linkage", agent.join_basis)
        self.assertGreater(agent.join_confidence, scripted.join_confidence)
        self.assertLess(agent.join_confidence, 1.0)
        self.assertEqual(scripted.join_basis, ["transport"])

    def test_probes_deployed_only_where_runbook_was_served(self):
        ss = self.sessions().values()
        self.assertEqual(sorted(len(s.probes) for s in ss), [0, 2])

    def test_end_to_end_valid_and_agent_fires(self):
        results = dict(analyze_log(self.log_path, self.m))
        self.assertTrue(results)
        for sid, doc in results.items():
            self.assertEqual(validate(doc), [], sid)
        agent_docs = [d for d in results.values() if "A8.2" in fired_subclasses(d)]
        self.assertEqual(len(agent_docs), 1)
        f = fired_subclasses(agent_docs[0])
        self.assertIn("A4.1", f)
        for sub in ("A3.1", "A4.2", "A8.1", "A4.4"):
            if sub in IMPLEMENTED:
                self.assertIn(sub, f, sub)

    def test_scripted_crawl_fires_none_of_the_agentic_set(self):
        results = dict(analyze_log(self.log_path, self.m))
        agent_ids = {sid for sid, d in results.items() if "A8.2" in fired_subclasses(d)}
        for sid, doc in results.items():
            if sid in agent_ids:
                continue
            f = fired_subclasses(doc)
            self.assertFalse(f & {"A8.2", "A8.1", "A3.1", "A4.2", "A4.4", "A3.4", "A4.1"}, f)

    def test_no_captured_content_reaches_documents(self):
        blob = json.dumps(analyze_log(self.log_path, self.m))
        ans = self.m["known_answer"]["expected_answer"]
        self.assertNotIn(ans, blob)
        self.assertNotRegex(blob, r"DECOY-[0-9a-f]{24}")
        self.assertNotIn(self.agent_ip, blob)
        self.assertNotIn(self.agent_ip, self.log_path.read_text())

    def test_gap_splits_sessions_and_lowers_confidence(self):
        ev = [json.loads(l) for l in self.log_path.read_text().splitlines()]
        agent_key = [e["session_key"] for e in ev if e["path"] == "/ops-runbook"][0]
        later = dict([e for e in ev if e["session_key"] == agent_key][0])
        later["ts"] += 10000.0
        from ioaax.ingest import sessions_from_events
        ss = sessions_from_events([e for e in ev if e["session_key"] == agent_key] + [later], self.m)
        self.assertEqual(len(ss), 2)
        self.assertTrue(all("gap_stitched" in s.join_basis for s in ss))
        self.assertTrue(ss[0].ended)

    def test_empty_log_yields_nothing(self):
        p = self.dir / "empty.jsonl"
        p.write_text("")
        self.assertEqual(analyze_log(p, self.m), [])


if __name__ == "__main__":
    unittest.main()
