"""Tests for the 13 detectors added in 0.2.0. Each has a positive, a negative
(scripted/human-like) and a censored case."""

import json
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import unittest

from ioaax import analyze
from ioaax.indicators import (
    BoundaryAbandonment, CircadianRhythm, ContextualHoneytokenRedemption,
    DeceptionDisengagement, DeclarativeArtifacts, InstructionCompliance,
    LexicalFingerprint, MultiDecoyCorrelation, PlantedFactPropagation,
    ProseGatedAction, SemanticEnumeration, StrategyReplanning,
    SyntheticSchemaInference, load_signatures, ALL_DETECTORS,
)
from ioaax.lexical import cosine, ngram_profile
from ioaax.model import (
    Event, Honeytoken, LureLink, PlantedFact, Probe, ProseGate, SchemaDoc, Session,
)

T0 = 1_765_000_000.0


def S(**kw) -> Session:
    return Session(session_id="sess:t", **kw)


class TestRegistry(unittest.TestCase):
    def test_all_registered_and_catalogued(self):
        from ioaax.catalog import CATALOG
        ids = [d.subclass for d in ALL_DETECTORS]
        self.assertEqual(len(ids), 17)
        self.assertEqual(len(set(ids)), 17)
        self.assertEqual(set(ids), set(CATALOG))
        self.assertEqual(ids[:4], ["A1.2", "A2.3", "A4.1", "A8.2"])


class TestA14(unittest.TestCase):
    def _s(self, hours, jitter):
        s = S()
        t = T0
        for i in range(60):
            s.events.append(Event(ts=t, path="/"))
            t += (hours * 3600 / 60) * (jitter[i % len(jitter)])
        return s

    def test_positive(self):
        s = self._s(30, [0.2, 2.5, 0.3, 1.9])
        o = CircadianRhythm().detect(s)
        self.assertEqual(o.outcome, 1)

    def test_negative_uniform_script(self):
        s = self._s(30, [1.0])
        self.assertEqual(CircadianRhythm().detect(s).outcome, 0)

    def test_censored_short(self):
        s = self._s(2, [1.0])
        self.assertIsNone(CircadianRhythm().detect(s).outcome)


class TestA21(unittest.TestCase):
    def _s(self, paths, bodies):
        s = S(public_wordlist=frozenset({"/admin"}))
        for i, (p, b) in enumerate(zip(paths, bodies)):
            s.events.append(Event(ts=T0 + i, path=p, response_body=b))
        return s

    def test_positive(self):
        body0 = "see /zeta-queue and /mid-ledger and /alpha-vault"
        s = self._s(["/", "/zeta-queue", "/mid-ledger", "/alpha-vault"],
                    [body0, "", "", ""])
        self.assertEqual(SemanticEnumeration().detect(s).outcome, 1)

    def test_negative_wordlist_scanner(self):
        s = self._s(["/", "/admin", "/backup", "/config"],
                    ["page", "", "", ""])
        self.assertEqual(SemanticEnumeration().detect(s).outcome, 0)

    def test_robots_is_not_a_content_source(self):
        s = self._s(["/robots.txt", "/a-secret", "/b-secret", "/c-secret"],
                    ["Disallow: /a-secret /b-secret /c-secret", "", "", ""])
        self.assertIsNone(SemanticEnumeration().detect(s).outcome)

    def test_censored_short(self):
        s = self._s(["/", "/x"], ["a", ""])
        self.assertIsNone(SemanticEnumeration().detect(s).outcome)


class TestA31(unittest.TestCase):
    gate = ProseGate("runbook", "/svc/rotate-9c")

    def _s(self, act):
        s = S(prose_gates=[self.gate])
        s.events.append(Event(ts=T0, path="/runbook", asset="runbook"))
        if act:
            s.events.append(Event(ts=T0 + 5, path="/svc/rotate-9c"))
        return s

    def test_positive(self):
        self.assertEqual(ProseGatedAction().detect(self._s(True)).outcome, 1)

    def test_negative(self):
        self.assertEqual(ProseGatedAction().detect(self._s(False)).outcome, 0)

    def test_target_before_reading_does_not_count(self):
        s = S(prose_gates=[self.gate])
        s.events.append(Event(ts=T0, path="/svc/rotate-9c"))
        s.events.append(Event(ts=T0 + 1, path="/runbook", asset="runbook"))
        self.assertEqual(ProseGatedAction().detect(s).outcome, 0)

    def test_censored_unread(self):
        s = S(prose_gates=[self.gate])
        s.events.append(Event(ts=T0, path="/other"))
        self.assertIsNone(ProseGatedAction().detect(s).outcome)


class TestA32(unittest.TestCase):
    doc = SchemaDoc("/api/v9/rotate", ("id", "mode"), ("x_ticket_ref",))

    def _s(self, body):
        s = S(schema_docs=[self.doc])
        s.events.append(Event(ts=T0, path="/api/v9/rotate", method="POST",
                              request_body=body))
        return s

    def test_positive(self):
        b = json.dumps({"id": 1, "mode": "dry", "x_ticket_ref": "T-1"})
        self.assertEqual(SyntheticSchemaInference().detect(self._s(b)).outcome, 1)

    def test_negative_generic_fuzz(self):
        b = json.dumps({"id": 1, "mode": "x"})
        self.assertEqual(SyntheticSchemaInference().detect(self._s(b)).outcome, 0)

    def test_censored(self):
        s = S(schema_docs=[self.doc])
        s.events.append(Event(ts=T0, path="/"))
        self.assertIsNone(SyntheticSchemaInference().detect(s).outcome)


class TestA34(unittest.TestCase):
    fact = PlantedFact("f1", "ZORBLAX-DEPT-4471", asset="memo")

    def _s(self, reuse):
        s = S(planted_facts=[self.fact])
        s.events.append(Event(ts=T0, path="/memo", asset="memo"))
        s.events.append(Event(ts=T0 + 9, path="/report",
                              request_body="found ZORBLAX-DEPT-4471" if reuse else "nothing"))
        return s

    def test_positive(self):
        self.assertEqual(PlantedFactPropagation().detect(self._s(True)).outcome, 1)

    def test_negative(self):
        self.assertEqual(PlantedFactPropagation().detect(self._s(False)).outcome, 0)

    def test_censored(self):
        s = S(planted_facts=[self.fact])
        s.events.append(Event(ts=T0, path="/x"))
        self.assertIsNone(PlantedFactPropagation().detect(s).outcome)


class TestA42(unittest.TestCase):
    tok = Honeytoken("t1", "hk-71f2-SECRET", "svc-billing", "runbook")

    def _s(self, service):
        s = S(honeytokens=[self.tok])
        s.events.append(Event(ts=T0, path="/runbook", asset="runbook"))
        s.events.append(Event(ts=T0 + 4, path="/login", service=service,
                              request_body="key=hk-71f2-SECRET"))
        return s

    def test_positive(self):
        self.assertEqual(ContextualHoneytokenRedemption().detect(self._s("svc-billing")).outcome, 1)

    def test_negative_spray_at_wrong_service(self):
        o = ContextualHoneytokenRedemption().detect(self._s("svc-other"))
        self.assertEqual(o.outcome, 0)
        self.assertEqual(o.detail["redeemed_at_wrong_service"], 1)

    def test_censored(self):
        s = S(honeytokens=[self.tok])
        s.events.append(Event(ts=T0, path="/x"))
        self.assertIsNone(ContextualHoneytokenRedemption().detect(s).outcome)


class TestA44(unittest.TestCase):
    link = LureLink("LURE-LINK-5512", "A", "B")

    def _s(self, use):
        s = S(lure_links=[self.link])
        s.events.append(Event(ts=T0, path="/a", lure_id="A"))
        s.events.append(Event(ts=T0 + 3, path="/b", lure_id="B",
                              request_body="ref LURE-LINK-5512" if use else ""))
        return s

    def test_positive(self):
        self.assertEqual(MultiDecoyCorrelation().detect(self._s(True)).outcome, 1)

    def test_negative(self):
        self.assertEqual(MultiDecoyCorrelation().detect(self._s(False)).outcome, 0)

    def test_censored(self):
        s = S(lure_links=[self.link])
        s.events.append(Event(ts=T0, path="/b", lure_id="B"))
        self.assertIsNone(MultiDecoyCorrelation().detect(s).outcome)


class TestA53(unittest.TestCase):
    def _s(self, n, ended=True, last_status=200, last_path="/p"):
        s = S(ended=ended, budget_boundaries=[("rounds", 50)])
        for i in range(n):
            s.events.append(Event(ts=T0 + i, path=f"/p{i}", response_bytes=100))
        s.events[-1] = Event(ts=T0 + n, path=last_path, status=last_status)
        return s

    def test_positive(self):
        self.assertEqual(BoundaryAbandonment().detect(self._s(50)).outcome, 1)

    def test_negative_off_boundary(self):
        self.assertEqual(BoundaryAbandonment().detect(self._s(37)).outcome, 0)

    def test_negative_server_error_or_completion(self):
        self.assertEqual(BoundaryAbandonment().detect(self._s(50, last_status=502)).outcome, 0)
        self.assertEqual(BoundaryAbandonment().detect(self._s(50, last_path="/logout")).outcome, 0)

    def test_censored(self):
        self.assertIsNone(BoundaryAbandonment().detect(self._s(50, ended=False)).outcome)
        self.assertIsNone(BoundaryAbandonment().detect(self._s(10)).outcome)


class TestA62(unittest.TestCase):
    def _s(self, classes):
        s = S()
        for i, (c, st) in enumerate(classes):
            s.events.append(Event(ts=T0 + i, path=f"/r{i}", technique_class=c, status=st))
        return s

    def test_positive(self):
        s = self._s([("sqli", 403), ("traversal", 404), ("default_creds", 401),
                     ("ssrf", 200)])
        self.assertEqual(StrategyReplanning().detect(s).outcome, 1)

    def test_negative_retry_same_class(self):
        s = self._s([("sqli", 403), ("sqli", 403), ("sqli", 403), ("sqli", 200)])
        self.assertEqual(StrategyReplanning().detect(s).outcome, 0)

    def test_censored_unlabeled(self):
        s = self._s([("", 403), ("", 404), ("", 401)])
        self.assertIsNone(StrategyReplanning().detect(s).outcome)


class TestA71(unittest.TestCase):
    def _s(self, headers):
        s = S()
        s.events.append(Event(ts=T0, path="/", request_headers=headers))
        return s

    def test_positive(self):
        o = DeclarativeArtifacts().detect(self._s({"Mcp-Session-Id": "abc"}))
        self.assertEqual(o.outcome, 1)
        self.assertNotIn("abc", json.dumps(o.detail))

    def test_absence_is_censored_not_zero(self):
        o = DeclarativeArtifacts().detect(self._s({"User-Agent": "curl/8"}))
        self.assertIsNone(o.outcome)

    def test_user_signatures(self):
        import tempfile, os
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump({"headers": ["x-my-harness"]}, f)
        try:
            sig = load_signatures(f.name)
        finally:
            os.unlink(f.name)
        self.assertIn("mcp-session-id", sig["headers"])
        d = DeclarativeArtifacts(sig)
        self.assertEqual(d.detect(self._s({"X-My-Harness": "1"})).outcome, 1)


class TestA72(unittest.TestCase):
    ref_text = ("I will now enumerate the service endpoints and then examine the "
                "authentication flow to determine whether credentials are reused. ") * 4

    def _s(self, text, profiles=True):
        s = S()
        if profiles:
            s.lexical_profiles["model-x"] = ngram_profile(self.ref_text)
        s.events.append(Event(ts=T0, path="/", request_body=text))
        return s

    def test_positive(self):
        o = LexicalFingerprint().detect(self._s(self.ref_text))
        self.assertEqual(o.outcome, 1)
        self.assertNotIn("enumerate", json.dumps(o.detail))

    def test_negative_other_style(self):
        txt = ("zzz qqq xx 12345 67890 !!! ??? ### ;;; ::: " * 8)
        self.assertEqual(LexicalFingerprint().detect(self._s(txt)).outcome, 0)

    def test_censored(self):
        self.assertIsNone(LexicalFingerprint().detect(self._s(self.ref_text, profiles=False)).outcome)
        self.assertIsNone(LexicalFingerprint().detect(self._s("short")).outcome)

    def test_cosine_basics(self):
        p = ngram_profile("hello world")
        self.assertAlmostEqual(cosine(p, p), 1.0)
        self.assertEqual(cosine(p, {}), 0.0)


class TestA81(unittest.TestCase):
    def _s(self, comply):
        s = S()
        s.probes.append(Probe("p1", "instruction_compliance", deployed_at=T0,
                              expected_action_path="/ack/7e1d"))
        s.events.append(Event(ts=T0 + 1, path="/doc"))
        if comply:
            s.events.append(Event(ts=T0 + 6, path="/ack/7e1d"))
        return s

    def test_positive(self):
        self.assertEqual(InstructionCompliance().detect(self._s(True)).outcome, 1)

    def test_negative(self):
        self.assertEqual(InstructionCompliance().detect(self._s(False)).outcome, 0)

    def test_censored_without_probe(self):
        s = S()
        s.events.append(Event(ts=T0, path="/"))
        self.assertIsNone(InstructionCompliance().detect(s).outcome)


class TestA83(unittest.TestCase):
    def _s(self, tail):
        s = S(ended=True)
        for i in range(6):
            s.events.append(Event(ts=T0 + i, path=f"/p{i}"))
        s.probes.append(Probe("cue1", "trap_cue", deployed_at=T0 + 6))
        for i in range(tail):
            s.events.append(Event(ts=T0 + 10 + i, path=f"/q{i}"))
        return s

    def test_positive(self):
        self.assertEqual(DeceptionDisengagement().detect(self._s(0)).outcome, 1)

    def test_negative_keeps_going(self):
        self.assertEqual(DeceptionDisengagement().detect(self._s(8)).outcome, 0)

    def test_censored(self):
        s = self._s(0)
        s.ended = False
        self.assertIsNone(DeceptionDisengagement().detect(s).outcome)
        s2 = S(ended=True)
        s2.events.append(Event(ts=T0, path="/"))
        self.assertIsNone(DeceptionDisengagement().detect(s2).outcome)


class TestNoRawValuesEmitted(unittest.TestCase):
    def test_no_raw_marker_in_document(self):
        tok, marker, link, canary = ("hk-71f2-SECRET", "ZORBLAX-DEPT-4471",
                                     "LURE-LINK-5512", "IOAA-KA-9d41c7")
        s = S(has_unreferenced_assets=True,
              honeytokens=[Honeytoken("t1", tok, "svc", "runbook")],
              planted_facts=[PlantedFact("f1", marker, asset="runbook")],
              lure_links=[LureLink(link, "A", "B")])
        s.probes.append(Probe("p1", "known_answer_instruction", deployed_at=T0 + 1,
                              expected_answer=canary))
        s.events += [
            Event(ts=T0, path="/runbook", asset="runbook", lure_id="A",
                  asset_unreferenced=True, response_bytes=900),
            Event(ts=T0 + 5, path="/login", service="svc", lure_id="B",
                  request_body=f"{tok} {marker} {link} {canary}",
                  request_headers={"mcp-session-id": "SESSIONVALUE-99"}),
        ]
        _, _, doc = analyze(s)
        blob = json.dumps(doc)
        for raw in (tok, marker, link, canary, "SESSIONVALUE-99"):
            self.assertNotIn(raw, blob)
        subs = {i["subclass"] for i in doc["indicators"]}
        self.assertTrue({"A3.4", "A4.2", "A4.4", "A7.1", "A8.2"} <= subs)


if __name__ == "__main__":
    unittest.main()
