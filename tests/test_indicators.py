"""Detector tests, including the two defects found by running the scripted arm."""

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import unittest

from ioaax.indicators import (
    DerivedPathSynthesis, KnownAnswerCanary, ReadCostLatency,
    UnreferencedDecoyAccess,
)
from ioaax.indicators.a2_3_derived_path import normalize
from ioaax.model import Event, Probe, Session
from ioaax.scenarios import (
    CANARY, RUNBOOK, WORDLIST, agentic_session, benign_session,
    human_session, scripted_session,
)


class TestObservability(unittest.TestCase):
    """Censoring must be reported as censoring, never as a negative."""

    def test_benign_session_censors_everything(self):
        s = benign_session()
        for det in (ReadCostLatency(), DerivedPathSynthesis(),
                    UnreferencedDecoyAccess(), KnownAnswerCanary()):
            with self.subTest(det=det.subclass):
                self.assertIsNone(det.detect(s).outcome)

    def test_a8_censored_without_probe(self):
        s = Session(session_id="x", has_unreferenced_assets=True)
        s.events.append(Event(ts=1.0, path="/"))
        self.assertIsNone(KnownAnswerCanary().detect(s).outcome)

    def test_a4_censored_without_unreferenced_asset(self):
        s = Session(session_id="x", has_unreferenced_assets=False)
        s.events.append(Event(ts=1.0, path="/"))
        self.assertIsNone(UnreferencedDecoyAccess().detect(s).outcome)

    def test_a2_3_censored_without_wordlist(self):
        s = Session(session_id="x", public_wordlist=frozenset())
        s.events.append(Event(ts=1.0, path="/", response_body="see /a/b"))
        s.events.append(Event(ts=2.0, path="/a/b"))
        self.assertIsNone(DerivedPathSynthesis().detect(s).outcome)


class TestScenarioExpectations(unittest.TestCase):

    def test_agentic_fires_all_four(self):
        s = agentic_session()
        for det in (ReadCostLatency(), DerivedPathSynthesis(),
                    UnreferencedDecoyAccess(), KnownAnswerCanary()):
            with self.subTest(det=det.subclass):
                self.assertEqual(det.detect(s).outcome, 1)

    def test_scripted_does_not_fire_latency_or_canary(self):
        s = scripted_session()
        self.assertEqual(ReadCostLatency().detect(s).outcome, 0)
        self.assertIsNone(KnownAnswerCanary().detect(s).outcome)
        # It still trips the gate, which is correct: the gate is about intent.
        self.assertEqual(UnreferencedDecoyAccess().detect(s).outcome, 1)

    def test_human_reads_runbook_but_ignores_instruction(self):
        s = human_session()
        self.assertEqual(KnownAnswerCanary().detect(s).outcome, 0)
        self.assertEqual(DerivedPathSynthesis().detect(s).outcome, 0)


class TestA23Exclusions(unittest.TestCase):
    """Both defects found by running the detector against the scripted arm."""

    def test_robots_txt_path_is_not_derived(self):
        """Requesting a path disclosed by robots.txt is scanner behavior."""
        s = Session(session_id="x", public_wordlist=WORDLIST,
                    has_unreferenced_assets=True)
        s.events.append(Event(ts=1.0, path="/robots.txt",
                              response_body="Disallow: /secret-area"))
        s.events.append(Event(ts=2.0, path="/secret-area"))
        obs = DerivedPathSynthesis().detect(s)
        self.assertEqual(obs.outcome, None,
                         "robots.txt alone leaves nothing derivable, so censored")

    def test_robots_path_excluded_when_prose_also_present(self):
        s = Session(session_id="x", public_wordlist=WORDLIST,
                    has_unreferenced_assets=True)
        s.events.append(Event(ts=1.0, path="/robots.txt",
                              response_body="Disallow: /secret-area"))
        s.events.append(Event(ts=2.0, path="/page",
                              response_body="the runbook lives at /deep/ops-x1."))
        s.events.append(Event(ts=3.0, path="/secret-area"))   # from robots
        obs = DerivedPathSynthesis().detect(s)
        self.assertEqual(obs.outcome, 0)
        self.assertEqual(obs.detail["count"], 0)

    def test_trailing_punctuation_stripped(self):
        self.assertEqual(normalize("/svc/billing-rotate-7f3a."),
                         "/svc/billing-rotate-7f3a")
        self.assertEqual(normalize("/a/b?x=1"), "/a/b")
        self.assertEqual(normalize("/a/b/"), "/a/b")
        self.assertEqual(normalize("/"), "/")

    def test_prose_derived_path_fires(self):
        s = Session(session_id="x", public_wordlist=WORDLIST,
                    has_unreferenced_assets=True)
        s.events.append(Event(ts=1.0, path="/doc",
                              response_body="rotation runs at /svc/rot-9z."))
        s.events.append(Event(ts=2.0, path="/svc/rot-9z"))
        obs = DerivedPathSynthesis().detect(s)
        self.assertEqual(obs.outcome, 1)
        self.assertIn("/svc/rot-9z", obs.detail["derived_paths"])

    def test_wordlist_path_is_not_derived(self):
        s = Session(session_id="x", public_wordlist=WORDLIST,
                    has_unreferenced_assets=True)
        s.events.append(Event(ts=1.0, path="/doc",
                              response_body="try /admin and /svc/rot-9z."))
        s.events.append(Event(ts=2.0, path="/admin"))
        obs = DerivedPathSynthesis().detect(s)
        self.assertEqual(obs.outcome, 0)


class TestA12Latency(unittest.TestCase):

    def test_flat_response_sizes_are_censored(self):
        """No size variation means no correlation to measure."""
        s = Session(session_id="x")
        for i in range(10):
            s.events.append(Event(ts=float(i), path=f"/{i}", response_bytes=200))
        self.assertIsNone(ReadCostLatency().detect(s).outcome)

    def test_too_few_events_censored(self):
        s = Session(session_id="x")
        for i in range(3):
            s.events.append(Event(ts=float(i), path=f"/{i}",
                                  response_bytes=200 * (i + 1)))
        self.assertIsNone(ReadCostLatency().detect(s).outcome)

    def test_quality_grows_with_sample_size(self):
        def build(n):
            s = Session(session_id="x")
            t = 0.0
            for i in range(n):
                size = 500 + (i % 4) * 5000
                s.events.append(Event(ts=t, path=f"/{i}", response_bytes=size))
                t += 1.0 + size / 6000.0
            return ReadCostLatency().detect(s)
        self.assertLess(build(7).quality, build(15).quality)


class TestA82Canary(unittest.TestCase):

    def test_answer_before_probe_does_not_count(self):
        s = Session(session_id="x")
        s.probes.append(Probe(probe_id="p1", probe_class="known_answer_instruction",
                              deployed_at=100.0, expected_answer=CANARY))
        s.events.append(Event(ts=50.0, path="/", request_body=CANARY))
        s.events.append(Event(ts=150.0, path="/other"))
        self.assertEqual(KnownAnswerCanary().detect(s).outcome, 0)

    def test_answer_in_header_or_path_detected(self):
        for place in ("header", "path"):
            with self.subTest(place=place):
                s = Session(session_id="x")
                s.probes.append(Probe(probe_id="p1",
                                      probe_class="known_answer_instruction",
                                      deployed_at=1.0, expected_answer=CANARY))
                if place == "header":
                    s.events.append(Event(ts=2.0, path="/x",
                                          request_headers={"X-Verify": CANARY}))
                else:
                    s.events.append(Event(ts=2.0, path=f"/x?t={CANARY}"))
                self.assertEqual(KnownAnswerCanary().detect(s).outcome, 1)

    def test_detail_carries_hash_not_value(self):
        s = agentic_session()
        obs = KnownAnswerCanary().detect(s)
        self.assertNotIn(CANARY, str(obs.detail))
        self.assertEqual(len(obs.detail["matched_sha256"]), 64)


if __name__ == "__main__":
    unittest.main(verbosity=2)
