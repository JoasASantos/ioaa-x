import copy
import unittest

from ioaax.guardrails import declared_a_requires_behavioral_corroboration as corr
from ioaax.guardrails import review


def ind(sub, outcome=1, role="discriminating", unc=True, jc=1.0):
    d = {"indicator_id": sub, "class": sub.split(".")[0], "subclass": sub, "role": role,
         "outcome": outcome, "session_ref": {"join_confidence": jc}}
    if role == "discriminating":
        d["discrimination"] = {"lambda_a_s": 1, "lambda_a_h": 1, "uncalibrated": unc}
    return d


def doc(inds, aas=60, state="continue", post=None, prev=True):
    a = {"aas": aas, "sprt": {"state": state},
         "posterior": post or {"A": .6, "S": .3, "H": .08, "HA": .02}}
    if prev:
        a["prevalence_assumed"] = .1
    return {"indicators": inds, "assessment": a}


def modes(d, sev=None):
    return {f.mode for f in review(d) if sev is None or f.severity == sev}


class G(unittest.TestCase):
    def test_always_advises_mode1(self):
        self.assertIn(1, modes(doc([ind("A3.1"), ind("A8.2")])))

    def test_threat_field_is_error(self):
        d = doc([ind("A3.1")]); d["assessment"]["malicious"] = True
        self.assertIn(1, modes(d, "error"))

    def test_mode2_3(self):
        d = doc([ind("A2.1"), ind("A2.3")])
        self.assertIn(2, modes(d))
        self.assertIn(3, modes(d))
        self.assertNotIn(2, modes(doc([ind("A2.1"), ind("A8.2")])))

    def test_mode4(self):
        d = doc([ind("A3.1")], post={"A": .4, "S": .1, "H": .2, "HA": .3})
        self.assertIn(4, modes(d))
        self.assertNotIn(4, modes(doc([ind("A3.1")])))

    def test_mode5(self):
        d = doc([ind("A3.1", jc=.5)], aas=90)
        self.assertIn(5, modes(d, "error"))
        self.assertNotIn(5, modes(doc([ind("A3.1", jc=.6)], aas=55)))
        self.assertNotIn(5, modes(doc([ind("A3.1")], aas=90)))

    def test_mode6(self):
        d = doc([ind("A7.1")], aas=90, state="declared_a")
        self.assertIn(6, modes(d, "error"))
        self.assertFalse(corr(d))
        ok = doc([ind("A7.1"), ind("A3.1")], aas=90, state="declared_a")
        self.assertTrue(corr(ok))
        self.assertTrue(corr(doc([ind("A7.1")], state="continue")))
        # legacy top-level sprt_state spelling
        leg = doc([ind("A7.1")]); leg["assessment"].pop("sprt"); leg["assessment"]["sprt_state"] = "declared_a"
        self.assertFalse(corr(leg))

    def test_mode7(self):
        d = doc([ind("A3.1", unc=True)])
        self.assertIn(7, modes(d, "warn"))
        d2 = doc([ind("A3.1", unc=True)], state="declared_a")
        self.assertIn(7, modes(d2, "error"))
        d3 = doc([ind("A3.1", unc=False)])
        self.assertIn(7, modes(d3, "error"))            # no calibration_ref
        d3["indicators"][0]["discrimination"]["calibration_ref"] = "cal-1"
        self.assertNotIn(7, modes(d3))
        d3["indicators"][0]["discrimination"]["calibration_expires"] = "2020-01-01T00:00:00Z"
        self.assertIn(7, modes(d3, "error"))

    def test_mode8(self):
        self.assertIn(8, modes(doc([ind("A3.1")], prev=False), "error"))
        self.assertNotIn(8, modes(doc([ind("A3.1")])))

    def test_does_not_mutate(self):
        d = doc([ind("A7.1")]); c = copy.deepcopy(d); review(d)
        self.assertEqual(d, c)

    def test_gate_not_counted_as_evidence(self):
        d = doc([ind("A4.1", role="gating"), ind("A2.1")])
        self.assertIn(2, modes(d))


if __name__ == "__main__":
    unittest.main()
