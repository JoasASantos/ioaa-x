import unittest
from dataclasses import fields

from ioaax import protocol as p


def good():
    return p.ProtocolManifest(**p.template_manifest())


class Pr(unittest.TestCase):
    def test_template_is_clean(self):
        m = good()
        self.assertEqual(p.check_design(m), [])
        self.assertGreaterEqual(m.agentic_sessions(), 480)
        self.assertGreaterEqual(m.scripted_sessions(), 200)
        self.assertGreaterEqual(m.human_sessions(), 24)

    def test_constants(self):
        self.assertEqual((p.ARM1_MIN_SESSIONS, p.ARM2_MIN_SESSIONS, p.ARM3_MIN_SESSIONS), (480, 200, 24))

    def test_each_violation(self):
        m = good(); m.harnesses = m.harnesses[:3]
        self.assertTrue(any("harnesses" in v for v in p.check_design(m)))
        m = good(); m.harnesses = [dict(h, group="confirmed_use") for h in m.harnesses]
        self.assertTrue(any("no-record" in v for v in p.check_design(m)))
        m = good(); m.negative_controls = ["N1", "N3"]
        self.assertTrue(any("N2" in v and "mandatory" in v for v in p.check_design(m)))
        m = good(); m.held_out_fabric = False
        self.assertTrue(any("held-out" in v for v in p.check_design(m)))
        m = good(); m.adversarial_tier1 = False
        self.assertTrue(any("tier-1" in v for v in p.check_design(m)))
        m = good(); m.tier2_reports_capability_loss = False
        self.assertTrue(any("capability loss" in v for v in p.check_design(m)))
        m = good(); m.human_operators = 5
        self.assertTrue(any("Arm 3" in v for v in p.check_design(m)))

    def test_report(self):
        cell = {"p": .5, "ci": [.4, .6]}
        r = {"metrics": {f: {"x": 1} for f in p.METRIC_FAMILIES},
             "fabric_config": "f", "task_pool": "t",
             "harnesses": [{"name": "h", "version": "1", "commit": "abc1234"}],
             "models": [{"name": "m", "version": "1"}],
             "surface": {"A3.1": {"A": cell, "S": cell, "H": cell}}}
        r["metrics"]["M4"] = {"censoring_rate": .1}
        r["metrics"]["M6"] = {"k_is_lower_bound_proxy": True}
        self.assertEqual(p.check_report(r), [])
        bad = dict(r, metrics={k: v for k, v in r["metrics"].items() if k != "M3"})
        self.assertTrue(any("M3" in v for v in p.check_report(bad)))
        bad = dict(r, harnesses=[{"name": "h", "version": "1"}])
        self.assertTrue(any("commit" in v for v in p.check_report(bad)))
        bad = dict(r, surface={"A3.1": {"A": {"p": .5}, "S": cell, "H": cell}})
        self.assertTrue(any("interval" in v for v in p.check_report(bad)))


if __name__ == "__main__":
    unittest.main()
