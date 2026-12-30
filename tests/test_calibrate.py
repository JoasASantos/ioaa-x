import json
import math
import unittest

from ioaax import calibrate as c


class C(unittest.TestCase):
    def test_betainc_known(self):
        self.assertAlmostEqual(c.betainc(1, 1, .3), .3, places=10)
        self.assertAlmostEqual(c.betainc(2, 2, .5), .5, places=10)
        self.assertAlmostEqual(c.betainc(2, 2, .3), 3 * .09 - 2 * .027, places=10)
        self.assertAlmostEqual(c.betainc(.5, .5, .5), .5, places=10)
        # I_x(1,b) = 1-(1-x)^b
        self.assertAlmostEqual(c.betainc(1, 10.5, .2), 1 - .8 ** 10.5, places=10)

    def test_quantile_roundtrip(self):
        for a, b, q in [(.5, 10.5, .975), (3, 7, .025), (50.5, 49.5, .5)]:
            x = c.beta_quantile(a, b, q)
            self.assertAlmostEqual(c.betainc(a, b, x), q, places=9)

    def test_jeffreys(self):
        lo, hi = c.jeffreys_interval(0, 10)
        self.assertEqual(lo, 0.0)
        self.assertAlmostEqual(c.betainc(.5, 10.5, hi), .975, places=9)
        self.assertTrue(.15 < hi < .25)
        lo, hi = c.jeffreys_interval(10, 10)
        self.assertEqual(hi, 1.0)
        lo, hi = c.jeffreys_interval(50, 100)           # symmetric around .5
        self.assertAlmostEqual(lo + hi, 1.0, places=9)
        self.assertTrue(.40 < lo < .42)
        with self.assertRaises(ValueError):
            c.jeffreys_interval(5, 3)

    def test_estimate_p_strictly_inside(self):
        self.assertTrue(0 < c.estimate_p(0, 20) < c.estimate_p(20, 20) < 1)
        self.assertAlmostEqual(c.estimate_p(5, 9), .55)

    def test_measured_lambda(self):
        m = c.measured_lambda(.6, .1, .3)
        self.assertAlmostEqual(m["d1"]["A/S"], math.log(6))
        self.assertAlmostEqual(m["d0"]["A/H"], math.log(.4 / .7))
        with self.assertRaises(ValueError):
            c.measured_lambda(1.0, .1, .1)

    def test_removal_candidates(self):
        ms = {"A1": c.measured_lambda(.5, .45, .48), "A2": c.measured_lambda(.6, .1, .5)}
        self.assertEqual(c.removal_candidates(ms), ["A1"])

    def test_brier_ece(self):
        self.assertAlmostEqual(c.brier([1, 0], [1, 0]), 0)
        self.assertAlmostEqual(c.brier([.5, .5], [1, 0]), .25)
        self.assertAlmostEqual(c.ece([.9] * 10, [1] * 9 + [0]), 0.0)
        self.assertAlmostEqual(c.ece([.9] * 10, [0] * 10), .9)

    def test_roc_auc(self):
        pts = c.roc_points([.9, .8], [.1, .2])
        self.assertEqual(pts[0], (0, 0))
        self.assertEqual(pts[-1], (1, 1))
        self.assertAlmostEqual(c.auc(pts), 1.0)

    def test_tpr_at_fpr_and_unresolvable(self):
        pos = [i / 100 for i in range(50, 100)]
        neg = [i / 1000 for i in range(1000)]
        r = c.tpr_at_fpr(pos, neg)
        self.assertEqual(r[1e-4], c.UNRESOLVABLE)
        self.assertNotEqual(r[1e-3], c.UNRESOLVABLE)
        self.assertNotEqual(r[1e-1], c.UNRESOLVABLE)
        # FPR 0.1 of 1000 negatives -> threshold ~0.9; positives >0.9
        self.assertAlmostEqual(r[1e-1], sum(p > neg[::-1][100] for p in pos) / len(pos))
        small = c.tpr_at_fpr(pos, neg[:50])
        self.assertEqual(small[1e-2], c.UNRESOLVABLE)

    def test_ppv_table_matches_paper_example(self):
        rows = c.ppv_table([1e-3], .95, [1e-2])
        self.assertAlmostEqual(rows[0]["ppv"], .087, places=3)

    def test_corpus_record(self):
        rec = c.calibration_corpus_record(
            fabric_config_id="fab-1", task_pool_id="pool-1",
            harnesses=[{"name": "h", "version": "1.0", "commit": "abcdef1234"}],
            models=[{"name": "m", "version": "2026-01"}],
            surface={"A3.1": {"A": (40, 100), "S": (1, 100), "H": (10, 24)}})
        json.dumps(rec)
        cell = rec["surface"]["A3.1"]
        self.assertEqual(rec["format"], "ioaa-cal")
        self.assertIn("ci", cell["A"])
        self.assertGreater(cell["lambda"]["d1"]["A/S"], 3)
        self.assertEqual(rec["shelf_life_days"], 90)
        with self.assertRaises(ValueError):
            c.calibration_corpus_record(
                fabric_config_id="f", task_pool_id="t", models=[], surface={},
                harnesses=[{"name": "h", "version": "1", "commit": ""}])


if __name__ == "__main__":
    unittest.main()
