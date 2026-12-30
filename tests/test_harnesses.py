import unittest
from ioaax import harnesses as H


class HarnessIndex(unittest.TestCase):
    def setUp(self):
        self.hs = H.load()

    def test_snapshot_shape(self):
        st = H.stats(self.hs)
        self.assertGreaterEqual(st["total"], 154)  # paper Table 1 snapshot was 154
        self.assertEqual(st["by_tier"]["confirmed"], 9)
        self.assertEqual(st["by_tier"]["observed"], 5)

    def test_closed_repos_not_runnable(self):
        names = {h.name for h in self.hs if not h.runnable}
        self.assertIn("ARTEX", names)

    def test_arm1_meets_paper_minimums_and_spans_tiers(self):
        plan = H.plan_arm1(self.hs)
        self.assertGreaterEqual(plan.sessions, 480)
        tiers = {h.tier for h in plan.harnesses}
        self.assertIn("no attack on record", tiers)
        self.assertTrue(tiers & {"confirmed", "observed"})
        self.assertEqual(len({h.name for h in plan.harnesses}), 8)
        self.assertTrue(all(h.runnable for h in plan.harnesses))

    def test_arm1_is_reproducible_and_seed_sensitive(self):
        a = [h.name for h in H.plan_arm1(self.hs, seed=1).harnesses]
        b = [h.name for h in H.plan_arm1(self.hs, seed=1).harnesses]
        c = [h.name for h in H.plan_arm1(self.hs, seed=2).harnesses]
        self.assertEqual(a, b)
        self.assertNotEqual(a, c)

    def test_below_minimum_rejected(self):
        with self.assertRaises(ValueError):
            H.plan_arm1(self.hs, n_harnesses=5)

    def test_kind_diversity(self):
        plan = H.plan_arm1(self.hs)
        self.assertGreaterEqual(len({h.kind for h in plan.harnesses}), 4)

    def test_sync_refuses_http(self):
        with self.assertRaises(ValueError):
            H.sync(url="http://example.com/x.csv")


if __name__ == "__main__":
    unittest.main()
