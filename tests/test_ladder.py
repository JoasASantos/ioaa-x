import unittest

from ioaax.ladder import RUNGS, Policy, decide
from ioaax.scoring import Score


def sc(aas, ci=None, state="continue", calibrated=True):
    return Score(aas=aas, aas_ci=ci or (aas - 5, aas + 5), posterior={}, lambda_running=0,
                 threshold_u=9, threshold_v=-3, sprt_state=state, alternative="mixture",
                 prevalence=.1, calibrated=calibrated)


KW = dict(calibration_age_days=10)


class L(unittest.TestCase):
    def test_table_bands(self):
        self.assertEqual([r.aas_band for r in RUNGS], [0, 40, 60, 70, 70, 85])
        self.assertEqual(RUNGS[5].authorization, "policy+human")

    def test_monotone_in_aas(self):
        prev = -1
        for a in range(0, 101, 5):
            n = decide(sc(a), **KW).rung.n
            self.assertGreaterEqual(n, prev)
            prev = n
        self.assertEqual(decide(sc(30), **KW).rung.n, 0)
        self.assertEqual(decide(sc(45), **KW).rung.n, 1)
        self.assertEqual(decide(sc(65), **KW).rung.n, 2)
        self.assertEqual(decide(sc(75), **KW).rung.n, 4)
        self.assertEqual(decide(sc(90), **KW).rung.n, 5)

    def test_human_and_reversal(self):
        d = decide(sc(90), **KW)
        self.assertTrue(d.requires_human and d.reversal_path_required)
        self.assertTrue(decide(sc(75), **KW).requires_human)           # strict B4
        self.assertFalse(decide(sc(75), policy=Policy(strict_b4=False), **KW).requires_human)
        self.assertFalse(decide(sc(65), **KW).requires_human)
        self.assertTrue(decide(sc(90), policy=Policy(strict_b4=False), **KW).requires_human)

    def test_join_confidence_cap(self):
        d = decide(sc(90), join_confidence=0.5, **KW)
        self.assertEqual(d.effective_aas, 50)
        self.assertEqual(d.rung.n, 1)

    def test_wide_ci_uses_lower_bound(self):
        self.assertEqual(decide(sc(90, ci=(20, 100)), **KW).rung.n, 0)

    def test_uncalibrated_or_stale_capped_at_r1(self):
        d = decide(sc(95, calibrated=False), **KW)
        self.assertEqual(d.rung.n, 1)
        self.assertTrue(any("mode 7" in r for r in d.reasons))
        self.assertEqual(decide(sc(95), calibration_age_days=400).rung.n, 1)
        self.assertEqual(decide(sc(95)).rung.n, 1)                      # unknown age
        d2 = decide(sc(95, calibrated=False), policy=Policy(allow_uncalibrated_automation=True))
        self.assertEqual(d2.rung.n, 5)

    def test_not_a_only_r0(self):
        self.assertEqual(decide(sc(99, state="declared_not_a"), **KW).rung.n, 0)

    def test_off_perimeter_refused(self):
        with self.assertRaises(ValueError):
            decide(sc(99), target_owned=False, **KW)
        self.assertTrue(all("defender-owned" in r.perimeter for r in RUNGS))


if __name__ == "__main__":
    unittest.main()
