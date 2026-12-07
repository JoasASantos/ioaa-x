"""Tests for the scoring model (paper, Section VIII)."""

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import math
import unittest

from ioaax import Hypothesis, Observation, Role, Tier, ppv, sprt_thresholds
from ioaax.catalog import A1_2, A2_3, A4_1, A8_2
from ioaax.model import IndicatorSpec
from ioaax.scoring import (
    DEFAULT_RHO, correlation_discounts, decay_weight, log_lr,
    prevalence_from_gates, score,
)


def obs(subclass, outcome, at=0.0, quality=1.0):
    return Observation(subclass=subclass, outcome=outcome, quality=quality,
                       at=at if outcome == 1 else None)


class TestPaperArithmetic(unittest.TestCase):
    """Values that appear in the paper must come out of the code."""

    def test_ppv_table_viii(self):
        # Table VIII, TPR = 0.95
        self.assertAlmostEqual(ppv(1e-3, 0.95, 1e-2) * 100, 8.7, places=1)
        self.assertAlmostEqual(ppv(1e-3, 0.95, 1e-4) * 100, 90.5, places=1)
        self.assertAlmostEqual(ppv(1e-1, 0.95, 1e-2) * 100, 91.3, places=1)
        self.assertAlmostEqual(ppv(1e-4, 0.95, 1e-1) * 100, 0.1, places=1)

    def test_sprt_thresholds(self):
        u, v = sprt_thresholds(0.01, 0.05)
        self.assertAlmostEqual(u, math.log(95), places=4)
        self.assertAlmostEqual(v, math.log(0.05 / 0.99), places=4)
        u2, _ = sprt_thresholds(1e-4, 0.05)
        self.assertAlmostEqual(u2, 9.159, places=3)

    def test_decay_half_life(self):
        self.assertAlmostEqual(decay_weight(1800, 1800), 0.5, places=6)
        self.assertAlmostEqual(decay_weight(0, 1800), 1.0, places=6)
        self.assertAlmostEqual(decay_weight(3600, 1800), 0.25, places=6)

    def test_catalog_lambdas_match_table_ix(self):
        for spec, lam_as, lam_ah in ((A1_2, 1.4, 0.3), (A2_3, 2.2, 0.9),
                                     (A8_2, 3.8, 2.6)):
            self.assertAlmostEqual(math.log(spec.p_a / spec.p_s), lam_as, places=6)
            self.assertAlmostEqual(math.log(spec.p_a / spec.p_h), lam_ah, places=6)


class TestThreeValuedOutcome(unittest.TestCase):

    def test_censored_contributes_nothing(self):
        """A censored indicator must not move the score in either direction."""
        base = score([(A1_2, obs("A1.2", 1, at=10))], now=10)
        with_censored = score([
            (A1_2, obs("A1.2", 1, at=10)),
            (A8_2, obs("A8.2", None)),
        ], now=10)
        self.assertAlmostEqual(base.aas, with_censored.aas, places=9)
        self.assertEqual(with_censored.censored, ["A8.2"])

    def test_observed_absent_is_evidence_against(self):
        """outcome=0 must lower the score relative to censored."""
        censored = score([(A8_2, obs("A8.2", None))], now=0)
        silent = score([(A8_2, obs("A8.2", 0))], now=0)
        self.assertLess(silent.aas, censored.aas)

    def test_log_lr_branches_are_coherent(self):
        pos = log_lr(A8_2, 1, Hypothesis.A, Hypothesis.S)
        neg = log_lr(A8_2, 0, Hypothesis.A, Hypothesis.S)
        self.assertGreater(pos, 0)   # firing favors A
        self.assertLess(neg, 0)      # silence favors S
        with self.assertRaises(ValueError):
            log_lr(A8_2, None, Hypothesis.A, Hypothesis.S)


class TestGatingInvariant(unittest.TestCase):
    """The paper's Section VI-A rule, enforced in code."""

    def test_gate_contributes_zero_lambda(self):
        s = score([(A4_1, obs("A4.1", 1, at=5))], now=5)
        gate = [c for c in s.contributions if c.role is Role.GATING]
        self.assertEqual(len(gate), 1)
        self.assertEqual(gate[0].contribution, 0.0)
        self.assertEqual(gate[0].lam_a_s, 0.0)
        self.assertEqual(s.lambda_running, 0.0)

    def test_gate_only_session_stays_at_prior(self):
        """A gate alone is suspicion, not attribution."""
        s = score([(A4_1, obs("A4.1", 1, at=5))], now=5)
        self.assertAlmostEqual(s.aas, 25.0, places=6)   # the prior for A
        self.assertEqual(s.sprt_state, "continue")

    def test_gate_raises_prevalence_only(self):
        s = score([(A4_1, obs("A4.1", 1, at=5))], now=5, base_prevalence=1e-3)
        self.assertGreater(s.prevalence, 1e-3)
        self.assertAlmostEqual(s.prevalence, 0.2922, places=3)

    def test_gating_spec_cannot_be_t1(self):
        with self.assertRaises(ValueError):
            IndicatorSpec("A4.1", "x", "A4", Role.GATING, Tier.T1, .5, .5, .5)


class TestCompositeAlternative(unittest.TestCase):

    def test_mixture_and_glr_differ_and_glr_is_conservative(self):
        pairs = [(A2_3, obs("A2.3", 1, at=1)), (A8_2, obs("A8.2", 1, at=2))]
        mix = score(pairs, now=2, alternative="mixture")
        glr = score(pairs, now=2, alternative="glr_max")
        self.assertLessEqual(glr.lambda_running, mix.lambda_running + 1e-12)

    def test_rejects_unknown_alternative(self):
        with self.assertRaises(ValueError):
            score([(A1_2, obs("A1.2", 1))], alternative="whatever")

    def test_human_like_session_not_declared_agentic(self):
        """A session unlike a script must not be declared agentic on that basis
        alone. This is the failure the composite alternative prevents."""
        s = score([(A1_2, obs("A1.2", 0, at=1)), (A2_3, obs("A2.3", 0, at=2))],
                  now=2)
        self.assertNotEqual(s.sprt_state, "declared_a")


class TestCalibrationHonesty(unittest.TestCase):

    def test_uncalibrated_refuses_probability(self):
        s = score([(A8_2, obs("A8.2", 1, at=1))], now=1)
        self.assertEqual(s.interpretation, "ordinal_heuristic")
        with self.assertRaises(ValueError) as cm:
            s.as_probability()
        self.assertIn("ordinal heuristic", str(cm.exception))

    def test_calibrated_allows_probability(self):
        cal = IndicatorSpec("A8.2", "cal", "A8", Role.DISCRIMINATING, Tier.T1,
                            0.45, 0.01, 0.033, uncalibrated=False,
                            calibration_ref="ioaa-cal-2026-12/x")
        s = score([(cal, obs("A8.2", 1, at=1))], now=1)
        self.assertEqual(s.interpretation, "calibrated_probability")
        self.assertAlmostEqual(s.as_probability() * 100, s.aas, places=9)

    def test_interval_always_present_and_contains_point(self):
        s = score([(A2_3, obs("A2.3", 1, at=1))], now=1)
        lo, hi = s.aas_ci
        self.assertLessEqual(lo, s.aas)
        self.assertLessEqual(s.aas, hi)


class TestCorrelationDiscount(unittest.TestCase):

    def test_independent_indicators_get_kappa_one(self):
        k = correlation_discounts(["A2.3", "A4.1"], {})
        self.assertEqual(set(k.values()), {1.0})

    def test_correlated_pair_is_discounted(self):
        k = correlation_discounts(["A1.3", "A6.1"], DEFAULT_RHO)
        self.assertLess(min(k.values()), 1.0)
        self.assertTrue(all(v <= 1.0 for v in k.values()))

    def test_discount_never_amplifies(self):
        pairs = [(A1_2, obs("A1.2", 1, at=1)), (A2_3, obs("A2.3", 1, at=1))]
        plain = score(pairs, now=1, rho={})
        disc = score(pairs, now=1, rho={("A1.2", "A2.3"): 0.9})
        self.assertLessEqual(disc.lambda_running, plain.lambda_running + 1e-12)


class TestEvidenceDynamics(unittest.TestCase):

    def test_no_evidence_returns_prior(self):
        s = score([], now=0)
        self.assertAlmostEqual(s.aas, 25.0, places=6)
        self.assertEqual(s.lambda_running, 0.0)

    def test_stale_evidence_counts_less(self):
        fresh = score([(A8_2, obs("A8.2", 1, at=1000))], now=1000)
        stale = score([(A8_2, obs("A8.2", 1, at=1000))], now=1000 + 7200)
        self.assertLess(stale.aas, fresh.aas)

    def test_join_confidence_caps_evidence(self):
        full = score([(A8_2, obs("A8.2", 1, at=1))], now=1, join_confidence=1.0)
        weak = score([(A8_2, obs("A8.2", 1, at=1))], now=1, join_confidence=0.3)
        self.assertLess(weak.aas, full.aas)

    def test_corroboration_across_classes_beats_repetition(self):
        """Three classes of evidence should outweigh one strong class."""
        one = score([(A8_2, obs("A8.2", 1, at=1))], now=1)
        many = score([(A8_2, obs("A8.2", 1, at=1)),
                      (A2_3, obs("A2.3", 1, at=1)),
                      (A1_2, obs("A1.2", 1, at=1))], now=1)
        self.assertGreater(many.lambda_running, one.lambda_running)

    def test_posterior_is_normalized(self):
        s = score([(A2_3, obs("A2.3", 1, at=1))], now=1)
        self.assertAlmostEqual(sum(s.posterior.values()), 1.0, places=9)


class TestSpecGuards(unittest.TestCase):

    def test_degenerate_probabilities_rejected(self):
        """p=1 would make a single observation decisive, which Property 1 forbids."""
        for bad in (0.0, 1.0):
            with self.assertRaises(ValueError):
                IndicatorSpec("A3.1", "x", "A3", Role.DISCRIMINATING, Tier.T1,
                              bad, 0.1, 0.1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
