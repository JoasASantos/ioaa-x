import math
import unittest

from ioaax.probes import (STIMULI, ProbingLoop, Stimulus, entropy,
                          expected_information_gain, select_stimulus)

UNI = {"A": .25, "S": .25, "H": .25, "HA": .25}


def stim(id="x", model=None, **kw):
    model = model or {"A": 1, "S": 0, "H": 0, "HA": 0}
    d = dict(probe_class="c", indicator="A8.2", response_model=model,
             c_burn=0, c_benign=0, c_ops=0)
    d.update(kw)
    return Stimulus(id=id, **d)


class P(unittest.TestCase):
    def test_entropy_uniform(self):
        self.assertAlmostEqual(entropy(UNI), math.log(4))

    def test_identical_answers_zero_ig(self):
        s = stim(model={"A": .7, "S": .7, "H": .7, "HA": .7})
        self.assertAlmostEqual(expected_information_gain(UNI, s), 0.0, places=12)

    def test_partitioning_stimulus_beats_weak_one(self):
        perfect = stim(model={"A": 1, "S": 0, "H": 0, "HA": 0})
        weak = stim(model={"A": .6, "S": .5, "H": .5, "HA": .5})
        ig = expected_information_gain(UNI, perfect)
        # a binary response can resolve at most 1 bit-equivalent of the 2-bit prior
        self.assertAlmostEqual(ig, entropy(UNI) - 0.75 * math.log(3), places=9)
        self.assertGreater(ig, expected_information_gain(UNI, weak))

    def test_full_partition_two_hypotheses_equals_entropy(self):
        post = {"A": .5, "S": .5, "H": 0, "HA": 0}
        self.assertAlmostEqual(expected_information_gain(post, stim()), math.log(2))

    def test_catalog_derived(self):
        k = next(s for s in STIMULI if s.id == "known_answer_instruction")
        self.assertTrue(k.derived_from_catalog)
        self.assertGreater(k.response_model["A"], k.response_model["S"])
        self.assertAlmostEqual(k.response_model["HA"],
                               .5 * (k.response_model["A"] + k.response_model["H"]))
        self.assertFalse(next(s for s in STIMULI if s.id == "contradiction_pair").derived_from_catalog)
        self.assertEqual(len(STIMULI), 8)

    def test_inadmissible_never_selected(self):
        bad = stim("bad", admissible=False)
        self.assertIsNone(select_stimulus(UNI, [bad]))

    def test_benign_harm_beats_information_gain(self):
        harmful = stim("h", c_benign=0.2)          # perfect IG, but harmful
        mild = stim("m", model={"A": .8, "S": .3, "H": .3, "HA": .5})
        self.assertEqual(select_stimulus(UNI, [harmful, mild]).id, "m")
        self.assertIsNone(select_stimulus(UNI, [harmful]))

    def test_theta_ig_and_used(self):
        s = stim("a")
        self.assertIsNone(select_stimulus(UNI, [s], theta_ig=10))
        self.assertIsNone(select_stimulus(UNI, [s], used=["a"]))
        self.assertEqual(select_stimulus(UNI, [s]).id, "a")

    def test_stimulus_validates(self):
        with self.assertRaises(ValueError):
            stim(model={"A": 2, "S": 0, "H": 0, "HA": 0})

    def test_loop_respects_kmax_and_sprt(self):
        class Sc:
            def __init__(self, state): self.sprt_state, self.posterior = state, UNI
        n = {"i": 0}
        def fn(ev):
            return Sc("continue")
        loop = ProbingLoop(fn, k_max=2)
        got = loop.run(range(10))
        self.assertEqual(len(got), 2)
        self.assertEqual(len({s.id for s in got}), 2)

        loop2 = ProbingLoop(lambda ev: Sc("continue" if len(ev) < 2 else "declared_a"), k_max=5)
        loop2.run(range(10))
        self.assertEqual(len(loop2.history), 2)    # stopped when SPRT left continue
        loop3 = ProbingLoop(lambda ev: Sc("declared_not_a"), k_max=5)
        self.assertEqual(loop3.run(range(3)), [])


if __name__ == "__main__":
    unittest.main()
