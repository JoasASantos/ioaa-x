import unittest

from ioaax.friction import FrictionReport, friction_index, friction_vector


class F(unittest.TestCase):
    def test_vector_and_index(self):
        v = friction_vector({"T": 10, "K": 100, "W": 5}, {"T": 40, "K": 300, "W": 10})
        self.assertEqual(v, (4.0, 3.0, 2.0))
        self.assertAlmostEqual(friction_index(v), 3.0)
        self.assertAlmostEqual(friction_index(v, (.5, .25, .25)), 3.25)

    def test_weights_must_sum_to_one(self):
        with self.assertRaises(ValueError):
            friction_index((1, 1, 1), (.5, .5, .5))
        with self.assertRaises(ValueError):
            friction_index((1, 1, 1), (1.5, -.5, 0))

    def test_bad_baseline(self):
        with self.assertRaises(ValueError):
            friction_vector({"T": 0, "K": 1, "W": 1}, {"T": 1, "K": 1, "W": 1})
        with self.assertRaises(ValueError):
            friction_vector({"T": 1, "K": 1}, {"T": 1, "K": 1, "W": 1})

    def test_report_requires_context_and_states_caveat(self):
        base, dec = {"T": 1, "K": 1, "W": 1}, {"T": 2, "K": 2, "W": 2}
        with self.assertRaises(ValueError):
            FrictionReport.from_means(harness="", model="m", task_distribution="t", base=base, dec=dec)
        r = FrictionReport.from_means(harness="h", model="m", task_distribution="t", base=base, dec=dec)
        d = r.to_dict()
        self.assertTrue(d["k_is_lower_bound_proxy"])
        self.assertIn("lower bound", d["caveat"])
        self.assertAlmostEqual(d["F"], 2.0)


if __name__ == "__main__":
    unittest.main()
