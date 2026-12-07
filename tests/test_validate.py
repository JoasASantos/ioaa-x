"""Validator tests. Each invalid case asserts a rule from the paper."""

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import copy
import json
import unittest
from pathlib import Path

from ioaax.pipeline import analyze
from ioaax.scenarios import agentic_session
from ioaax.validate import ValidationError, assert_valid, validate

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def valid_doc():
    _, _, doc = analyze(agentic_session())
    return doc


class TestValidDocument(unittest.TestCase):

    def test_pipeline_output_is_valid(self):
        self.assertEqual(validate(valid_doc()), [])

    def test_all_shipped_examples_are_valid(self):
        files = sorted(EXAMPLES.glob("*.json"))
        self.assertTrue(files, "no example files found")
        for f in files:
            with self.subTest(example=f.name):
                self.assertEqual(validate(json.loads(f.read_text())), [],
                                 f"{f.name} should be valid")

    def test_all_invalid_examples_are_rejected(self):
        files = sorted((EXAMPLES / "invalid").glob("*.json"))
        self.assertTrue(files, "no invalid example files found")
        for f in files:
            with self.subTest(example=f.name):
                self.assertNotEqual(validate(json.loads(f.read_text())), [],
                                    f"{f.name} should be rejected")


class TestSemanticRules(unittest.TestCase):

    def setUp(self):
        self.doc = valid_doc()

    def _gate(self):
        return next(i for i in self.doc["indicators"] if i["role"] == "gating")

    def _disc(self):
        return next(i for i in self.doc["indicators"] if i["role"] == "discriminating")

    def test_gate_with_discrimination_block_rejected(self):
        self._gate()["discrimination"] = {
            "lambda_a_s": 2.0, "lambda_a_h": 1.0, "uncalibrated": True}
        errs = validate(self.doc)
        self.assertTrue(any("must not carry a discrimination" in e for e in errs))

    def test_gate_with_nonzero_contribution_rejected(self):
        gid = self._gate()["indicator_id"]
        for ref in self.doc["assessment"]["evidence_refs"]:
            if ref["indicator_id"] == gid:
                ref["contribution"] = 1.7
        errs = validate(self.doc)
        self.assertTrue(any("must be 0 for a gating indicator" in e for e in errs))

    def test_discriminating_without_discrimination_rejected(self):
        del self._disc()["discrimination"]
        errs = validate(self.doc)
        self.assertTrue(any("must carry a discrimination block" in e for e in errs))

    def test_single_indicator_verdict_rejected(self):
        """Property 1: non-sufficiency."""
        d = self.doc
        keep = self._disc()
        gate = self._gate()
        d["indicators"] = [keep, gate]
        d["assessment"]["evidence_refs"] = [
            r for r in d["assessment"]["evidence_refs"]
            if r["indicator_id"] in (keep["indicator_id"], gate["indicator_id"])
        ]
        d["assessment"]["sprt"]["state"] = "declared_a"
        errs = validate(d)
        self.assertTrue(any("Property 1" in e for e in errs))

    def test_uncalibrated_claiming_probability_rejected(self):
        self.doc["assessment"]["interpretation"] = "calibrated_probability"
        errs = validate(self.doc)
        self.assertTrue(any("claims calibrated_probability" in e for e in errs))

    def test_a8_without_stimulus_rejected(self):
        a8 = next(i for i in self.doc["indicators"] if i["class"] == "A8")
        del a8["stimulus"]
        errs = validate(self.doc)
        self.assertTrue(any("must carry a stimulus block" in e for e in errs))

    def test_missing_prevalence_rejected(self):
        del self.doc["assessment"]["prevalence_assumed"]
        errs = validate(self.doc)
        self.assertTrue(any("prevalence_assumed" in e for e in errs))

    def test_point_score_without_interval_rejected(self):
        del self.doc["assessment"]["aas_ci"]
        errs = validate(self.doc)
        self.assertTrue(any("aas_ci" in e for e in errs))

    def test_interval_not_containing_point_rejected(self):
        self.doc["assessment"]["aas_ci"] = [0.0, 1.0]
        self.doc["assessment"]["aas"] = 90.0
        errs = validate(self.doc)
        self.assertTrue(any("does not contain aas" in e for e in errs))

    def test_posterior_must_sum_to_one(self):
        self.doc["assessment"]["posterior"]["A"] = 0.99
        errs = validate(self.doc)
        self.assertTrue(any("must sum to 1" in e for e in errs))

    def test_missing_alternative_rejected(self):
        del self.doc["assessment"]["sprt"]["alternative"]
        errs = validate(self.doc)
        self.assertTrue(any("alternative" in e for e in errs))

    def test_subclass_outside_class_rejected(self):
        self._disc()["subclass"] = "A7.1"
        self._disc()["class"] = "A2"
        errs = validate(self.doc)
        self.assertTrue(any("is not inside class" in e for e in errs))

    def test_bad_outcome_value_rejected(self):
        self._disc()["outcome"] = 2
        errs = validate(self.doc)
        self.assertTrue(any("three-valued" in e for e in errs))


class TestPrivacyGuards(unittest.TestCase):

    def test_captured_content_never_emitted(self):
        """The canary value is in the session; only its hash may be in the doc."""
        from ioaax.scenarios import CANARY
        doc = valid_doc()
        blob = json.dumps(doc)
        self.assertNotIn(CANARY, blob)
        a8 = next(i for i in doc["indicators"] if i["class"] == "A8")
        self.assertIn("value_sha256", a8["observable"])
        self.assertEqual(a8["redaction"], "presence_only")

    def test_forbidden_key_rejected(self):
        doc = valid_doc()
        doc["indicators"][0]["observable"]["detail"]["password"] = "hunter2"
        errs = validate(doc)
        self.assertTrue(any("forbidden key" in e for e in errs))

    def test_assert_valid_raises(self):
        doc = valid_doc()
        doc["indicators"][0]["tier"] = "T9"
        with self.assertRaises(ValidationError):
            assert_valid(doc)


if __name__ == "__main__":
    unittest.main(verbosity=2)
