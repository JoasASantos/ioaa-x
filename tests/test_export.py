import copy
import json
import unittest
from pathlib import Path
from types import SimpleNamespace

from ioaax.catalog import CATALOG
from ioaax.export import (all_sigma_rules, misp_object_template, to_misp_object,
                          to_openc2, to_siem_fields, to_sigma, to_stix_bundle, to_waf)

EX = Path(__file__).resolve().parent.parent / "examples"


def load(name="01-agentic-session.json"):
    return json.loads((EX / name).read_text())


class StixTests(unittest.TestCase):
    def test_idempotent(self):
        d = load()
        self.assertEqual(json.dumps(to_stix_bundle(d), sort_keys=True),
                         json.dumps(to_stix_bundle(copy.deepcopy(d)), sort_keys=True))

    def test_shape_and_degradation(self):
        b = to_stix_bundle(load())
        types = {o["type"] for o in b["objects"]}
        self.assertTrue({"x-ioaa-indicator", "indicator", "note", "relationship",
                         "marking-definition"} <= types)
        ind = [o for o in b["objects"] if o["type"] == "indicator"]
        self.assertTrue(all(o["pattern"].startswith("[x-ioaa:subclass = '") for o in ind))
        a82 = [o for o in b["objects"] if o["type"] == "note" and "A8" in o["content"]]
        self.assertTrue(a82 and "tier T1" in a82[0]["content"])
        ids = {o["id"] for o in b["objects"]}
        for o in b["objects"]:
            if o["type"] == "relationship":
                self.assertIn(o["source_ref"], ids)
                self.assertIn(o["target_ref"], ids)

    def test_gate_has_no_lambda_and_session_pseudonymous(self):
        b = to_stix_bundle(load())
        gate = [o for o in b["objects"] if o.get("subclass") == "A4.1"][0]
        self.assertNotIn("lambda_a_s", gate)
        txt = json.dumps(b)
        self.assertNotIn("sess:agentic-demo", txt)

    def test_tlp_mapped(self):
        b = to_stix_bundle(load())
        m = [o for o in b["objects"] if o["type"] == "marking-definition"][0]
        self.assertEqual(m["definition"], {"tlp": "amber"})

    def test_amber_strict_not_silently_downgraded(self):
        d = load()
        for i in d["indicators"]:
            i["sharing"]["tlp"] = "TLP:AMBER+STRICT"
        m = [o for o in to_stix_bundle(d)["objects"] if o["type"] == "marking-definition"][0]
        self.assertEqual(m["definition_type"], "statement")


class RefuseInvalidTests(unittest.TestCase):
    def test_every_exporter_refuses_invalid(self):
        bad = load()
        bad["indicators"][0]["role"] = "gating"      # gate carrying discrimination
        for fn in (to_stix_bundle, to_siem_fields, to_waf):
            with self.assertRaises(ValueError, msg=fn.__name__):
                fn(bad)
        with self.assertRaises(ValueError):
            to_misp_object(bad["indicators"][0])

    def test_refuses_leaked_content(self):
        bad = load()
        bad["indicators"][0]["observable"]["password"] = "hunter2"
        with self.assertRaises(ValueError):
            to_stix_bundle(bad)

    def test_invalid_examples_all_refused(self):
        for p in (EX / "invalid").glob("*.json"):
            with self.assertRaises(ValueError, msg=p.name):
                to_siem_fields(json.loads(p.read_text()))


class SigmaTests(unittest.TestCase):
    def test_every_catalog_subclass(self):
        rules = all_sigma_rules()
        self.assertEqual(set(rules), set(CATALOG))
        for sub, text in rules.items():
            self.assertIn(f"ioaa.{sub}", text)
            self.assertIn("lead, not a verdict", text)
            self.assertIn("falsepositives:", text)
            self.assertIn("correlation:", text)
            self.assertIn("level:", text)

    def test_attack_tags_and_levels(self):
        t = to_sigma("A8.2")
        self.assertIn("attack.t1190", t)
        self.assertIn("level: medium", t)         # T1
        self.assertIn("level: low", to_sigma("A4.1"))   # gate
        self.assertIn("gte: 1", to_sigma("A4.1"))

    def test_unknown(self):
        with self.assertRaises(KeyError):
            to_sigma("A9.9")


class OtherExporters(unittest.TestCase):
    def test_misp(self):
        tpl = misp_object_template()
        self.assertEqual(tpl["name"], "ioaa-indicator")
        json.dumps(tpl)
        obj = to_misp_object(load()["indicators"][3])
        rel = {a["object_relation"] for a in obj["Attribute"]}
        self.assertTrue({"subclass", "tier", "lambda-a-s"} <= rel)
        self.assertIn("lambda_A/S", obj["degraded_attribute"]["value"])

    def test_siem(self):
        f = to_siem_fields(load())
        self.assertIn("ioaa:A8.2", f["tags"])
        self.assertEqual(f["ioaa.interpretation"], "ordinal_heuristic")
        self.assertIn("ioaa.prevalence_assumed", f)

    def test_waf_conservative(self):
        d = load()
        self.assertTrue(to_waf(d)["suspected_agentic"])
        d["assessment"]["aas"] = 30.0
        d["assessment"]["aas_ci"] = [10.0, 50.0]
        self.assertFalse(to_waf(d)["suspected_agentic"])
        d2 = load("04-gate-only-no-verdict.json")
        self.assertFalse(to_waf(d2)["suspected_agentic"])
        d2.pop("assessment", None)
        self.assertIsNone(to_waf(d2)["session_score"])

    def test_no_captured_content_in_any_export(self):
        d = load()
        blob = json.dumps([to_stix_bundle(d), to_siem_fields(d), to_waf(d)])
        for needle in ("IOAA-KA-", "request_body", "password"):
            self.assertNotIn(needle, blob)


class OpenC2Tests(unittest.TestCase):
    def dec(self, rung, **kw):
        return SimpleNamespace(rung=SimpleNamespace(id=rung), session_id="sess:x", **kw)

    def test_maps_and_scopes(self):
        c = to_openc2(self.dec("R2"))
        self.assertEqual(c["action"], "update")
        self.assertEqual(c["target"], {"x-ioaa:session": "sess:x"})
        self.assertEqual(c["args"]["x-ioaa:scope"], "defender_owned_assets_only")

    def test_perimeter(self):
        with self.assertRaises(ValueError):
            to_openc2(self.dec("R3", destination="http://evil.com/x"))
        ok = to_openc2(self.dec("R3", destination="http://maze.decoy.internal/"))
        self.assertEqual(ok["action"], "redirect")
        with self.assertRaises(ValueError):          # redirect with no destination
            to_openc2(self.dec("R3"))

    def test_r5_needs_human(self):
        with self.assertRaises(ValueError):
            to_openc2(self.dec("R5", destination="http://clone.decoy.internal"))
        to_openc2(self.dec("R5", destination="http://clone.decoy.internal", human_approved=True))

    def test_session_required_and_unknown_rung(self):
        with self.assertRaises(ValueError):
            to_openc2(SimpleNamespace(rung="R1"))
        with self.assertRaises(ValueError):
            to_openc2(self.dec("R9"))


if __name__ == "__main__":
    unittest.main()
