import copy, json, unittest
from ioaax import validate

class A71Alone(unittest.TestCase):
    def test_declared_a_on_declarative_only_is_rejected(self):
        doc = json.load(open("examples/01-agentic-session.json"))
        self.assertEqual(validate(doc), [])
        # Make every fired discriminating indicator an A7.1 -> declarative-only verdict.
        d = copy.deepcopy(doc)
        for i in d["indicators"]:
            if i["role"] == "discriminating":
                i["subclass"], i["class"] = "A7.1", "A7"
        d["assessment"]["sprt"]["state"] = "declared_a"
        errs = validate(d)
        self.assertTrue(any("mode 6" in e for e in errs), errs)
