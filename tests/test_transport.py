import unittest

from ioaax.transport import EnvelopeError, sign_envelope, verify_envelope

KEY = b"t" * 32


class TransportTests(unittest.TestCase):
    def test_roundtrip(self):
        e = sign_envelope({"n": 1}, KEY, "s1", 1, now=1000.0)
        self.assertEqual(verify_envelope(e, KEY, now=1000.0), {"n": 1})

    def test_tamper_and_wrong_key(self):
        e = sign_envelope({"n": 1}, KEY, "s1", 1, now=1000.0)
        e["payload"]["n"] = 2
        with self.assertRaises(EnvelopeError):
            verify_envelope(e, KEY, now=1000.0)
        e = sign_envelope({"n": 1}, KEY, "s1", 1, now=1000.0)
        with self.assertRaises(EnvelopeError):
            verify_envelope(e, b"u" * 32, now=1000.0)

    def test_replay_rejected(self):
        seen = set()
        e = sign_envelope({"n": 1}, KEY, "s1", 7, now=1000.0)
        verify_envelope(e, KEY, seen=seen, now=1000.0)
        with self.assertRaises(EnvelopeError):
            verify_envelope(e, KEY, seen=seen, now=1001.0)
        verify_envelope(sign_envelope({"n": 1}, KEY, "s1", 8, now=1000.0), KEY, seen=seen, now=1000.0)

    def test_replay_dict_store(self):
        seen = {}
        e = sign_envelope({}, KEY, "s1", 1, now=5.0)
        verify_envelope(e, KEY, seen=seen, now=5.0)
        with self.assertRaises(EnvelopeError):
            verify_envelope(e, KEY, seen=seen, now=5.0)

    def test_stale_and_future(self):
        e = sign_envelope({}, KEY, "s1", 1, now=1000.0)
        with self.assertRaises(EnvelopeError):
            verify_envelope(e, KEY, now=1000.0 + 301)
        with self.assertRaises(EnvelopeError):
            verify_envelope(e, KEY, now=1000.0 - 301)

    def test_size_bound(self):
        e = sign_envelope({"blob": "x" * 5000}, KEY, "s1", 1, now=1.0)
        with self.assertRaises(EnvelopeError):
            verify_envelope(e, KEY, max_bytes=1000, now=1.0)

    def test_forbidden_keys_refused_both_ways(self):
        with self.assertRaises(EnvelopeError):
            sign_envelope({"request_body": "x"}, KEY, "s1", 1)
        e = sign_envelope({"ok": 1}, KEY, "s1", 1, now=1.0)
        e["payload"] = {"nested": {"password": "x"}}
        from ioaax.transport import _mac
        e["mac"] = _mac(KEY, e)     # attacker with the key still can't smuggle content
        with self.assertRaises(EnvelopeError):
            verify_envelope(e, KEY, now=1.0)

    def test_idempotency_key_binding_and_short_key(self):
        e = sign_envelope({}, KEY, "s1", 1, now=1.0)
        e["idem"] = "s1:2"
        with self.assertRaises(EnvelopeError):
            verify_envelope(e, KEY, now=1.0)
        with self.assertRaises(EnvelopeError):
            sign_envelope({}, b"short", "s1", 1)

    def test_sensor_event_survives_envelope(self):
        # Regression guard: sensor events must not trip the forbidden-key walk.
        import tempfile
        from ioaax.fabric import build_fabric
        from ioaax.sensor import Sensor
        m = build_fabric(tempfile.mkdtemp(), key=KEY, tenant="t", seed=3)
        ev = Sensor(m, key=KEY).handle("GET", "/about", {"Cookie": "a"}, b"", "1.1.1.1").event
        verify_envelope(sign_envelope(ev, KEY, "s1", 1, now=1.0), KEY, now=1.0)


if __name__ == "__main__":
    unittest.main()
