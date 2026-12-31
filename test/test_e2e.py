"""e2e.py against vectors written by Antseed's TypeScript code (gen-vectors.mjs)."""
import json, os, sys, unittest
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "two-spark"))
import e2e
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric import ec

V = json.load(open(os.path.join(HERE, "vectors", "from-ts.json")))

class FromTypeScript(unittest.TestCase):
    def setUp(self):
        self.key = ec.derive_private_key(int(V["workerPrivateKey"], 16), ec.SECP256R1())
        self.assertEqual(e2e.point(self.key).hex(), V["workerPublicKey"])
        self.body = e2e.un(V["sealedRequest"])

    def test_opens_the_request(self):
        inner, _, _, _ = e2e.open_request(self.body, V["worker"], self.key)
        self.assertEqual(inner, V["request"])

    def test_refuses_another_key_worker_model_or_ciphertext(self):
        with self.assertRaises(InvalidTag):
            e2e.open_request(self.body, V["worker"], e2e.generate_key())
        with self.assertRaises(ValueError):
            e2e.open_request(self.body, "0x" + "3" * 40, self.key)
        renamed = json.loads(self.body)
        renamed["model"] = "other"
        with self.assertRaises(InvalidTag):
            e2e.open_request(json.dumps(renamed), V["worker"], self.key)
        cut = json.loads(self.body)
        cut["antseed_e2e"]["ct"] = e2e.b64(e2e.un(cut["antseed_e2e"]["ct"])[:-1])
        with self.assertRaises(InvalidTag):
            e2e.open_request(json.dumps(cut), V["worker"], self.key)

    def test_seals_the_same_bytes(self):
        _, _, base, _ = e2e.open_request(self.body, V["worker"], self.key)
        salt = e2e.un(V["salt"])
        stream = e2e.ResponseSealer(base, V["worker"], salt)
        sealed = b"".join(stream.push(e2e.un(c), 200) for c in V["chunks"]) + stream.finish(200)
        self.assertEqual(sealed, e2e.un(V["sealedStream"]))
        whole = e2e.ResponseSealer(base, V["worker"], salt).seal_body(e2e.un(V["responseBody"]), 200)
        self.assertEqual(whole, e2e.un(V["sealedBody"]))
        self.assertIn('"content":"hé"', e2e.open_stream(sealed, 200, {V["worker"].lower(): base}))
        with self.assertRaises(ValueError):
            e2e.open_stream(sealed[: sealed.rindex(b"data: ")], 200, {V["worker"].lower(): base})

if __name__ == "__main__":
    unittest.main()
