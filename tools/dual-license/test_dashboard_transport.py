import unittest
import os
import json
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import dashboard_transport as t

class TransportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.private = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        cls.public = cls.private.public_key()

    def test_public_key(self):
        self.assertEqual(t.load_key().key_size, 3072)

    def test_request(self):
        envelope, aes = t.seal({"license_key": "test"}, self.public)
        self.assertEqual(self.private.decrypt(t.unb64(envelope["k"]), t.OAEP), aes)
        plain = AESGCM(aes).decrypt(t.unb64(envelope["n"]), t.unb64(envelope["p"]), None)
        self.assertEqual(json.loads(plain), {"license_key": "test"})

    def reply(self, aes):
        nonce = os.urandom(12)
        packed = AESGCM(aes).encrypt(nonce, b'{"error":"Invalid License"}', None)
        sig = self.private.sign(b"\x01"+nonce+packed, t.PSS, hashes.SHA256())
        return {"v":1,"n":t.b64(nonce),"p":t.b64(packed),"s":t.b64(sig)}

    def test_response(self):
        _, aes = t.seal({}, self.public)
        self.assertEqual(t.open_response(self.reply(aes), aes, self.public), {"error":"Invalid License"})

    def test_modified_response_rejected(self):
        _, aes = t.seal({}, self.public)
        response = self.reply(aes)
        raw = bytearray(t.unb64(response["p"]))
        raw[0] ^= 1
        response["p"] = t.b64(raw)
        with self.assertRaises(Exception):
            t.open_response(response, aes, self.public)

    def test_plaintext_rejected(self):
        _, aes = t.seal({}, self.public)
        with self.assertRaises(ValueError):
            t.open_response({"valid": True}, aes, self.public)

    def test_non_license_path_rejected(self):
        with self.assertRaises(ValueError):
            t.request_license("config", {})

if __name__ == "__main__":
    unittest.main()
