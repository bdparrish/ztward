from __future__ import annotations

import base64
import hashlib
import unittest

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from ztward_sdk import crypto


class CryptoTests(unittest.TestCase):
    def test_dek_round_trip(self) -> None:
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public_key = private_key.public_key()
        dek = crypto.generate_dek()

        ciphertext = public_key.encrypt(
            dek,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
        decrypted = crypto.decrypt_dek(ciphertext, private_key)
        self.assertEqual(dek, decrypted)

    def test_policy_binding_is_deterministic(self) -> None:
        dek = crypto.generate_dek()
        policy_base64 = base64.b64encode(b'{"foo":"bar"}').decode("ascii")
        binding = crypto.calculate_policy_binding(dek, policy_base64)
        self.assertTrue(crypto.verify_policy_binding(dek, policy_base64, base64.b64encode(binding).decode("ascii")))
        # unwrap passes "" when the manifest has no binding; that must not verify
        self.assertFalse(crypto.verify_policy_binding(dek, policy_base64, ""))
        self.assertFalse(crypto.verify_policy_binding(dek, "", ""))


    def test_keyed_root_signature_detects_truncation(self) -> None:
        # A three-segment file written by the Go client ("abc", one byte per segment).
        dek = bytes([7]) * 32
        nonce = base64.b64decode("bURWkPmbflOlN7F1")
        payload = base64.b64decode("PKU2h4oNFwitH1UwNjuFdAQaKWti7rH3kuaU2hqIAua4zCKGhqO0iTB9SGA4jKwIo6zV")
        root = base64.b64decode("hycP1EOq5L0q38R0z+JnHjczFOHQyFfrbCiYJ7NAND8=")
        segments = [
            crypto.IntegritySegment(h, 1, 17)
            for h in (
                "s7uquOWqIL1IA75aBAvpusGeQn1+UPEHuUI5zccCQJ0=",
                "ZXUY9e/eWgcv6MvmUKJKw8+CSzM4mGLPPD253S3kqFo=",
                "SfypDsCTeQcuTwULl28rIRelG8DyV+zVh1DIgw7rUhU=",
            )
        ]
        self.assertEqual(crypto.decrypt_segmented_payload(payload, dek, nonce, segments, root), b"abc")

        # Two segments kept; the attacker can recompute an unkeyed hash but not the keyed one.
        cut = payload[:34]
        for sig in (root, hashlib.sha256(cut).digest(), None):
            with self.assertRaises(crypto.EncryptionError):
                crypto.decrypt_segmented_payload(cut, dek, nonce, segments[:2], sig)

        # The manifest is unsigned: an attacker can relabel the file as a single
        # blob and offer the first segment with its nonce as the IV.
        with self.assertRaises(crypto.EncryptionError):
            crypto.decrypt_payload(payload[:17], dek, nonce[:8] + bytes(4))

        # Files from before the change open only with the opt-in.
        whole = hashlib.sha256(payload).digest()
        with self.assertRaises(crypto.EncryptionError):
            crypto.decrypt_segmented_payload(payload, dek, nonce, segments, whole)
        self.assertEqual(
            crypto.decrypt_segmented_payload(payload, dek, nonce, segments, whole, allow_unkeyed=True), b"abc"
        )


if __name__ == "__main__":
    unittest.main()
