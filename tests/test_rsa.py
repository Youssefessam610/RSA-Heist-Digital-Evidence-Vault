"""Tests for key generation, raw RSA, CRT decryption, OAEP and PSS."""
import random
import unittest

from vault.keys import generate_keypair, key_from_primes
from vault.math_utils import gcd, is_probable_prime, mod_inverse
from vault.padding import (DecryptionError, oaep_decrypt, oaep_encrypt, oaep_max_message_length,
                           pss_sign, pss_verify)
from vault.rsa_core import decrypt_int_crt, decrypt_int_standard, encrypt_int


class TestRSA(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = generate_keypair(2048)
        cls.other = generate_keypair(2048)

    def test_small_known_example(self):
        kp = key_from_primes(61, 53, 17)
        self.assertEqual((kp.n, kp.phi, kp.d), (3233, 3120, 2753))
        self.assertEqual(encrypt_int(65, kp.public_key), 2790)
        self.assertEqual(decrypt_int_standard(2790, kp), 65)
        self.assertEqual(decrypt_int_crt(2790, kp), 65)

    def test_generated_key_is_valid(self):
        kp = self.key
        self.assertEqual(kp.n.bit_length(), 2048)
        self.assertTrue(is_probable_prime(kp.p) and is_probable_prime(kp.q))
        self.assertNotEqual(kp.p, kp.q)
        self.assertEqual(kp.p * kp.q, kp.n)
        self.assertEqual(gcd(kp.e, kp.phi), 1)
        self.assertEqual((kp.e * kp.d) % kp.phi, 1)

    def test_invalid_e_rejected(self):
        with self.assertRaises(ValueError):
            key_from_primes(61, 53, 3)                  # gcd(3, 3120) = 3

    def test_textbook_round_trip_and_crt_equals_standard(self):
        for _ in range(20):
            msg_int = random.randrange(self.key.n)
            ct_int = encrypt_int(msg_int, self.key.public_key)
            self.assertEqual(decrypt_int_standard(ct_int, self.key), msg_int)
            self.assertEqual(decrypt_int_crt(ct_int, self.key), msg_int)

    def test_textbook_rsa_is_deterministic(self):
        msg_int = 123456789
        self.assertEqual(encrypt_int(msg_int, self.key.public_key), encrypt_int(msg_int, self.key.public_key))

    def test_oaep_round_trip(self):
        max_len = oaep_max_message_length(self.key.public_key)
        self.assertEqual(max_len, 190)
        for sample in (b"", b"a", b"evidence", bytes(range(256))[:max_len]):
            ct_bytes = oaep_encrypt(sample, self.key.public_key)
            self.assertEqual(oaep_decrypt(ct_bytes, self.key, with_crt=True), sample)
            self.assertEqual(oaep_decrypt(ct_bytes, self.key, with_crt=False), sample)

    def test_oaep_is_randomized(self):
        self.assertNotEqual(oaep_encrypt(b"same", self.key.public_key),
                            oaep_encrypt(b"same", self.key.public_key))

    def test_oaep_rejects_modified_ciphertext(self):
        ct_bytes = oaep_encrypt(b"evidence", self.key.public_key)
        for idx in (0, 1, 100, len(ct_bytes) - 1):
            corrupted = bytearray(ct_bytes)
            corrupted[idx] ^= 0x01
            with self.assertRaises(DecryptionError):
                oaep_decrypt(bytes(corrupted), self.key)

    def test_oaep_rejects_wrong_key_wrong_label_and_bad_length(self):
        ct_bytes = oaep_encrypt(b"evidence", self.key.public_key, context=b"A")
        with self.assertRaises(DecryptionError):
            oaep_decrypt(ct_bytes, self.other, context=b"A")
        with self.assertRaises(DecryptionError):
            oaep_decrypt(ct_bytes, self.key, context=b"B")
        with self.assertRaises(DecryptionError):
            oaep_decrypt(ct_bytes[:-1], self.key, context=b"A")

    def test_oaep_message_too_long(self):
        with self.assertRaises(ValueError):
            oaep_encrypt(b"x" * 191, self.key.public_key)

    def test_signature_valid(self):
        sig_bytes = pss_sign(b"report", self.key)
        self.assertTrue(pss_verify(b"report", sig_bytes, self.key.public_key))
        self.assertTrue(pss_verify(b"report", pss_sign(b"report", self.key, with_crt=False), self.key.public_key))

    def test_signature_rejects_modified_message_signature_and_wrong_signer(self):
        sig_bytes = pss_sign(b"report", self.key)
        self.assertFalse(pss_verify(b"report.", sig_bytes, self.key.public_key))
        corrupted = bytearray(sig_bytes)
        corrupted[len(corrupted) // 2] ^= 0x01
        self.assertFalse(pss_verify(b"report", bytes(corrupted), self.key.public_key))
        self.assertFalse(pss_verify(b"report", sig_bytes[:-1], self.key.public_key))
        self.assertFalse(pss_verify(b"report", sig_bytes, self.other.public_key))

    def test_compatible_with_independent_library(self):
        """Our OAEP and PSS must interoperate with the `cryptography` package, if installed."""
        try:
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.asymmetric import padding, rsa
        except ImportError:
            self.skipTest("optional package 'cryptography' is not installed")
        kp = self.key
        ref_key = rsa.RSAPrivateNumbers(kp.p, kp.q, kp.d, kp.dp, kp.dq, mod_inverse(kp.q, kp.p),
                                        rsa.RSAPublicNumbers(kp.e, kp.n)).private_key()
        oaep_pad = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
        pss_pad = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)
        self.assertEqual(ref_key.decrypt(oaep_encrypt(b"ours", kp.public_key), oaep_pad), b"ours")
        self.assertEqual(oaep_decrypt(ref_key.public_key().encrypt(b"theirs", oaep_pad), kp), b"theirs")
        ref_key.public_key().verify(pss_sign(b"ours", kp), b"ours", pss_pad, hashes.SHA256())
        self.assertTrue(pss_verify(b"theirs", ref_key.sign(b"theirs", pss_pad, hashes.SHA256()), kp.public_key))


if __name__ == "__main__":
    unittest.main()
