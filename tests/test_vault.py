"""Tests for the evidence package: valid data recovers, any modification is rejected."""
import base64
import copy
import os
import unittest

from vault.evidence_vault import SignatureError, VaultError, open_evidence, seal_evidence, verify_evidence
from vault.keys import generate_keypair
from vault.padding import DecryptionError, oaep_decrypt


def flip_one_bit(encoded: str) -> str:
    buf = bytearray(base64.b64decode(encoded))
    buf[len(buf) // 2] ^= 0x01
    return base64.b64encode(bytes(buf)).decode()


class TestEvidenceVault(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.journalist = generate_keypair(2048)
        cls.investigator = generate_keypair(2048)
        cls.impostor = generate_keypair(2048)
        cls.data = b"EVIDENCE\n" + os.urandom(1500)
        cls.package = seal_evidence(cls.data, "evidence.bin", cls.investigator.public_key, cls.journalist)

    def open(self, pkg, receiver=None, signer_pub=None):
        return open_evidence(pkg, receiver or self.investigator,
                             signer_pub or self.journalist.public_key)

    def test_round_trip_various_sizes(self):
        for n_bytes in (0, 1, 189, 190, 191, 380, 381, 5000):
            payload = os.urandom(n_bytes)
            pkg = seal_evidence(payload, "f.bin", self.investigator.public_key, self.journalist)
            self.assertEqual(len(pkg["blocks"]), max(1, -(-n_bytes // 190)))
            self.assertEqual(self.open(pkg), (payload, "f.bin"))

    def test_text_round_trip(self):
        sample = "Evidence #12: الشحنة اتعدلت يوم 14 مارس".encode("utf-8")
        pkg = seal_evidence(sample, "message.txt", self.investigator.public_key, self.journalist)
        self.assertEqual(self.open(pkg)[0].decode("utf-8"), sample.decode("utf-8"))

    def test_crt_and_standard_decryption_agree(self):
        out_crt, _ = open_evidence(self.package, self.investigator, self.journalist.public_key, with_crt=True)
        out_std, _ = open_evidence(self.package, self.investigator, self.journalist.public_key, with_crt=False)
        self.assertEqual(out_crt, out_std)
        self.assertEqual(out_crt, self.data)

    def test_same_evidence_sealed_twice_gives_different_ciphertext(self):
        resealed = seal_evidence(self.data, "evidence.bin", self.investigator.public_key, self.journalist)
        self.assertNotEqual(resealed["blocks"], self.package["blocks"])

    def test_package_does_not_contain_plaintext(self):
        self.assertNotIn(self.data[:9].decode(), str(self.package))

    def test_modified_ciphertext_block_rejected(self):
        forged = copy.deepcopy(self.package)
        forged["blocks"][2] = flip_one_bit(forged["blocks"][2])
        with self.assertRaises(SignatureError):
            self.open(forged)

    def test_swapped_or_removed_blocks_rejected(self):
        reordered = copy.deepcopy(self.package)
        reordered["blocks"][0], reordered["blocks"][1] = reordered["blocks"][1], reordered["blocks"][0]
        truncated = copy.deepcopy(self.package)
        truncated["blocks"].pop()
        for forged in (reordered, truncated):
            with self.assertRaises(SignatureError):
                self.open(forged)

    def test_block_position_is_bound_by_oaep_label(self):
        """Even without the signature, a block decrypted at the wrong position fails."""
        second_block = base64.b64decode(self.package["blocks"][1])
        count = len(self.package["blocks"])
        with self.assertRaises(DecryptionError):
            oaep_decrypt(second_block, self.investigator, f"block 0/{count}".encode())

    def test_modified_metadata_rejected(self):
        for key_name, fake_val in (("filename", "innocent.txt"), ("size", 1), ("sha256", "0" * 64)):
            forged = copy.deepcopy(self.package)
            forged[key_name] = fake_val
            self.assertFalse(verify_evidence(forged, self.journalist.public_key))
            with self.assertRaises(SignatureError):
                self.open(forged)

    def test_modified_or_missing_signature_rejected(self):
        forged = copy.deepcopy(self.package)
        forged["signature"] = flip_one_bit(forged["signature"])
        with self.assertRaises(SignatureError):
            self.open(forged)
        unsigned = copy.deepcopy(self.package)
        del unsigned["signature"]
        with self.assertRaises(SignatureError):
            self.open(unsigned)

    def test_forged_package_signed_by_impostor_rejected(self):
        fake_pkg = seal_evidence(b"fake evidence", "evidence.bin", self.investigator.public_key, self.impostor)
        with self.assertRaises(SignatureError):
            self.open(fake_pkg)

    def test_wrong_sender_key_rejected(self):
        with self.assertRaises(SignatureError):
            self.open(self.package, signer_pub=self.impostor.public_key)

    def test_wrong_recipient_rejected(self):
        with self.assertRaises(VaultError):
            self.open(self.package, receiver=self.impostor)

    def test_unknown_format_rejected(self):
        bad = copy.deepcopy(self.package)
        bad["format"] = "something-else"
        with self.assertRaises(VaultError):
            self.open(bad)


if __name__ == "__main__":
    unittest.main()
