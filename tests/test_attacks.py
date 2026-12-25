"""Each attack must succeed on its deliberately weak configuration and fail on the safe one."""
import contextlib
import io
import random
import unittest

from attacks.common_modulus import common_modulus_attack, make_shared_modulus
from attacks.small_exponent import cube_root_attack, hastad_broadcast_attack
from attacks.wiener import make_vulnerable_key, wiener_attack
from attacks import common_modulus, small_exponent, wiener
from vault.keys import generate_keypair
from vault.padding import oaep_encrypt
from vault.rsa_core import bytes_to_int, encrypt_int
from vault.keys import PublicKey


class TestCommonModulus(unittest.TestCase):
    def test_recovers_message(self):
        exp1, exp2 = 65537, 17
        shared_n = make_shared_modulus(2048, exp1, exp2)
        msg_int = random.randrange(2, shared_n)
        ct1, ct2 = encrypt_int(msg_int, PublicKey(shared_n, exp1)), encrypt_int(msg_int, PublicKey(shared_n, exp2))
        self.assertEqual(common_modulus_attack(shared_n, exp1, exp2, ct1, ct2), msg_int)

    def test_requires_coprime_exponents(self):
        with self.assertRaises(ValueError):
            common_modulus_attack(3233, 6, 9, 5, 7)

    def test_fails_with_oaep(self):
        exp1, exp2 = 65537, 3
        shared_n = make_shared_modulus(2048, exp1, exp2)
        plaintext = b"top secret"
        ct1 = bytes_to_int(oaep_encrypt(plaintext, PublicKey(shared_n, exp1)))
        ct2 = bytes_to_int(oaep_encrypt(plaintext, PublicKey(shared_n, exp2)))
        self.assertNotEqual(common_modulus_attack(shared_n, exp1, exp2, ct1, ct2), bytes_to_int(plaintext))


class TestSmallExponent(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.keys = [generate_keypair(2048, pub_exp=3) for _ in range(3)]

    def test_cube_root_when_m_cubed_below_n(self):
        msg_int = bytes_to_int(b"short secret")
        self.assertEqual(cube_root_attack(encrypt_int(msg_int, self.keys[0].public_key)), msg_int)

    def test_cube_root_fails_when_m_cubed_above_n(self):
        msg_int = random.getrandbits(1500)
        self.assertIsNone(cube_root_attack(encrypt_int(msg_int, self.keys[0].public_key)))

    def test_hastad_broadcast(self):
        msg_int = random.getrandbits(2000)
        ct_list = [encrypt_int(msg_int, kp.public_key) for kp in self.keys]
        self.assertEqual(hastad_broadcast_attack(ct_list, [kp.n for kp in self.keys]), msg_int)

    def test_fails_with_oaep(self):
        ct_list = [bytes_to_int(oaep_encrypt(b"short secret", kp.public_key)) for kp in self.keys]
        self.assertIsNone(cube_root_attack(ct_list[0]))
        self.assertIsNone(hastad_broadcast_attack(ct_list, [kp.n for kp in self.keys]))


class TestWiener(unittest.TestCase):
    def test_breaks_small_d(self):
        for _ in range(3):
            kp = make_vulnerable_key(2048)
            self.assertEqual(wiener_attack(kp.e, kp.n), (kp.d, max(kp.p, kp.q), min(kp.p, kp.q)))

    def test_fails_on_normal_keys(self):
        for pub_exp in (65537, 3):
            kp = generate_keypair(2048, pub_exp=pub_exp)
            self.assertIsNone(wiener_attack(kp.e, kp.n))


class TestDemos(unittest.TestCase):
    def test_all_demos_report_success(self):
        for attack_mod in (common_modulus, small_exponent, wiener):
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertTrue(attack_mod.demo(1024), attack_mod.__name__)


if __name__ == "__main__":
    unittest.main()
