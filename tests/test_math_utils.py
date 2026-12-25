"""Tests for the number-theory functions (checked against Python built-ins and known values)."""
import math
import random
import unittest

from vault.math_utils import (continued_fraction, convergents, crt, extended_gcd, gcd, generate_prime,
                              integer_root, is_probable_prime, mod_inverse, mod_pow)


class TestMathUtils(unittest.TestCase):
    def test_gcd_matches_math_gcd(self):
        self.assertEqual(gcd(72, 30), 6)
        for _ in range(1000):
            num1, num2 = random.getrandbits(128), random.getrandbits(128)
            self.assertEqual(gcd(num1, num2), math.gcd(num1, num2))

    def test_extended_gcd_bezout_identity(self):
        for _ in range(1000):
            num1, num2 = random.getrandbits(128), random.getrandbits(128) + 1
            divisor, s_coef, t_coef = extended_gcd(num1, num2)
            self.assertEqual(divisor, math.gcd(num1, num2))
            self.assertEqual(num1 * s_coef + num2 * t_coef, divisor)

    def test_mod_inverse(self):
        self.assertEqual(mod_inverse(17, 3120), 2753)
        for _ in range(500):
            mod_n = random.getrandbits(100) + 2
            num = random.randrange(1, mod_n)
            if math.gcd(num, mod_n) == 1:
                self.assertEqual((num * mod_inverse(num, mod_n)) % mod_n, 1)
        with self.assertRaises(ValueError):
            mod_inverse(6, 9)

    def test_mod_pow_matches_builtin_pow(self):
        self.assertEqual(mod_pow(2, 644, 645), 1)
        for _ in range(1000):
            base_val, power, mod_n = random.getrandbits(256), random.getrandbits(256), random.getrandbits(256) + 2
            self.assertEqual(mod_pow(base_val, power, mod_n), pow(base_val, power, mod_n))
        self.assertEqual(mod_pow(3, -1, 7), 5)          # 3 * 5 = 15 = 1 (mod 7)
        self.assertEqual(mod_pow(5, 0, 7), 1)

    def test_crt(self):
        self.assertEqual(crt([1, 2, 3], [3, 5, 7]), 52)
        for _ in range(200):
            prime1, prime2 = generate_prime(64), generate_prime(64)
            if prime1 == prime2:
                continue
            value = random.randrange(prime1 * prime2)
            self.assertEqual(crt([value % prime1, value % prime2], [prime1, prime2]), value)
        with self.assertRaises(ValueError):
            crt([1, 2], [4, 6])

    def test_primality(self):
        primes_list = [2, 3, 5, 7919, 104729, 2 ** 61 - 1, 2 ** 127 - 1]
        non_primes = [1, 4, 561, 1105, 1729, 2465, 6601, 2 ** 64 + 1, (2 ** 61 - 1) * (2 ** 31 - 1)]
        for prime_val in primes_list:
            self.assertTrue(is_probable_prime(prime_val), prime_val)
        for comp_val in non_primes:                            # includes Carmichael numbers
            self.assertFalse(is_probable_prime(comp_val), comp_val)

    def test_generate_prime_size(self):
        for bit_len in (64, 256, 512):
            prime_val = generate_prime(bit_len)
            self.assertEqual(prime_val.bit_length(), bit_len)
            self.assertTrue(is_probable_prime(prime_val))

    def test_integer_root(self):
        for _ in range(500):
            value, degree = random.getrandbits(300), random.choice([2, 3, 4, 5])
            root = integer_root(value, degree)
            self.assertTrue(root ** degree <= value < (root + 1) ** degree)

    def test_continued_fraction_and_convergents(self):
        self.assertEqual(continued_fraction(415, 93), [4, 2, 6, 7])
        self.assertEqual(list(convergents(415, 93)), [(4, 1), (9, 2), (58, 13), (415, 93)])


if __name__ == "__main__":
    unittest.main()
