"""
Challenge 1 - Common Modulus Attack

Vulnerability : two users share the same modulus n with different public exponents
                e1 and e2, and the same message m is encrypted for both without padding.
Attacker knows: n, e1, e2, c1 = m^e1 mod n, c2 = m^e2 mod n  (all public or intercepted).
Condition     : gcd(e1, e2) = 1.
Mathematics   : the extended Euclidean algorithm gives integers a, b with a*e1 + b*e2 = 1, so
                    c1^a * c2^b = m^(a*e1 + b*e2) = m^1 = m   (mod n).
                One of a, b is negative; c^(-x) is computed as (c^-1)^x mod n.
Mitigation    : never share a modulus between users (each user generates their own p, q),
                and always use randomized padding (OAEP), so the two encrypted integers differ.

Run:  python attacks/common_modulus.py
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from vault.keys import PublicKey
from vault.math_utils import extended_gcd, gcd, generate_prime, mod_inverse, mod_pow
from vault.padding import oaep_encrypt
from vault.rsa_core import bytes_to_int, encrypt_int, int_to_bytes


def common_modulus_attack(shared_n: int, exp1: int, exp2: int, ct1: int, ct2: int) -> int:
    """Recover m from two encryptions of the same m under (n, e1) and (n, e2)."""
    common, coef_a, coef_b = extended_gcd(exp1, exp2)
    if common != 1:
        raise ValueError(f"attack needs gcd(e1, e2) = 1, got {common}")
    if coef_a < 0:
        ct1, coef_a = mod_inverse(ct1, shared_n), -coef_a
    if coef_b < 0:
        ct2, coef_b = mod_inverse(ct2, shared_n), -coef_b
    return (mod_pow(ct1, coef_a, shared_n) * mod_pow(ct2, coef_b, shared_n)) % shared_n


def make_shared_modulus(bit_len: int, exp1: int, exp2: int) -> int:
    """Weak setup: one modulus n whose phi(n) is coprime to both e1 and e2."""
    prime1 = generate_prime(bit_len // 2, avoid_factor=exp1 * exp2)
    prime2 = generate_prime(bit_len - bit_len // 2, avoid_factor=exp1 * exp2)
    return prime1 * prime2


def _to_bytes(number: int) -> bytes:
    return int_to_bytes(number, (number.bit_length() + 7) // 8)


def demo(key_bits: int = 2048) -> bool:
    print("=" * 70)
    print("CHALLENGE 1 - COMMON MODULUS ATTACK")
    print("=" * 70)
    exp1, exp2 = 65537, 3
    shared_n = make_shared_modulus(key_bits, exp1, exp2)
    alice_pub, bob_pub = PublicKey(shared_n, exp1), PublicKey(shared_n, exp2)
    plaintext = b"Evidence #7: server logs from the night of the breach"
    msg_int = bytes_to_int(plaintext)
    ct1, ct2 = encrypt_int(msg_int, alice_pub), encrypt_int(msg_int, bob_pub)       # textbook RSA, no padding

    print(f"Vulnerable setup : users A and B share n ({shared_n.bit_length()} bits); e1 = {exp1}, e2 = {exp2}")
    print("Attacker knows   : n, e1, e2, c1, c2")
    print(f"Condition        : gcd(e1, e2) = {gcd(exp1, exp2)}")
    _, coef_a, coef_b = extended_gcd(exp1, exp2)
    print(f"Step 1           : extended Euclid -> a = {coef_a}, b = {coef_b}   ({coef_a}*{exp1} + {coef_b}*{exp2} = {coef_a * exp1 + coef_b * exp2})")
    print("Step 2           : m = c1^a * c2^b mod n   (negative exponent -> modular inverse)")
    leaked = _to_bytes(common_modulus_attack(shared_n, exp1, exp2, ct1, ct2))
    print(f"Recovered        : {leaked!r}")
    attack_ok = leaked == plaintext
    print(f"Attack succeeded : {attack_ok}")

    print("\nMitigation check : same shared modulus, but messages encrypted with OAEP")
    padded1 = bytes_to_int(oaep_encrypt(plaintext, alice_pub))
    padded2 = bytes_to_int(oaep_encrypt(plaintext, bob_pub))
    noise = _to_bytes(common_modulus_attack(shared_n, exp1, exp2, padded1, padded2))
    defended = plaintext not in noise
    print(f"Attack output    : {noise[:16].hex()}...  (random-looking bytes)")
    print(f"Attack succeeded : {not defended}")
    print("Why              : OAEP encodes the message with a fresh random seed each time, so A and B")
    print("                   receive encryptions of two different integers and the exponents no")
    print("                   longer combine into m. Real fix: one modulus per user.")
    return attack_ok and defended


if __name__ == "__main__":
    demo()
