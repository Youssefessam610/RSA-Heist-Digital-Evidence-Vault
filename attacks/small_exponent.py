"""
Challenge 2 - Small Public Exponent (e = 3) without padding

Vulnerability : e = 3 and the message integer is encrypted as-is (no padding).
Attacker knows: n, e = 3, c = m^3 mod n.
Mathematics   :
  Case A - one ciphertext: if m^3 < n, the reduction "mod n" never happens, so c = m^3 as an
           ordinary integer and m is simply the integer cube root of c.
  Case B - same message to three recipients (Hastad's broadcast attack): c_i = m^3 mod n_i with
           pairwise coprime n1, n2, n3. The Chinese Remainder Theorem gives
           x = m^3 mod (n1*n2*n3). Because m < n_i for every i, m^3 < n1*n2*n3, so x = m^3
           exactly and the integer cube root of x is m - even when m^3 is larger than each n_i.
Mitigation    : OAEP padding (the encoded integer is random and as large as n, and different
                for every recipient) and the standard exponent e = 65537.

Run:  python attacks/small_exponent.py
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from vault.keys import generate_keypair
from vault.math_utils import crt, integer_root
from vault.padding import oaep_encrypt
from vault.rsa_core import bytes_to_int, encrypt_int, int_to_bytes


def cube_root_attack(cipher_int: int, exponent: int = 3):
    """Case A. Returns m if c is a perfect e-th power (m^e < n), otherwise None."""
    root = integer_root(cipher_int, exponent)
    return root if root ** exponent == cipher_int else None


def hastad_broadcast_attack(cipher_list, mod_list, exponent: int = 3):
    """Case B. Combine e ciphertexts of the same m with the CRT, then take the e-th root."""
    combined = crt(cipher_list, mod_list)
    root = integer_root(combined, exponent)
    return root if root ** exponent == combined else None


def _to_bytes(number: int) -> bytes:
    return int_to_bytes(number, (number.bit_length() + 7) // 8)


def demo(key_bits: int = 2048) -> bool:
    print("=" * 70)
    print("CHALLENGE 2 - SMALL PUBLIC EXPONENT (e = 3, no padding)")
    print("=" * 70)
    key_set = [generate_keypair(key_bits, pub_exp=3) for _ in range(3)]
    pub_keys = [kp.public_key for kp in key_set]
    print(f"Vulnerable setup : three recipients, each with e = 3 and a {key_bits}-bit modulus, no padding")

    print("\n--- Case A: one short message (m^3 < n) ---")
    short_secret = b"Meet at pier 9 at 02:00"
    msg_int = bytes_to_int(short_secret)
    cipher_int = encrypt_int(msg_int, pub_keys[0])
    print("Attacker knows   : n, e = 3, c")
    print(f"Observation      : m has {msg_int.bit_length()} bits -> m^3 has at most {3 * msg_int.bit_length()} bits"
          f" < {pub_keys[0].n.bit_length()} bits of n, so c = m^3 with no reduction")
    found_a = cube_root_attack(cipher_int)
    case_a_ok = found_a is not None and _to_bytes(found_a) == short_secret
    print(f"Recovered        : {_to_bytes(found_a)!r}")
    print(f"Attack succeeded : {case_a_ok}")

    print("\n--- Case B: long message (m^3 > n) sent to all three recipients ---")
    long_secret = (b"CASE FILE 2291: the three shell companies are Alpha Ltd, Beta GmbH and Gamma SA. "
                b"Invoices and bank transfers are attached to this report.")[:key_bits // 8 - 16]   # keep m < n
    msg_int = bytes_to_int(long_secret)
    cipher_list = [encrypt_int(msg_int, pub) for pub in pub_keys]
    print("Attacker knows   : n1, n2, n3, e = 3, c1, c2, c3")
    print(f"Observation      : m has {msg_int.bit_length()} bits -> m^3 has about {3 * msg_int.bit_length()} bits > {key_bits},"
          " so a single cube root fails:")
    print(f"                   cube_root_attack(c1) = {cube_root_attack(cipher_list[0])}")
    print("Step 1           : CRT -> x = m^3 mod (n1*n2*n3), and since m^3 < n1*n2*n3, x = m^3")
    found_b = hastad_broadcast_attack(cipher_list, [pub.n for pub in pub_keys])
    case_b_ok = found_b is not None and _to_bytes(found_b) == long_secret
    print(f"Step 2           : integer cube root of x -> {_to_bytes(found_b)!r}")
    print(f"Attack succeeded : {case_b_ok}")

    print("\nMitigation check : the same three recipients, messages encrypted with OAEP")
    padded_list = [bytes_to_int(oaep_encrypt(short_secret, pub)) for pub in pub_keys]
    root_blocked = cube_root_attack(padded_list[0]) is None
    hastad_blocked = hastad_broadcast_attack(padded_list, [pub.n for pub in pub_keys]) is None
    print(f"Cube root attack : {'failed' if root_blocked else 'SUCCEEDED'}")
    print(f"Hastad attack    : {'failed' if hastad_blocked else 'SUCCEEDED'}")
    print("Why              : OAEP turns m into a random integer about as large as n (so m^3 wraps around")
    print("                   n many times) and gives each recipient a different integer. Use e = 65537 too.")
    return case_a_ok and case_b_ok and root_blocked and hastad_blocked


if __name__ == "__main__":
    demo()
