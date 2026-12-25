"""
The three attacks with TINY numbers, so every step can be checked by hand on the board.

The real demonstrations (python demo.py) use 2048-bit keys. The idea is exactly the same;
only the numbers are small enough to read.

Run:  python toy_examples.py
"""
from attacks.common_modulus import common_modulus_attack
from attacks.small_exponent import cube_root_attack, hastad_broadcast_attack
from attacks.wiener import wiener_attack
from vault.math_utils import extended_gcd
from vault.rsa_core import encrypt_int
from vault.keys import PublicKey


def toy_common_modulus():
    print("=" * 60)
    print("Toy 1 - Common modulus")
    print("=" * 60)
    modulus, exp1, exp2, msg = 3233, 7, 11, 65          # n = 61 * 53, same n for both users
    ct1 = encrypt_int(msg, PublicKey(modulus, exp1))
    ct2 = encrypt_int(msg, PublicKey(modulus, exp2))
    print(f"n = {modulus}, e1 = {exp1}, e2 = {exp2}")
    print(f"The attacker sees: c1 = {ct1}, c2 = {ct2}")
    common, coef_a, coef_b = extended_gcd(exp1, exp2)
    print(f"gcd(e1, e2) = {common}  and  {coef_a}*{exp1} + {coef_b}*{exp2} = {coef_a * exp1 + coef_b * exp2}")
    found = common_modulus_attack(modulus, exp1, exp2, ct1, ct2)
    print(f"c1^{coef_a} * c2^{coef_b} mod n = {found}   (the secret message was {msg})")
    assert found == msg


def toy_small_exponent():
    print("\n" + "=" * 60)
    print("Toy 2 - Small exponent e = 3")
    print("=" * 60)
    modulus, msg = 503 * 509, 42                    # n = 256027
    ct = encrypt_int(msg, PublicKey(modulus, 3))
    print(f"Case A: n = {modulus}, m = {msg}, m^3 = {msg ** 3} is smaller than n, so c = {ct} = m^3")
    found = cube_root_attack(ct)
    print(f"        integer cube root of c = {found}")
    assert found == msg

    mod_list = [3233, 4757, 6557]             # 61*53, 67*71, 79*83 - pairwise coprime
    msg = 1000
    ct_list = [encrypt_int(msg, PublicKey(mod_i, 3)) for mod_i in mod_list]
    print(f"Case B: m = {msg}, m^3 = {msg ** 3} is bigger than every n_i, so one cube root fails")
    print(f"        c1, c2, c3 = {ct_list}")
    found = hastad_broadcast_attack(ct_list, mod_list)
    print(f"        CRT gives m^3 exactly, its cube root = {found}")
    assert found == msg


def toy_wiener():
    print("\n" + "=" * 60)
    print("Toy 3 - Wiener (small d)")
    print("=" * 60)
    modulus, pub_exp = 90581, 17993                     # n = 239 * 379, the secret d is only 5
    print(f"Public key: n = {modulus}, e = {pub_exp}.  The attacker does not know d, p, q.")
    d_found, p_found, q_found = wiener_attack(pub_exp, modulus)
    print(f"Wiener's attack finds d = {d_found}, p = {p_found}, q = {q_found}  (check: p*q = {p_found * q_found})")
    assert (d_found, p_found * q_found) == (5, modulus)


if __name__ == "__main__":
    toy_common_modulus()
    toy_small_exponent()
    toy_wiener()
    print("\nAll three toy attacks succeeded.")
