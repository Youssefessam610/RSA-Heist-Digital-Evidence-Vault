"""
Challenge 3 - Wiener's Attack (small private exponent d)

Vulnerability : the private exponent d is unusually small, d < n^(1/4) / 3, with q < p < 2q.
                (Chosen this way to make decryption faster.)
Attacker knows: only the public key (n, e).
Mathematics   : e*d = 1 + k*phi(n) for some integer k, so e/phi(n) - k/d = 1/(d*phi(n)).
                Because phi(n) is close to n, e/n is extremely close to k/d, and Legendre's
                theorem guarantees that k/d then appears among the convergents of the continued
                fraction of e/n. For every convergent k/d:
                    phi = (e*d - 1) / k                       (must be an integer)
                    p + q = n - phi + 1  and  p*q = n
                    => p, q are the roots of x^2 - (n - phi + 1)x + n = 0
                Integer roots mean the key is broken: d, p and q are all recovered.
Mitigation    : choose e = 65537 and compute d from it, which gives d about as large as n;
                never pick a small d (keep d > n^0.292 to stay clear of the Boneh-Durfee
                extension). For faster decryption use CRT instead.

Run:  python attacks/wiener.py
"""
import os
import secrets
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from vault.keys import PrivateKey, generate_keypair
from vault.math_utils import convergents, gcd, generate_prime, integer_root, mod_inverse
from vault.padding import oaep_decrypt, oaep_encrypt


def make_vulnerable_key(key_bits: int = 2048) -> PrivateKey:
    """Weak key: p and q of the same size and a random d well below n^(1/4) / 3."""
    small_d_bits = key_bits // 4 - 4
    while True:
        prime1 = generate_prime(key_bits // 2)
        prime2 = generate_prime(key_bits - key_bits // 2)
        if prime1 == prime2:
            continue
        totient = (prime1 - 1) * (prime2 - 1)
        priv_exp = secrets.randbits(small_d_bits) | (1 << (small_d_bits - 1)) | 1
        if gcd(priv_exp, totient) == 1:
            return PrivateKey(n=prime1 * prime2, e=mod_inverse(priv_exp, totient), d=priv_exp, p=prime1, q=prime2)


def wiener_attack(pub_exp: int, modulus: int):
    """Return (d, p, q) if d can be recovered from the public key, otherwise None."""
    for k_guess, d_guess in convergents(pub_exp, modulus):
        if k_guess == 0 or (pub_exp * d_guess - 1) % k_guess != 0:
            continue
        phi_guess = (pub_exp * d_guess - 1) // k_guess
        sum_pq = modulus - phi_guess + 1                       # candidate for p + q
        disc = sum_pq * sum_pq - 4 * modulus          # equals (p - q)^2 if the guess is right
        if disc < 0:
            continue
        root = integer_root(disc, 2)
        if root * root != disc or (sum_pq + root) % 2:
            continue
        prime1, prime2 = (sum_pq + root) // 2, (sum_pq - root) // 2
        if prime1 > 1 and prime2 > 1 and prime1 * prime2 == modulus:
            return d_guess, prime1, prime2
    return None


def demo(key_bits: int = 2048) -> bool:
    print("=" * 70)
    print("CHALLENGE 3 - WIENER'S ATTACK (small private exponent)")
    print("=" * 70)
    weak_key = make_vulnerable_key(key_bits)
    pub = weak_key.public_key
    print(f"Vulnerable setup : n has {pub.n.bit_length()} bits but d has only {weak_key.d.bit_length()} bits"
          f" (n^(1/4) has about {pub.n.bit_length() // 4} bits)")
    print("Attacker knows   : n and e only")
    hidden_msg = b"Source identity: codename NIGHTJAR"
    captured = oaep_encrypt(hidden_msg, pub)
    print(f"Intercepted      : one OAEP ciphertext ({len(captured)} bytes) - padding does not help here")

    outcome = wiener_attack(pub.e, pub.n)
    if outcome is None:
        print("Attack succeeded : False")
        return False
    d_found, p_found, q_found = outcome
    print("Step 1           : compute the convergents k/d of the continued fraction of e/n")
    print("Step 2           : for each, phi = (e*d - 1)/k and solve x^2 - (n - phi + 1)x + n = 0")
    print(f"Recovered d      : {d_found.bit_length()} bits, equal to the real d: {d_found == weak_key.d}")
    print(f"Recovered p, q   : p*q == n: {p_found * q_found == pub.n}")
    rebuilt_key = PrivateKey(n=pub.n, e=pub.e, d=d_found, p=p_found, q=q_found)
    decrypted_msg = oaep_decrypt(captured, rebuilt_key)
    print(f"Decrypted        : {decrypted_msg!r}")
    attack_ok = d_found == weak_key.d and decrypted_msg == hidden_msg
    print(f"Attack succeeded : {attack_ok}")

    print("\nMitigation check : normal key generated with e = 65537")
    safe_key = generate_keypair(key_bits)
    defended = wiener_attack(safe_key.e, safe_key.n) is None
    print(f"Safe key d       : {safe_key.d.bit_length()} bits (about the size of n)")
    print(f"Attack succeeded : {not defended}")
    print("Why              : with a large d, k/d is no longer close enough to e/n to appear as a")
    print("                   convergent, so the continued fraction reveals nothing.")
    return attack_ok and defended


if __name__ == "__main__":
    demo()
