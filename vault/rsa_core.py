"""
Raw ("textbook") RSA on integers.

    encryption:  c = m^e mod n
    decryption:  m = c^d mod n
    CRT decryption:
        m_p = c^(d mod (p-1)) mod p
        m_q = c^(d mod (q-1)) mod q
        m   = CRT(m_p mod p, m_q mod q)

These functions have no padding. The vault always applies OAEP / PSS on top
(see padding.py); the raw functions are used directly only to show why
padding matters and by the attack demonstrations.
"""
from .keys import PrivateKey, PublicKey
from .math_utils import crt, mod_pow


def encrypt_int(msg_int: int, pub: PublicKey) -> int:
    if not 0 <= msg_int < pub.n:
        raise ValueError("message integer must satisfy 0 <= m < n")
    return mod_pow(msg_int, pub.e, pub.n)


def decrypt_int_standard(cipher_int: int, priv: PrivateKey) -> int:
    """Ordinary decryption: one exponentiation with the full exponent d modulo n."""
    if not 0 <= cipher_int < priv.n:
        raise ValueError("ciphertext integer must satisfy 0 <= c < n")
    return mod_pow(cipher_int, priv.d, priv.n)


def decrypt_int_crt(cipher_int: int, priv: PrivateKey) -> int:
    """CRT decryption: two half-size exponentiations, recombined with the CRT.

    The exponent can be reduced mod (p - 1) because a^(p-1) = 1 (mod p) for
    gcd(a, p) = 1 (Fermat's little theorem). Both the moduli and the exponents
    are half as long, which makes this roughly 3-4x faster than the standard way.
    """
    if not 0 <= cipher_int < priv.n:
        raise ValueError("ciphertext integer must satisfy 0 <= c < n")
    prime1, prime2 = priv.p, priv.q
    half_p = mod_pow(cipher_int % prime1, priv.dp, prime1)
    half_q = mod_pow(cipher_int % prime2, priv.dq, prime2)
    return crt([half_p, half_q], [prime1, prime2])


def decrypt_int(cipher_int: int, priv: PrivateKey, with_crt: bool = True) -> int:
    return decrypt_int_crt(cipher_int, priv) if with_crt else decrypt_int_standard(cipher_int, priv)


def int_to_bytes(number: int, width: int) -> bytes:
    """Integer -> big-endian byte string of fixed length (I2OSP)."""
    return number.to_bytes(width, "big")


def bytes_to_int(raw: bytes) -> int:
    """Big-endian byte string -> integer (OS2IP)."""
    return int.from_bytes(raw, "big")
