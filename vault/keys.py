"""
RSA key generation.

    1. generate two large random primes p and q
    2. n = p * q
    3. phi(n) = (p - 1)(q - 1)
    4. choose e with gcd(e, phi(n)) = 1          (default e = 65537)
    5. d = e^-1 mod phi(n)

Public key = (n, e). Private key = (n, d) plus p, q kept for CRT decryption.
"""
import hashlib
from dataclasses import dataclass

from .math_utils import gcd, generate_prime, mod_inverse

STANDARD_EXPONENT = 65537


@dataclass(frozen=True)
class PublicKey:
    n: int
    e: int

    @property
    def size_bytes(self) -> int:
        """k = length of n in bytes."""
        return (self.n.bit_length() + 7) // 8

    @property
    def fingerprint(self) -> str:
        """Short SHA-256 identifier of the public key."""
        return hashlib.sha256(f"{self.n:x}:{self.e:x}".encode()).hexdigest()[:16]


@dataclass(frozen=True)
class PrivateKey:
    n: int
    e: int
    d: int
    p: int
    q: int

    @property
    def phi(self) -> int:
        return (self.p - 1) * (self.q - 1)

    @property
    def dp(self) -> int:
        """d mod (p - 1), used by CRT decryption."""
        return self.d % (self.p - 1)

    @property
    def dq(self) -> int:
        """d mod (q - 1), used by CRT decryption."""
        return self.d % (self.q - 1)

    @property
    def size_bytes(self) -> int:
        return (self.n.bit_length() + 7) // 8

    @property
    def public_key(self) -> PublicKey:
        return PublicKey(self.n, self.e)


def key_from_primes(prime1: int, prime2: int, pub_exp: int = STANDARD_EXPONENT) -> PrivateKey:
    """Build a key pair from two given primes."""
    if prime1 == prime2:
        raise ValueError("p and q must be different")
    totient = (prime1 - 1) * (prime2 - 1)
    if gcd(pub_exp, totient) != 1:
        raise ValueError("e must be coprime to phi(n)")
    return PrivateKey(n=prime1 * prime2, e=pub_exp, d=mod_inverse(pub_exp, totient), p=prime1, q=prime2)


def generate_keypair(modulus_bits: int = 2048, pub_exp: int = STANDARD_EXPONENT) -> PrivateKey:
    """Generate an RSA key pair whose modulus n has exactly `modulus_bits` bits."""
    if modulus_bits < 512:
        raise ValueError("use at least 512 bits")
    half_bits = modulus_bits // 2
    while True:
        prime1 = generate_prime(half_bits, avoid_factor=pub_exp)
        prime2 = generate_prime(modulus_bits - half_bits, avoid_factor=pub_exp)
        # p and q must differ, and must not be close to each other
        if abs(prime1 - prime2) < (1 << (half_bits - 100)):
            continue
        return key_from_primes(prime1, prime2, pub_exp)
