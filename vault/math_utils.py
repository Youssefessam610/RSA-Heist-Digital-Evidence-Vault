"""
Number-theory building blocks used by the vault and by the attacks.

All functions are implemented from scratch; Python's built-in pow(b, e, m) is not used.
"""
import secrets

_secure_random = secrets.SystemRandom()


def gcd(left: int, right: int) -> int:
    """Greatest common divisor (Euclidean algorithm)."""
    left, right = abs(left), abs(right)
    while right:
        left, right = right, left % right
    return left


def extended_gcd(left: int, right: int):
    """Extended Euclidean algorithm.

    Returns (g, s, t) such that left*s + right*t = g = gcd(left, right).
    """
    prev_rem, rem = left, right
    prev_s, s_coef = 1, 0
    prev_t, t_coef = 0, 1
    while rem:
        quot = prev_rem // rem
        prev_rem, rem = rem, prev_rem - quot * rem
        prev_s, s_coef = s_coef, prev_s - quot * s_coef
        prev_t, t_coef = t_coef, prev_t - quot * t_coef
    return prev_rem, prev_s, prev_t


def mod_inverse(value: int, modulus: int) -> int:
    """Return a^-1 mod m. Raises ValueError if gcd(a, m) != 1."""
    common, inv_coef, _ = extended_gcd(value % modulus, modulus)
    if common != 1:
        raise ValueError(f"{value} has no inverse modulo {modulus} (gcd = {common})")
    return inv_coef % modulus


def mod_pow(base_val: int, power: int, mod_n: int) -> int:
    """Modular exponentiation by square-and-multiply.

    Walks through the bits of the exponent: square the base at every step and
    multiply it into the result when the current bit is 1, reducing mod `mod_n`
    after every multiplication so numbers never grow beyond modulus^2.
    A negative exponent uses the modular inverse of the base.
    """
    if mod_n <= 0:
        raise ValueError("modulus must be positive")
    if mod_n == 1:
        return 0
    if power < 0:
        base_val, power = mod_inverse(base_val, mod_n), -power
    acc = 1
    base_val %= mod_n
    while power:
        if power & 1:
            acc = (acc * base_val) % mod_n
        base_val = (base_val * base_val) % mod_n
        power >>= 1
    return acc


def crt(remainders, mods) -> int:
    """Chinese Remainder Theorem for pairwise coprime moduli.

    Solves x = a_i (mod m_i):  M = prod(m_i),  M_i = M / m_i,  y_i = M_i^-1 mod m_i,
    x = sum(a_i * M_i * y_i) mod M.
    """
    if len(remainders) != len(mods) or not mods:
        raise ValueError("need the same, non-zero number of residues and moduli")
    for idx_a in range(len(mods)):
        for idx_b in range(idx_a + 1, len(mods)):
            if gcd(mods[idx_a], mods[idx_b]) != 1:
                raise ValueError("moduli must be pairwise coprime")
    big_m = 1
    for mod_i in mods:
        big_m *= mod_i
    total = 0
    for rem_i, mod_i in zip(remainders, mods):
        partial = big_m // mod_i
        total += rem_i * partial * mod_inverse(partial, mod_i)
    return total % big_m


def _small_primes(upper: int):
    """Sieve of Eratosthenes: all primes <= limit."""
    sieve = bytearray([1]) * (upper + 1)
    sieve[0:2] = b"\x00\x00"
    for num in range(2, int(upper ** 0.5) + 1):
        if sieve[num]:
            sieve[num * num::num] = bytearray(len(sieve[num * num::num]))
    return [idx for idx, keep in enumerate(sieve) if keep]


TRIAL_PRIMES = _small_primes(2000)


def is_probable_prime(candidate: int, trials: int = 40) -> bool:
    """Miller-Rabin probabilistic primality test (error probability <= 4^-rounds).

    Write n - 1 = 2^s * d with d odd. For a random base a, a prime n must give
    a^d = 1 or a^(2^r * d) = -1 (mod n) for some 0 <= r < s.
    """
    if candidate < 2:
        return False
    for small_p in TRIAL_PRIMES:          # quick trial division
        if candidate == small_p:
            return True
        if candidate % small_p == 0:
            return False
    two_pow, odd_part = 0, candidate - 1
    while odd_part % 2 == 0:
        two_pow += 1
        odd_part //= 2
    for _ in range(trials):
        witness = _secure_random.randrange(2, candidate - 1)
        y_val = mod_pow(witness, odd_part, candidate)
        if y_val == 1 or y_val == candidate - 1:
            continue
        for _ in range(two_pow - 1):
            y_val = (y_val * y_val) % candidate
            if y_val == candidate - 1:
                break
        else:
            return False             # a is a witness: n is composite
    return True


def generate_prime(bit_len: int, avoid_factor: int = 1) -> int:
    """Random prime of exactly `bit_len` bits.

    The two top bits are forced to 1 so that the product of two such primes has
    exactly 2*bit_len bits. If `avoid_factor` is given, also require gcd(p - 1, avoid_factor) = 1.
    """
    if bit_len < 8:
        raise ValueError("prime size too small")
    while True:
        trial = _secure_random.getrandbits(bit_len) | (3 << (bit_len - 2)) | 1
        if gcd(trial - 1, avoid_factor) != 1:
            continue
        if is_probable_prime(trial):
            return trial


def integer_root(radicand: int, degree: int) -> int:
    """floor(n ** (1/k)) for a non-negative integer n (Newton's method, exact integers)."""
    if radicand < 0:
        raise ValueError("n must be non-negative")
    if radicand < 2:
        return radicand
    guess = 1 << ((radicand.bit_length() + degree - 1) // degree)     # start above the true root
    while True:
        next_guess = ((degree - 1) * guess + radicand // guess ** (degree - 1)) // degree
        if next_guess >= guess:
            return guess
        guess = next_guess


def continued_fraction(num: int, den: int):
    """Partial quotients [a0; a1, a2, ...] of num / den."""
    terms = []
    while den:
        term = num // den
        terms.append(term)
        num, den = den, num - term * den
    return terms


def convergents(num: int, den: int):
    """Yield the convergents (p_i, q_i) of num / den, in order."""
    p_prev, p_cur = 0, 1       # p_(-2), p_(-1)
    q_prev, q_cur = 1, 0       # q_(-2), q_(-1)
    for term in continued_fraction(num, den):
        p_prev, p_cur = p_cur, term * p_cur + p_prev
        q_prev, q_cur = q_cur, term * q_cur + q_prev
        yield p_cur, q_cur
