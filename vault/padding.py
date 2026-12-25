"""
Padding schemes (PKCS#1 v2.2) with SHA-256 and MGF1.

    RSA-OAEP  for encryption  - adds a random seed, so the same message gives a
                                different ciphertext every time, and any change to
                                the ciphertext makes decryption fail.
    RSA-PSS   for signatures  - signs a randomized encoding of SHA-256(message).

Only SHA-256 (hashlib) and randomness (secrets) come from the standard library;
the RSA operations are the ones from rsa_core.py.
"""
import hashlib
import hmac
import secrets

from .keys import PrivateKey, PublicKey
from .rsa_core import bytes_to_int, decrypt_int, encrypt_int, int_to_bytes

DIGEST_SIZE = 32   # SHA-256 digest size in bytes
SALT_SIZE = 32   # PSS salt size in bytes


class DecryptionError(Exception):
    """Raised for any OAEP decoding failure (one generic message on purpose)."""


def sha256(payload: bytes) -> bytes:
    return hashlib.sha256(payload).digest()


def mgf1(seed_bytes: bytes, mask_len: int) -> bytes:
    """Mask Generation Function 1: SHA-256(seed || counter) blocks, truncated."""
    mask = b""
    block_no = 0
    while len(mask) < mask_len:
        mask += sha256(seed_bytes + block_no.to_bytes(4, "big"))
        block_no += 1
    return mask[:mask_len]


def xor_bytes(left: bytes, right: bytes) -> bytes:
    return bytes(lb ^ rb for lb, rb in zip(left, right))


# ----------------------------------------------------------------------------- OAEP
def oaep_max_message_length(pub: PublicKey) -> int:
    """Largest message (bytes) that fits in one OAEP block: k - 2*hLen - 2."""
    return pub.size_bytes - 2 * DIGEST_SIZE - 2


def oaep_encrypt(plain: bytes, pub: PublicKey, context: bytes = b"") -> bytes:
    key_len = pub.size_bytes
    if len(plain) > oaep_max_message_length(pub):
        raise ValueError(f"message too long: max {oaep_max_message_length(pub)} bytes for this key")
    # DB = lHash || PS (zeros) || 0x01 || M
    db = sha256(context) + b"\x00" * (key_len - len(plain) - 2 * DIGEST_SIZE - 2) + b"\x01" + plain
    rand_seed = secrets.token_bytes(DIGEST_SIZE)
    db_masked = xor_bytes(db, mgf1(rand_seed, key_len - DIGEST_SIZE - 1))
    seed_masked = xor_bytes(rand_seed, mgf1(db_masked, DIGEST_SIZE))
    em_block = b"\x00" + seed_masked + db_masked          # EM, key_len bytes, first byte 0 so EM < n
    return int_to_bytes(encrypt_int(bytes_to_int(em_block), pub), key_len)


def oaep_decrypt(cipher: bytes, priv: PrivateKey, context: bytes = b"",
                 with_crt: bool = True) -> bytes:
    key_len = priv.size_bytes
    if len(cipher) != key_len or key_len < 2 * DIGEST_SIZE + 2:
        raise DecryptionError("decryption error")
    cipher_int = bytes_to_int(cipher)
    if cipher_int >= priv.n:
        raise DecryptionError("decryption error")
    em_block = int_to_bytes(decrypt_int(cipher_int, priv, with_crt), key_len)
    lead_byte = em_block[0]
    seed_masked = em_block[1:1 + DIGEST_SIZE]
    db_masked = em_block[1 + DIGEST_SIZE:]
    rand_seed = xor_bytes(seed_masked, mgf1(db_masked, DIGEST_SIZE))
    db = xor_bytes(db_masked, mgf1(rand_seed, key_len - DIGEST_SIZE - 1))
    l_hash, tail = db[:DIGEST_SIZE], db[DIGEST_SIZE:]
    pos = 0
    while pos < len(tail) and tail[pos] == 0:      # skip the zero padding PS
        pos += 1
    well_formed = (lead_byte == 0 and hmac.compare_digest(l_hash, sha256(context))
             and pos < len(tail) and tail[pos] == 1)
    if not well_formed:
        raise DecryptionError("decryption error")
    return tail[pos + 1:]


# ----------------------------------------------------------------------------- PSS
def _pss_encode(msg: bytes, enc_bits: int) -> bytes:
    enc_len = (enc_bits + 7) // 8
    if enc_len < DIGEST_SIZE + SALT_SIZE + 2:
        raise ValueError("key too small for PSS")
    salt_val = secrets.token_bytes(SALT_SIZE)
    m_hash = sha256(b"\x00" * 8 + sha256(msg) + salt_val)
    db = b"\x00" * (enc_len - SALT_SIZE - DIGEST_SIZE - 2) + b"\x01" + salt_val
    db_masked = bytearray(xor_bytes(db, mgf1(m_hash, enc_len - DIGEST_SIZE - 1)))
    db_masked[0] &= 0xFF >> (8 * enc_len - enc_bits)         # clear unused leftmost bits
    return bytes(db_masked) + m_hash + b"\xbc"


def _pss_check(msg: bytes, em_block: bytes, enc_bits: int) -> bool:
    enc_len = (enc_bits + 7) // 8
    if len(em_block) != enc_len or enc_len < DIGEST_SIZE + SALT_SIZE + 2 or em_block[-1] != 0xBC:
        return False
    db_masked = em_block[:enc_len - DIGEST_SIZE - 1]
    m_hash = em_block[enc_len - DIGEST_SIZE - 1:-1]
    spare_bits = 8 * enc_len - enc_bits
    if spare_bits and db_masked[0] >> (8 - spare_bits):
        return False
    db = bytearray(xor_bytes(db_masked, mgf1(m_hash, enc_len - DIGEST_SIZE - 1)))
    db[0] &= 0xFF >> spare_bits
    pad_len = enc_len - DIGEST_SIZE - SALT_SIZE - 2
    if any(db[:pad_len]) or db[pad_len] != 0x01:
        return False
    salt_val = bytes(db[pad_len + 1:])
    return hmac.compare_digest(m_hash, sha256(b"\x00" * 8 + sha256(msg) + salt_val))


def pss_sign(msg: bytes, priv: PrivateKey, with_crt: bool = True) -> bytes:
    """signature = EM^d mod n, where EM is the PSS encoding of SHA-256(message)."""
    enc_bits = priv.n.bit_length() - 1
    em_block = _pss_encode(msg, enc_bits)
    sig_int = decrypt_int(bytes_to_int(em_block), priv, with_crt)   # same maths as decryption
    return int_to_bytes(sig_int, priv.size_bytes)


def pss_verify(msg: bytes, sig: bytes, pub: PublicKey) -> bool:
    """Recompute EM = s^e mod n and check the PSS structure and hash."""
    if len(sig) != pub.size_bytes:
        return False
    sig_int = bytes_to_int(sig)
    if sig_int >= pub.n:
        return False
    enc_bits = pub.n.bit_length() - 1
    em_int = encrypt_int(sig_int, pub)                                   # same maths as encryption
    if em_int.bit_length() > enc_bits:
        return False
    return _pss_check(msg, int_to_bytes(em_int, (enc_bits + 7) // 8), enc_bits)
