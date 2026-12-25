"""
The Digital Evidence Vault.

    journalist   (sender)    owns a key pair used for SIGNING
    investigator (recipient) owns a key pair used for ENCRYPTION

seal_evidence()   1. split the evidence into blocks that fit in one OAEP block
                  2. encrypt every block with the investigator's PUBLIC key (RSA-OAEP);
                     the block's position is bound to it through the OAEP label
                  3. sign the whole package (metadata + all ciphertext blocks) with the
                     journalist's PRIVATE key (RSA-PSS)

open_evidence()   1. verify the signature with the journalist's PUBLIC key   -> authenticity + integrity
                  2. check the package is addressed to this investigator
                  3. decrypt every block with the investigator's PRIVATE key  -> confidentiality
"""
import base64
import hashlib
import json

from .keys import PrivateKey, PublicKey
from .padding import DecryptionError, oaep_decrypt, oaep_encrypt, oaep_max_message_length, pss_sign, pss_verify

FORMAT_TAG = "digital-evidence-vault/1"


class VaultError(Exception):
    """Package is malformed or not addressed to this recipient."""


class SignatureError(Exception):
    """Signature verification failed: package modified or not from the claimed sender."""


def _b64encode(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _b64decode(b64_text: str) -> bytes:
    return base64.b64decode(b64_text.encode("ascii"), validate=True)


def _block_label(position: int, count: int) -> bytes:
    return f"block {position}/{count}".encode()


def _bytes_to_sign(pkg: dict) -> bytes:
    """Canonical JSON of every field except the signature itself."""
    unsigned = {field: val for field, val in pkg.items() if field != "signature"}
    return json.dumps(unsigned, sort_keys=True, separators=(",", ":")).encode()


def seal_evidence(evidence_bytes: bytes, file_name: str, receiver_pub: PublicKey,
                  signer_priv: PrivateKey) -> dict:
    """Encrypt `evidence_bytes` for the recipient and sign the result. Returns a JSON-serialisable dict."""
    block_size = oaep_max_message_length(receiver_pub)
    pieces = [evidence_bytes[pos:pos + block_size] for pos in range(0, len(evidence_bytes), block_size)] or [b""]
    count = len(pieces)
    pkg = {
        "format": FORMAT_TAG,
        "filename": file_name,
        "size": len(evidence_bytes),
        "sha256": hashlib.sha256(evidence_bytes).hexdigest(),
        "sender": signer_priv.public_key.fingerprint,
        "recipient": receiver_pub.fingerprint,
        "blocks": [_b64encode(oaep_encrypt(piece, receiver_pub, _block_label(pos, count)))
                   for pos, piece in enumerate(pieces)],
    }
    pkg["signature"] = _b64encode(pss_sign(_bytes_to_sign(pkg), signer_priv))
    return pkg


def verify_evidence(pkg: dict, signer_pub: PublicKey) -> bool:
    try:
        return pss_verify(_bytes_to_sign(pkg), _b64decode(pkg["signature"]), signer_pub)
    except (KeyError, ValueError, TypeError):
        return False


def open_evidence(pkg: dict, receiver_priv: PrivateKey, signer_pub: PublicKey,
                  with_crt: bool = True):
    """Verify, then decrypt. Returns (data, filename). Raises on any failure."""
    if pkg.get("format") != FORMAT_TAG:
        raise VaultError("unknown package format")
    if not verify_evidence(pkg, signer_pub):
        raise SignatureError("invalid signature: the package was modified or was not sent by this sender")
    if pkg["recipient"] != receiver_priv.public_key.fingerprint:
        raise VaultError("this package was encrypted for a different recipient")
    count = len(pkg["blocks"])
    recovered = b"".join(
        oaep_decrypt(_b64decode(piece), receiver_priv, _block_label(pos, count), with_crt)
        for pos, piece in enumerate(pkg["blocks"]))
    if len(recovered) != pkg["size"] or hashlib.sha256(recovered).hexdigest() != pkg["sha256"]:
        raise DecryptionError("decrypted data does not match the signed size / hash")
    return recovered, pkg["filename"]
