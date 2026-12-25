"""
Full demonstration of the Digital Evidence Vault and the three RSA attack challenges.

Run:  python demo.py              (2048-bit keys)
      python demo.py --bits 3072
"""
import argparse
import base64
import copy
import os
import time

from attacks import common_modulus, small_exponent, wiener
from vault.evidence_vault import SignatureError, VaultError, open_evidence, seal_evidence
from vault.keys import generate_keypair, key_from_primes
from vault.padding import DecryptionError, oaep_decrypt, oaep_encrypt, pss_sign, pss_verify
from vault.rsa_core import bytes_to_int, decrypt_int_crt, decrypt_int_standard, encrypt_int


def section(heading: str) -> None:
    print("\n" + "#" * 70 + f"\n# {heading}\n" + "#" * 70)


def flip_one_bit(encoded: str) -> str:
    buf = bytearray(base64.b64decode(encoded))
    buf[len(buf) // 2] ^= 0x01
    return base64.b64encode(bytes(buf)).decode()


def main(key_bits: int) -> None:
    section("1. Small worked example (p = 61, q = 53, e = 17)")
    tiny_key = key_from_primes(61, 53, 17)
    ct_int = encrypt_int(65, tiny_key.public_key)
    print(f"n = {tiny_key.n}, phi(n) = {tiny_key.phi}, d = e^-1 mod phi(n) = {tiny_key.d}")
    print(f"encrypt m = 65 -> c = 65^17 mod 3233 = {ct_int}")
    print(f"decrypt c = {ct_int} -> m = {ct_int}^{tiny_key.d} mod 3233 = {decrypt_int_standard(ct_int, tiny_key)}")

    section(f"2. Key generation ({key_bits}-bit)")
    t0 = time.perf_counter()
    sender_key = generate_keypair(key_bits)
    receiver_key = generate_keypair(key_bits)
    print(f"Generated two key pairs in {time.perf_counter() - t0:.2f} s")
    for role, kp in (("Journalist (signs)", sender_key), ("Investigator (decrypts)", receiver_key)):
        print(f"{role:24s} n: {kp.n.bit_length()} bits | p: {kp.p.bit_length()} bits | "
              f"q: {kp.q.bit_length()} bits | e = {kp.e} | d: {kp.d.bit_length()} bits | "
              f"e*d mod phi = {(kp.e * kp.d) % kp.phi}")

    section("3. Encryption and decryption")
    sample = b"Evidence: transfer log 2026-03-14, account 4471 -> offshore"
    msg_int = bytes_to_int(sample)
    print("Without padding (textbook RSA) the same message always gives the same ciphertext:")
    print(f"  c1 = {encrypt_int(msg_int, receiver_key.public_key):x}"[:70] + "...")
    print(f"  c2 = {encrypt_int(msg_int, receiver_key.public_key):x}"[:70] + "...")
    oaep_ct1 = oaep_encrypt(sample, receiver_key.public_key)
    oaep_ct2 = oaep_encrypt(sample, receiver_key.public_key)
    print("With OAEP padding the ciphertext changes every time:")
    print(f"  c1 = {oaep_ct1.hex()[:64]}...")
    print(f"  c2 = {oaep_ct2.hex()[:64]}...")
    print(f"Decrypted with the investigator's private key: {oaep_decrypt(oaep_ct1, receiver_key)!r}")
    for caption, attempt in (
        ("Decrypt with the wrong private key", lambda: oaep_decrypt(oaep_ct1, sender_key)),
        ("Decrypt a ciphertext with one bit flipped",
         lambda: oaep_decrypt(bytes([oaep_ct1[0]]) + bytes([oaep_ct1[1] ^ 1]) + oaep_ct1[2:], receiver_key)),
    ):
        try:
            attempt()
            print(f"{caption}: ACCEPTED (unexpected)")
        except DecryptionError:
            print(f"{caption}: rejected (DecryptionError)")

    section("4. CRT decryption compared with ordinary decryption")
    ct_int = encrypt_int(bytes_to_int(os.urandom(key_bits // 8 - 1)), receiver_key.public_key)
    repeat = 50
    t0 = time.perf_counter()
    for _ in range(repeat):
        plain_std = decrypt_int_standard(ct_int, receiver_key)
    time_std = (time.perf_counter() - t0) / repeat
    t0 = time.perf_counter()
    for _ in range(repeat):
        plain_crt = decrypt_int_crt(ct_int, receiver_key)
    time_crt = (time.perf_counter() - t0) / repeat
    print(f"Ordinary decryption: {time_std * 1000:.2f} ms   CRT decryption: {time_crt * 1000:.2f} ms "
          f"(average of {repeat} runs)")
    print(f"Speed-up: {time_std / time_crt:.2f}x   Same plaintext: {plain_std == plain_crt}")

    section("5. Digital signature")
    claim = b"I, the journalist, certify that the attached evidence is authentic."
    sig = pss_sign(claim, sender_key)
    print(f"Signature: {sig.hex()[:64]}...")
    print(f"Verify original message and signature   : {pss_verify(claim, sig, sender_key.public_key)}")
    print(f"Verify modified message                 : {pss_verify(claim + b'!', sig, sender_key.public_key)}")
    bad_sig = bytes([sig[0] ^ 1]) + sig[1:]
    print(f"Verify modified signature               : {pss_verify(claim, bad_sig, sender_key.public_key)}")
    print(f"Verify with someone else's public key   : {pss_verify(claim, sig, receiver_key.public_key)}")

    section("6. Sealed evidence package (encrypt + sign, then verify + decrypt)")
    payload = b"EVIDENCE FILE 2291\n" + os.urandom(2000)
    sealed_pkg = seal_evidence(payload, "evidence_2291.bin", receiver_key.public_key, sender_key)
    print(f"Sealed {len(payload)} bytes into {len(sealed_pkg['blocks'])} OAEP blocks, signed with PSS")
    restored, fname = open_evidence(sealed_pkg, receiver_key, sender_key.public_key)
    print(f"Opened '{fname}': recovered data identical to original: {restored == payload}")

    cases = []
    forged = copy.deepcopy(sealed_pkg); forged["blocks"][3] = flip_one_bit(forged["blocks"][3])
    cases.append(("One bit flipped in a ciphertext block", forged, sender_key.public_key, receiver_key))
    forged = copy.deepcopy(sealed_pkg); forged["blocks"][0], forged["blocks"][1] = forged["blocks"][1], forged["blocks"][0]
    cases.append(("Two ciphertext blocks swapped", forged, sender_key.public_key, receiver_key))
    forged = copy.deepcopy(sealed_pkg); forged["filename"] = "holiday_photos.zip"
    cases.append(("File name changed", forged, sender_key.public_key, receiver_key))
    forged = copy.deepcopy(sealed_pkg); forged["signature"] = flip_one_bit(forged["signature"])
    cases.append(("One bit flipped in the signature", forged, sender_key.public_key, receiver_key))
    fake_key = generate_keypair(key_bits)
    cases.append(("Verified against an impostor's public key", sealed_pkg, fake_key.public_key, receiver_key))
    cases.append(("Opened by a different recipient", sealed_pkg, sender_key.public_key, fake_key))
    for caption, case_pkg, case_sender, case_receiver in cases:
        try:
            open_evidence(case_pkg, case_receiver, case_sender)
            print(f"{caption:45s}: ACCEPTED (unexpected)")
        except (SignatureError, VaultError, DecryptionError) as err:
            print(f"{caption:45s}: rejected ({type(err).__name__})")

    section("7. RSA Heist attack challenges")
    outcomes = {
        "Common modulus": common_modulus.demo(key_bits),
        "Small public exponent": small_exponent.demo(key_bits),
        "Wiener": wiener.demo(key_bits),
    }
    section("Summary")
    for role, passed in outcomes.items():
        print(f"{role:22s}: attack demonstrated on the weak key, mitigation verified -> {'OK' if passed else 'FAILED'}")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description="Digital Evidence Vault demonstration")
    cli.add_argument("--bits", type=int, default=2048, help="RSA modulus size (default 2048)")
    main(cli.parse_args().bits)
