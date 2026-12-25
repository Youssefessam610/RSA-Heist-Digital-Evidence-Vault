"""
Interactive front end for the Digital Evidence Vault (Python standard library only).

Run from the project folder:   python frontend/server.py
Then open:                      http://127.0.0.1:8000

Write a message or upload a file -> it is encrypted with the investigator's public key and
signed with the journalist's private key -> then verified and decrypted, and the recovered
data is compared with the original. For a single-machine demonstration this server holds
both key pairs; it listens on localhost only.
"""
import base64
import copy
import hashlib
import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE_DIR)

from vault.evidence_vault import open_evidence, seal_evidence       # noqa: E402
from vault.keys import generate_keypair                             # noqa: E402
from vault.rsa_core import bytes_to_int, decrypt_int_crt, decrypt_int_standard, encrypt_int  # noqa: E402

UPLOAD_LIMIT = 200 * 1024
KEY_SIZES = (1024, 2048, 3072)
PAGE_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "index.html")

_session = {"journalist": None, "investigator": None, "keygen_seconds": 0.0}
_guard = threading.Lock()


def _key_summary(kp):
    return {"bits": kp.n.bit_length(), "e": kp.e, "d_bits": kp.d.bit_length(),
            "p_bits": kp.p.bit_length(), "q_bits": kp.q.bit_length(),
            "n_hex": format(kp.n, "x")[:40] + "...", "fingerprint": kp.public_key.fingerprint}


def _keys_response():
    return {"keygen_seconds": _session["keygen_seconds"],
            "journalist": _key_summary(_session["journalist"]),
            "investigator": _key_summary(_session["investigator"])}


def generate_keys(key_bits: int):
    if key_bits not in KEY_SIZES:
        raise ValueError(f"key size must be one of {KEY_SIZES}")
    with _guard:
        t0 = time.perf_counter()
        _session["journalist"] = generate_keypair(key_bits)
        _session["investigator"] = generate_keypair(key_bits)
        _session["keygen_seconds"] = time.perf_counter() - t0
    return _keys_response()


def encrypt(req):
    raw = base64.b64decode(req["data_b64"], validate=True)
    if len(raw) > UPLOAD_LIMIT:
        raise ValueError(f"file too large for the demo (limit {UPLOAD_LIMIT // 1024} KB)")
    fname = os.path.basename(str(req.get("filename") or "message.txt"))[:200]
    t0 = time.perf_counter()
    pkg = seal_evidence(raw, fname, _session["investigator"].public_key, _session["journalist"])
    return {"package": pkg, "seconds": time.perf_counter() - t0,
            "plain_bytes": len(raw), "blocks": len(pkg["blocks"]),
            "package_bytes": len(json.dumps(pkg))}


def decrypt(req):
    crt_enabled = bool(req.get("use_crt", True))
    t0 = time.perf_counter()
    try:
        raw, fname = open_evidence(req["package"], _session["investigator"],
                                       _session["journalist"].public_key, with_crt=crt_enabled)
    except Exception as err:                     # a refusal is a valid result for the UI
        return {"ok": False, "error": f"{type(err).__name__}: {err}"}
    return {"ok": True, "seconds": time.perf_counter() - t0, "use_crt": crt_enabled,
            "filename": fname, "data_b64": base64.b64encode(raw).decode(),
            "sha256": hashlib.sha256(raw).hexdigest()}


def tamper(req):
    pkg = copy.deepcopy(req["package"])
    part = req.get("target")

    def flip(encoded):
        buf = bytearray(base64.b64decode(encoded))
        buf[len(buf) // 2] ^= 0x01
        return base64.b64encode(bytes(buf)).decode()

    if part == "ciphertext":
        pkg["blocks"][0] = flip(pkg["blocks"][0])
    elif part == "signature":
        pkg["signature"] = flip(pkg["signature"])
    elif part == "filename":
        pkg["filename"] = "innocent.txt"
    else:
        raise ValueError("target must be ciphertext, signature or filename")
    return {"package": pkg}


def compare_decryption(_req):
    kp = _session["investigator"]
    ct_int = encrypt_int(bytes_to_int(os.urandom(kp.size_bytes - 1)), kp.public_key)
    repeat = 20
    t0 = time.perf_counter()
    for _ in range(repeat):
        plain_std = decrypt_int_standard(ct_int, kp)
    time_std = (time.perf_counter() - t0) / repeat
    t0 = time.perf_counter()
    for _ in range(repeat):
        plain_crt = decrypt_int_crt(ct_int, kp)
    time_crt = (time.perf_counter() - t0) / repeat
    return {"bits": kp.n.bit_length(), "runs": repeat, "standard_ms": time_std * 1000,
            "crt_ms": time_crt * 1000, "speedup": time_std / time_crt, "same_result": plain_std == plain_crt}


ENDPOINTS = {
    "/api/keygen": lambda req: generate_keys(int(req.get("bits", 2048))),
    "/api/encrypt": encrypt,
    "/api/decrypt": decrypt,
    "/api/tamper": tamper,
    "/api/compare": compare_decryption,
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def _send(self, code, content, mime="application/json"):
        raw = content if isinstance(content, bytes) else json.dumps(content).encode()
        self.send_response(code)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            with open(PAGE_PATH, "rb") as fh:
                return self._send(200, fh.read(), "text/html; charset=utf-8")
        if self.path == "/api/keys":
            return self._send(200, _keys_response())
        self._send(404, {"error": "not found"})

    def do_POST(self):
        handler_fn = ENDPOINTS.get(self.path)
        if handler_fn is None:
            return self._send(404, {"error": "not found"})
        size = int(self.headers.get("Content-Length", 0))
        if size > 4 * UPLOAD_LIMIT + 1_000_000:
            return self._send(413, {"error": "request too large"})
        try:
            req = json.loads(self.rfile.read(size) or b"{}")
            self._send(200, handler_fn(req))
        except Exception as err:
            self._send(400, {"error": f"{type(err).__name__}: {err}"})


def main(listen_port: int = 8000):
    print("Generating 2048-bit key pairs for the journalist and the investigator...")
    generate_keys(2048)
    httpd = ThreadingHTTPServer(("127.0.0.1", listen_port), Handler)
    print(f"Digital Evidence Vault running at http://127.0.0.1:{listen_port}   (Ctrl+C to stop)")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nServer stopped.")


if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 8000)
