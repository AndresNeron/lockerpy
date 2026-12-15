#!/usr/bin/env python3

# Post-quantum key wrapping with ML-KEM (Kyber, FIPS 203) via liboqs.
#
# ML-KEM is a KEM, not an encryption scheme: encapsulation produces a random
# shared secret plus a ciphertext. We derive a key-encryption key (KEK) from
# that secret with HKDF and use it to wrap the symmetric (AES) key with
# AES-256-GCM. This replaces RSA-OAEP in the old key-transport step.
#
# Files written by this module are self-describing (magic + version + algorithm
# + kind) so the algorithm can be changed later without breaking old blobs.

import os
import io
import sys
import base64
import platform
import contextlib

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def _configure_oqs_env():
    """Point liboqs-python to a precompiled ~/_oqs or ~/_oqs_arm64 directory if present."""
    if os.environ.get("OQS_INSTALL_PATH"):
        return

    arch = platform.machine().lower()
    candidates = ["~/_oqs_arm64", "~/_oqs"] if arch in ("aarch64", "arm64") else ["~/_oqs"]

    for candidate in candidates:
        install_dir = os.path.expanduser(candidate)
        lib_dir = os.path.join(install_dir, "lib")
        if os.path.isdir(lib_dir) and any(f.startswith("liboqs") for f in os.listdir(lib_dir)):
            os.environ["OQS_INSTALL_PATH"] = install_dir
            ld_path = os.environ.get("LD_LIBRARY_PATH", "")
            if lib_dir not in ld_path.split(":"):
                os.environ["LD_LIBRARY_PATH"] = f"{lib_dir}:{ld_path}" if ld_path else lib_dir
            return


_configure_oqs_env()

# liboqs-python prints status lines to stdout on import, which would corrupt
# decrypted output when piping. Capture them, drop the known harmless one,
# and send anything else to stderr so real warnings stay visible.
_buf = io.StringIO()
with contextlib.redirect_stdout(_buf):
    import oqs
for _line in _buf.getvalue().splitlines():
    if "faulthandler is disabled" not in _line:
        print(_line, file=sys.stderr)

MAGIC = b"LKPQ"
VERSION = 1
HEADER_LEN = 7  # MAGIC(4) + version(1) + alg_id(1) + kind(1)

KIND_PUBLIC = 1
KIND_SECRET = 2
KIND_WRAP = 3

ALGS = {1: "ML-KEM-768", 2: "ML-KEM-1024"}
ALG_IDS = {name: alg_id for alg_id, name in ALGS.items()}
DEFAULT_ALG = "ML-KEM-768"

NONCE_LEN = 12
HKDF_INFO = b"lockerpy/keywrap/v1"


# ---------------------------------------------------------------- helpers ---
def _header(alg_id, kind):
    return MAGIC + bytes([VERSION, alg_id, kind])


def _pack(alg_id, kind, body):
    return _header(alg_id, kind) + body


def _unpack(data, expected_kind):
    if len(data) < HEADER_LEN or data[:4] != MAGIC:
        raise ValueError("Not a lockerpy PQC file (bad magic).")
    version, alg_id, kind = data[4], data[5], data[6]
    if version != VERSION:
        raise ValueError(f"Unsupported lockerpy PQC format version: {version}")
    if kind != expected_kind:
        raise ValueError("Wrong PQC file type (public key / secret key / wrapped key mixed up).")
    if alg_id not in ALGS:
        raise ValueError(f"Unknown PQC algorithm id: {alg_id}")
    return alg_id, data[HEADER_LEN:]


def _alg_name(alg_id):
    name = ALGS[alg_id]
    if name not in oqs.get_enabled_kem_mechanisms():
        raise RuntimeError(
            f"{name} is not enabled in your liboqs build. "
            f"Enabled KEMs: {oqs.get_enabled_kem_mechanisms()}"
        )
    return name


def _kek(shared_secret, alg_id):
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=HKDF_INFO + bytes([alg_id]),
    ).derive(shared_secret)


def _write_new(path, data, mode):
    # O_EXCL: never silently overwrite an existing key.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


# ------------------------------------------------------------- public API ---
def kem_generate_keys(basename, alg_name=DEFAULT_ALG):
    """Generate an ML-KEM key pair. Writes <basename>.kem and <basename>_kem.pub"""
    if alg_name not in ALG_IDS:
        raise ValueError(f"Unsupported algorithm: {alg_name}. Choose from {list(ALG_IDS)}")
    alg_id = ALG_IDS[alg_name]

    with oqs.KeyEncapsulation(_alg_name(alg_id)) as kem:
        public_key = kem.generate_keypair()
        secret_key = kem.export_secret_key()

    private_key_path = f"{basename}.kem"
    public_key_path = f"{basename}_kem.pub"

    _write_new(private_key_path, _pack(alg_id, KIND_SECRET, secret_key), 0o600)
    _write_new(public_key_path, _pack(alg_id, KIND_PUBLIC, public_key), 0o644)

    print(f"ML-KEM ({alg_name}) key pair generated successfully:")
    print(f"Private key saved to: {private_key_path}")
    print(f"Public key saved to: {public_key_path}")
    return private_key_path, public_key_path


def kem_wrap(public_key_blob, plaintext):
    """Wrap `plaintext` (bytes) to an ML-KEM public key. Returns base64 bytes."""
    alg_id, public_key = _unpack(public_key_blob, KIND_PUBLIC)

    with oqs.KeyEncapsulation(_alg_name(alg_id)) as kem:
        kem_ct, shared_secret = kem.encap_secret(public_key)

    header = _header(alg_id, KIND_WRAP)
    nonce = os.urandom(NONCE_LEN)
    wrapped = AESGCM(_kek(shared_secret, alg_id)).encrypt(nonce, plaintext, header + kem_ct)
    return base64.b64encode(header + kem_ct + nonce + wrapped)


def kem_unwrap(secret_key_blob, wrapped_b64):
    """Reverse of kem_wrap. Returns the plaintext as str (same as rsa_decrypt)."""
    secret_alg_id, secret_key = _unpack(secret_key_blob, KIND_SECRET)

    blob = base64.b64decode(wrapped_b64)
    alg_id, body = _unpack(blob, KIND_WRAP)
    if alg_id != secret_alg_id:
        raise ValueError("Secret key algorithm does not match the wrapped key algorithm.")

    name = _alg_name(alg_id)
    with oqs.KeyEncapsulation(name) as probe:
        ct_len = probe.details["length_ciphertext"]

    kem_ct = body[:ct_len]
    nonce = body[ct_len:ct_len + NONCE_LEN]
    wrapped = body[ct_len + NONCE_LEN:]

    with oqs.KeyEncapsulation(name, secret_key=secret_key) as kem:
        shared_secret = kem.decap_secret(kem_ct)

    header = _header(alg_id, KIND_WRAP)
    plaintext = AESGCM(_kek(shared_secret, alg_id)).decrypt(nonce, wrapped, header + kem_ct)
    return plaintext.decode("utf-8")


# ------------------------------------------------------------ file helpers ---
def load_kem_key_file(path):
    with open(path, "rb") as f:
        return f.read()


def load_wrapped_file(path):
    with open(path, "rb") as f:
        return f.read()


def kem_wrap_file(public_key_path, plain_path, enc_path):
    """Wrap the contents of plain_path with the public key, write base64 to enc_path."""
    with open(plain_path, "rb") as f:
        plaintext = f.read()
    blob = kem_wrap(load_kem_key_file(public_key_path), plaintext)
    with open(enc_path, "wb") as f:
        f.write(blob)
    print("[!] PQC (ML-KEM) key wrapping complete.")
    print(f"\n[!] Public key:\n{public_key_path}")
    print(f"\n[!] Wrapped key path:\n{enc_path}")
