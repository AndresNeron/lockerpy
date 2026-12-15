#!/usr/bin/env python3

# Backend selection for the key-transport layer (the step that protects the
# AES key). 'pqc' = ML-KEM (default), 'rsa' = legacy RSA-OAEP.
#
# Environment variables (all kept side by side):
#   LOCKER_BACKEND        pqc | rsa           (default: pqc)
#
#   PQC_PRIVATE_KEY_PATH  ML-KEM private key  (<name>.kem)
#   PQC_PUBLIC_KEY_PATH   ML-KEM public key   (<name>_kem.pub)
#   AES_PQC_KEY_PATH      AES key wrapped with ML-KEM
#
#   RSA_KEY_PATH          legacy RSA key      (unchanged)
#   AES_KEY_PATH          AES key wrapped with RSA (unchanged)

import os

BACKENDS = ("pqc", "rsa")

ENV_NAMES = {
    "pqc": {"private": "PQC_PRIVATE_KEY_PATH", "enc_key": "AES_PQC_KEY_PATH"},
    "rsa": {"private": "RSA_KEY_PATH",         "enc_key": "AES_KEY_PATH"},
}


def get_backend(cli_value=None):
    value = (cli_value or os.getenv("LOCKER_BACKEND") or "pqc").strip().lower()
    if value not in BACKENDS:
        raise ValueError(f"Unknown backend '{value}'. Use one of {BACKENDS}.")
    return value


def resolve_paths(backend, private_override=None, enc_key_override=None):
    """Return (private_key_path, enc_symmetric_key_path), expanded. Raises on missing env."""
    names = ENV_NAMES[backend]

    private_path = private_override
    if not private_path:
        private_path = os.getenv(names["private"])
        if not private_path:
            raise ValueError(f"{names['private']} not found in environment.")

    enc_path = enc_key_override
    if not enc_path:
        enc_path = os.getenv(names["enc_key"])
        if not enc_path:
            raise ValueError(f"{names['enc_key']} not found in environment.")

    return os.path.expanduser(private_path), os.path.expanduser(enc_path)


def unwrap_symmetric_key(backend, private_key_path, enc_key_path):
    """Recover the (base64 string) AES key with the selected backend."""
    if backend == "pqc":
        from lockerpy.PQC.kyber_kem import kem_unwrap, load_kem_key_file, load_wrapped_file
        return kem_unwrap(load_kem_key_file(private_key_path), load_wrapped_file(enc_key_path))

    if backend == "rsa":
        from lockerpy.RSA.decryption_rsa import load_private_key, load_encrypted_code, rsa_decrypt
        with open(private_key_path, "rb") as f:
            private_key = load_private_key(f.read())
        return rsa_decrypt(private_key, load_encrypted_code(enc_key_path))

    raise ValueError(f"Unknown backend: {backend}")
