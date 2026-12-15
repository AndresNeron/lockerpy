#!/usr/bin/env python3

# One-time, re-runnable migration: re-wrap the existing RSA-protected AES key with ML-KEM.
#
# Safe by design:
#   - Never touches your .enc data files (the AES key itself does not change).
#   - Never deletes or overwrites the RSA key or the old wrapped AES key.
#   - Reuses an existing ML-KEM key pair instead of failing; the round-trip check
#     proves the public and private key really belong together.
#   - If the new wrapped key already exists and is valid, it just reports success.
#
# Usage:
#   python migrate_rsa_to_kem.py --out keys/locker

import os
import sys
import platform
import argparse
from dotenv import load_dotenv, dotenv_values

load_dotenv()


def configure_oqs_env():
    """Point liboqs-python to an existing precompiled ~/_oqs or ~/_oqs_arm64 install."""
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


configure_oqs_env()

from lockerpy.utils.keywrap import resolve_paths, unwrap_symmetric_key
from lockerpy.PQC.kyber_kem import (
    kem_generate_keys, kem_wrap, kem_unwrap, load_kem_key_file, load_wrapped_file,
)


def roundtrip_ok(private_path, enc_path, expected):
    """True if enc_path unwraps with private_path to exactly `expected`."""
    try:
        return kem_unwrap(load_kem_key_file(private_path), load_wrapped_file(enc_path)) == expected
    except Exception as e:
        print(f"[!] Verification error: {e}")
        return False


def write_new_atomic(path, data):
    """Write to a temp file then rename, so a crash never leaves a half-written key."""
    tmp = path + ".tmp"
    if os.path.exists(tmp):
        os.remove(tmp)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    os.replace(tmp, path)


def ensure_env_vars(env_path, entries):
    """Append missing KEY=VALUE entries to .env without modifying existing lines."""
    existing = dotenv_values(env_path) if os.path.exists(env_path) else {}
    missing = {k: v for k, v in entries.items() if k not in existing}
    if not missing:
        print(f"[+] {env_path} already contains all required PQC variables.")
        return

    needs_newline = False
    if os.path.exists(env_path) and os.path.getsize(env_path) > 0:
        with open(env_path, "rb") as f:
            f.seek(-1, os.SEEK_END)
            needs_newline = f.read(1) != b"\n"

    with open(env_path, "a", encoding="utf-8") as f:
        if needs_newline:
            f.write("\n")
        for k, v in missing.items():
            f.write(f"{k}={v}\n")
    print(f"[+] Appended {', '.join(missing.keys())} to {env_path}")


def main():
    parser = argparse.ArgumentParser(description="Re-wrap the RSA-encrypted AES key with ML-KEM.")
    parser.add_argument("--out", required=True, help="Basename for the ML-KEM key pair (<base>.kem, <base>_kem.pub).")
    parser.add_argument("--alg", choices=["ML-KEM-768", "ML-KEM-1024"], default="ML-KEM-768",
                        help="Only used when a NEW key pair is generated.")
    parser.add_argument("--rsa-private", help="Override RSA_KEY_PATH.")
    parser.add_argument("--rsa-enc-aes", help="Override AES_KEY_PATH.")
    parser.add_argument("--out-enc", help="Where to write the new wrapped AES key (default: <AES_KEY_PATH>.pqc).")
    args = parser.parse_args()

    # 1. Recover the AES key with the OLD RSA material
    rsa_private, rsa_enc = resolve_paths("rsa", args.rsa_private, args.rsa_enc_aes)
    symmetric_key = unwrap_symmetric_key("rsa", rsa_private, rsa_enc)
    print("[+] AES key recovered with RSA.")

    # 2. ML-KEM key pair: reuse if present, generate only if both are missing
    out_base = os.path.expanduser(args.out)
    private_path = f"{out_base}.kem"
    public_path = f"{out_base}_kem.pub"
    have_private = os.path.exists(private_path)
    have_public = os.path.exists(public_path)

    if have_private and have_public:
        print(f"[+] Reusing existing ML-KEM key pair:\n    {private_path}\n    {public_path}")
    elif not have_private and not have_public:
        kem_generate_keys(out_base, args.alg)
    else:
        missing = public_path if have_private else private_path
        print(f"[x] Incomplete key pair: {missing} is missing.")
        print("    Nothing was changed. Restore the missing file, or use a different --out basename.")
        sys.exit(1)

    # 3. Wrapped AES key
    new_enc = os.path.expanduser(args.out_enc) if args.out_enc else rsa_enc + ".pqc"

    if os.path.exists(new_enc):
        if roundtrip_ok(private_path, new_enc, symmetric_key):
            print(f"[+] {new_enc} already exists and is valid. Nothing to do.")
        else:
            print(f"[x] {new_enc} exists but does NOT unwrap to the current AES key with {private_path}.")
            print("    Refusing to overwrite it. Move it aside or use --out-enc with another path.")
            sys.exit(1)
    else:
        with open(public_path, "rb") as f:
            public_blob = f.read()
        write_new_atomic(new_enc, kem_wrap(public_blob, symmetric_key.encode("utf-8")))
        print(f"[+] Wrapped AES key written to: {new_enc}")

        # 4. Round-trip check; remove our own new file if it fails
        if not roundtrip_ok(private_path, new_enc, symmetric_key):
            os.remove(new_enc)
            print("[x] Round-trip verification FAILED; removed the new wrapped key.")
            print("    The public and private key files probably do not belong together.")
            print("    Your RSA setup is untouched. Do not switch your .env.")
            sys.exit(1)
        print("[+] Round-trip verification OK.")

    ensure_env_vars(".env", {
        "LOCKER_BACKEND": "pqc",
        "PQC_PRIVATE_KEY_PATH": os.path.abspath(private_path),
        "PQC_PUBLIC_KEY_PATH": os.path.abspath(public_path),
        "AES_PQC_KEY_PATH": os.path.abspath(new_enc),
    })


if __name__ == "__main__":
    main()
