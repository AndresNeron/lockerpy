#!/usr/bin/env python3

import os
import gzip
from io import BytesIO
from pathlib import Path
from dotenv import load_dotenv


# Forcefully point to absolute module directory
env_path = (Path.cwd() / "../../.env").resolve()

load_dotenv(dotenv_path=env_path)

# Internal lockerpy modules
from lockerpy.AES.decryption_aes import aes_decrypt_file
from lockerpy.utils.keywrap import get_backend, resolve_paths, unwrap_symmetric_key


def runtime_decrypt_secret(enc_file_path: str = ".env.gz.enc", backend: str = None) -> str:
    """
    Decrypts an encrypted/gzipped secret file at runtime into memory,
    without leaving plaintext files on disk.

    :param enc_file_path: Path to the encrypted file (defaults to '.env.gz.enc')
    :param backend: 'pqc' (ML-KEM, default) or 'rsa' (legacy). Falls back to
                    LOCKER_BACKEND from the environment, then 'pqc'.
    :return: Decrypted plaintext content as a string
    """
    # 1. Resolve and expand file paths
    resolved_file_path = os.path.abspath(os.path.expanduser(enc_file_path))
    if not os.path.exists(resolved_file_path):
        raise FileNotFoundError(f"[x] Encrypted secret file not found: {resolved_file_path}")

    backend = get_backend(backend)

    try:
        private_key_path, enc_sym_key_path = resolve_paths(backend)
    except ValueError as e:
        raise ValueError(f"[x] Error ({backend} backend): {e}")

    if not os.path.exists(private_key_path) or not os.path.exists(enc_sym_key_path):
        raise FileNotFoundError(f"[x] Invalid key paths for runtime decryption ({backend} backend).")

    # 2. Recover the symmetric AES key with the selected backend
    symmetric_key = unwrap_symmetric_key(backend, private_key_path, enc_sym_key_path)

    # 3. Decrypt the target secret file using the recovered AES key
    decrypted_bytes = aes_decrypt_file(symmetric_key, resolved_file_path)
    if decrypted_bytes is None:
        raise RuntimeError(f"[x] Failed to decrypt the file content for: {resolved_file_path}")

    # 4. Un-gzip the payload layer into final plaintext string
    with gzip.GzipFile(fileobj=BytesIO(decrypted_bytes)) as gz:
        decompressed_content = gz.read()

    return decompressed_content.decode('utf-8')


def load_secret(enc_file_path: str = ".env.gz.enc", backend: str = None) -> None:
    """
    Decrypts the secret file and loads its key-value pairs directly
    into os.environ at runtime.

    :param enc_file_path: Path to the encrypted file (defaults to '.env.gz.enc')
    :param backend: 'pqc' or 'rsa' (see runtime_decrypt_secret)
    """
    try:
        env_data = runtime_decrypt_secret(enc_file_path, backend)
        for line in env_data.splitlines():
            if '=' in line and not line.startswith('#'):
                key, val = line.split('=', 1)
                os.environ[key.strip()] = val.strip()
    except Exception as e:
        print(f"[-] Decryption failed: {e}")
        raise
