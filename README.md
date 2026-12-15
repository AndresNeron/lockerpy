# Lockerpy - Post-Quantum Encryption Tool

## Table of Contents

- [Introduction](#introduction)
- [Features](#features)
- [Quickstart (Automated Setup)](#quickstart-automated-setup)
- [Manual Installation & Key Setup](#manual-installation--key-setup)
- [Environment Configuration (`.env`)](#environment-configuration-env)
- [Real-World Use Cases](#real-world-use-cases)
- [CLI Options Reference](#cli-options-reference)
- [Migrating from Legacy RSA to ML-KEM](#migrating-from-legacy-rsa-to-ml-kem)
- [Runtime Secret Decryption in Python](#runtime-secret-decryption-in-python)
- [License](#license)

## <a name="introduction"></a>Introduction

Lockerpy (`locker`) is a post-quantum encryption CLI and Python library. By default, it protects symmetric **AES-256** data encryption keys using **ML-KEM** (Kyber, NIST FIPS 203 — `ML-KEM-768` and `ML-KEM-1024`) paired with **HKDF-SHA256** and **AES-256-GCM** key wrapping via `liboqs`. Legacy **RSA-OAEP** (4096-bit) remains supported for backward compatibility and seamless key migration.

Files are compressed with `gzip` before encryption to reduce storage overhead. Data remains encrypted at rest on disk, and decrypted content can be streamed directly to `stdout` or piped into other commands without ever touching disk.

## <a name="features"></a>Features

- **One-Command Node Provisioning**: `installer.sh` creates the Python virtual environment, compiles `liboqs` natively for `x86_64` or `aarch64` (with optional `--cross-compile`), and installs a global `locker` CLI command in `/usr/local/bin/locker`.
- **Automated PQC Key Bootstrap**: `create_keys.sh` generates an `ML-KEM-768` key pair, creates and wraps a 256-bit AES key, configures `.env`, and runs an end-to-end encryption/decryption self-test.
- **Post-Quantum Key Encapsulation (Default)**: Uses `ML-KEM-768` or `ML-KEM-1024` with self-describing versioned binary headers (`LKPQ`).
- **Zero-Footprint `stdout` Streaming**: Decrypt secrets directly to `stdout` for piping (`| tail`, `| copy`, `| jq`) or use `-s` to restore files to disk.
- **Glob & Batch Processing**: Encrypt or decrypt multiple files at once using shell wildcards (`accounts/*.json`) or file lists.
- **In-Memory Runtime Secrets**: Load `.env.gz.enc` secrets directly into `os.environ` inside Python applications without writing plaintext `.env` files to disk.

## <a name="quickstart-automated-setup"></a>Quickstart (Automated Setup)

Clone the repository, run `installer.sh` to install the global `locker` command, and run `create_keys.sh` to generate your post-quantum keys and configure `.env`:

```bash
git clone [https://github.com/AndresNeron/lockerpy.git](https://github.com/AndresNeron/lockerpy.git)
cd lockerpy

# 1. Create the virtual environment, build liboqs, and install /usr/local/bin/locker
chmod +x installer.sh create_keys.sh
./installer.sh

# 2. Generate ML-KEM + AES keys, populate .env, and run an end-to-end self-test
./create_keys.sh
```
