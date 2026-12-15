# Lockerpy - Post-Quantum Encryption Tool

## Table of Contents

- [Introduction](#introduction)
- [Features](#features)
- [Installation](#installation)
- [Environment Configuration (`.env`)](#environment-configuration-env)
- [Usage & Options](#usage--options)
- [Examples](#examples)
- [Migrating from Legacy RSA to ML-KEM](#migrating-from-legacy-rsa-to-ml-kem)
- [Runtime Secret Decryption](#runtime-secret-decryption)
- [License](#license)

## <a name="introduction"></a>Introduction

Lockerpy is a post-quantum encryption tool written in Python. By default, it protects symmetric **AES-256** data encryption keys using **ML-KEM** (Kyber, NIST FIPS 203 — `ML-KEM-768` and `ML-KEM-1024`) paired with **HKDF-SHA256** and **AES-256-GCM** key wrapping via `liboqs`. Legacy **RSA-OAEP** (4096-bit) remains supported for backward compatibility and seamless key migration.

Files are compressed with `gzip` before symmetric encryption to reduce storage overhead. Data remains encrypted at rest on disk, and decrypted secrets or file payloads are processed in memory at runtime.

## <a name="features"></a>Features

- **Post-Quantum Key Encapsulation (Default)**: Generate `ML-KEM-768` (default) or `ML-KEM-1024` key pairs and wrap/unwrap symmetric AES keys with authenticated HKDF + AES-256-GCM.
- **Self-Describing Key Blobs**: All PQC key and wrapped-key files include a versioned binary header (`LKPQ`) encoding the algorithm and key type.
- **Legacy RSA Compatibility & Migration**: Decrypt existing RSA-wrapped AES keys or migrate them to ML-KEM without re-encrypting your data files.
- **File & Batch Encryption**: Compress and encrypt/decrypt single files, shell globs, or batch path lists.
- **In-Memory Runtime Secrets**: Decrypt `.env.gz.enc` secrets directly into `os.environ` at application startup without writing plaintext to disk.

## <a name="installation"></a>Installation

### 1. Build `liboqs` (Required for ML-KEM)

Lockerpy uses `liboqs-python` backed by a native `liboqs` shared library (`0.17.0`).

**On `x86_64` Ubuntu/Debian:**
```bash
sudo apt-get update -y
sudo apt-get install -y cmake ninja-build git build-essential libssl-dev

mkdir -p ~/GitHub && cd ~/GitHub
git clone --depth 1 --branch 0.17.0 [https://github.com/open-quantum-safe/liboqs.git](https://github.com/open-quantum-safe/liboqs.git)
cmake -S liboqs -B liboqs/build -GNinja \
  -DBUILD_SHARED_LIBS=ON \
  -DOQS_MINIMAL_BUILD="KEM_ml_kem_768;KEM_ml_kem_1024" \
  -DOQS_BUILD_ONLY_LIB=ON \
  -DCMAKE_INSTALL_PREFIX="$HOME/_oqs"
cmake --build liboqs/build -j$(nproc)
cmake --install liboqs/build
```
