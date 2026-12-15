# Lockerpy — Post-Quantum Encryption Tool

## Table of Contents

- [Introduction](#introduction)
- [Features](#features)
- [Quickstart (Automated Setup)](#quickstart-automated-setup)
- [Manual Installation & Key Setup](#manual-installation--key-setup)
- [Environment Configuration (`.env`)](#environment-configuration-env)
- [Command Examples & Workflows](#command-examples--workflows)
  - [1. Basic File Encryption & Decryption](#1-basic-file-encryption--decryption)
  - [2. Decrypting to Disk (`-s` / `--save`) vs. `stdout`](#2-decrypting-to-disk--s----save-vs-stdout)
  - [3. Managing Encrypted `.env` Secrets](#3-managing-encrypted-env-secrets)
  - [4. Batch Encryption & Decryption with Wildcards](#4-batch-encryption--decryption-with-wildcards)
  - [5. Batch Processing via File Lists (`-l`)](#5-batch-processing-via-file-lists--l)
  - [6. Manual PQC Key Generation & Key Wrapping](#6-manual-pqc-key-generation--key-wrapping)
  - [7. Overriding Key Paths & Choosing ML-KEM-1024](#7-overriding-key-paths--choosing-ml-kem-1024)
  - [8. Legacy RSA Backend Compatibility](#8-legacy-rsa-backend-compatibility)
  - [9. Verbose Mode (`-v`) for Auditing & Debugging](#9-verbose-mode--v-for-auditing--debugging)
- [Migrating from Legacy RSA to ML-KEM](#migrating-from-legacy-rsa-to-ml-kem)
- [Runtime Secret Decryption in Python](#runtime-secret-decryption-in-python)
- [CLI Options Reference](#cli-options-reference)
- [License](#license)

---

## <a name="introduction"></a>Introduction

Lockerpy (`locker`) is a post-quantum encryption CLI and Python library designed to protect sensitive files, API credentials, and `.env` configurations.

By default, Lockerpy uses a hybrid post-quantum envelope encryption scheme:
1. **Data Encryption Layer**: Files are compressed with `gzip` and encrypted with **AES-256-CBC** using a random 16-byte IV and PKCS#7 padding.
2. **Post-Quantum Key Transport Layer (Default)**: The 256-bit AES symmetric key is encapsulated with **ML-KEM** (Kyber, NIST FIPS 203 — `ML-KEM-768` or `ML-KEM-1024`) via `liboqs`, deriving a key-encryption key (KEK) with **HKDF-SHA256** and authenticating the wrapped key with **AES-256-GCM**.
3. **Legacy Compatibility**: **RSA-OAEP** (4096-bit, SHA-256) remains supported for decrypting legacy archives or migrating existing deployments to ML-KEM without re-encrypting your data.

Encrypted files remain encrypted at rest on disk. By default, `locker -ad` streams decrypted content directly to `stdout` so secrets can be piped into scripts or clipboard utilities without touching disk.

---

## <a name="features"></a>Features

- **One-Command Node Provisioning (`installer.sh`)**: Creates the Python virtual environment (`cipherEnv`), compiles `liboqs` (`0.17.0`) natively for `x86_64` or `aarch64` (with optional `--cross-compile`), and installs a global `/usr/local/bin/locker` wrapper.
- **Automated PQC Key Bootstrap (`create_keys.sh`)**: Generates an `ML-KEM-768` key pair, generates and wraps a 256-bit AES key, configures `.env`, and runs an end-to-end encryption/decryption self-test.
- **Self-Describing Key Blobs**: All PQC key and wrapped-key files start with a versioned binary header (`LKPQ`) encoding the format version, algorithm ID, and key kind.
- **Zero-Footprint `stdout` Decryption**: Pipe decrypted credentials directly into `tail`, `jq`, `grep`, or `copy` without writing plaintext files to disk.
- **Multi-File & Glob Support**: Pass multiple files or shell globs (`accounts/*.json`, `accounts/*.enc`) directly to `-ae` and `-ad`.
- **In-Memory Python Secret Loader**: Decrypt `.env.gz.enc` directly into `os.environ` at application startup.

---

## <a name="quickstart-automated-setup"></a>Quickstart (Automated Setup)

Clone the repository, run `installer.sh` to install the global `locker` command, and run `create_keys.sh` to generate your post-quantum keys and configure `.env`:

```bash
git clone https://github.com/AndresNeron/lockerpy.git
cd lockerpy

# 1. Create the virtual environment, build liboqs, and install /usr/local/bin/locker
chmod +x installer.sh create_keys.sh
./installer.sh

# 2. Generate ML-KEM + AES keys, populate .env, and run an end-to-end self-test
./create_keys.sh
```

`create_keys.sh` is idempotent and safe to re-run:
- Existing keys in `PQC_keys/` and `AES_keys/` are never overwritten.
- Existing variables in `.env` are preserved.
- It prints the private key path (`PQC_keys/locker.kem`) upon completion so you can back it up securely.

---

## <a name="manual-installation--key-setup"></a>Manual Installation & Key Setup

If you want to configure the environment or build `liboqs` manually:

### 1. Build `liboqs` (`0.17.0`)

**On `x86_64` Ubuntu/Debian:**
```bash
sudo apt-get update -y
sudo apt-get install -y cmake ninja-build git build-essential libssl-dev

mkdir -p ~/GitHub && cd ~/GitHub
git clone --depth 1 --branch 0.17.0 https://github.com/open-quantum-safe/liboqs.git
cmake -S liboqs -B liboqs/build -GNinja \
  -DBUILD_SHARED_LIBS=ON \
  -DOQS_MINIMAL_BUILD="KEM_ml_kem_768;KEM_ml_kem_1024" \
  -DOQS_BUILD_ONLY_LIB=ON \
  -DCMAKE_INSTALL_PREFIX="$HOME/_oqs"
cmake --build liboqs/build -j$(nproc)
cmake --install liboqs/build
```

**On `aarch64` (ARM64) Ubuntu/Debian:**
```bash
sudo apt-get update -y
sudo apt-get install -y cmake ninja-build git build-essential

mkdir -p ~/GitHub && cd ~/GitHub
git clone --depth 1 --branch 0.17.0 https://github.com/open-quantum-safe/liboqs.git
cmake -S liboqs -B liboqs/build -GNinja \
  -DBUILD_SHARED_LIBS=ON \
  -DOQS_USE_OPENSSL=OFF \
  -DOQS_MINIMAL_BUILD="KEM_ml_kem_768;KEM_ml_kem_1024" \
  -DOQS_BUILD_ONLY_LIB=ON \
  -DCMAKE_INSTALL_PREFIX="$HOME/_oqs"
cmake --build liboqs/build -j$(nproc)
cmake --install liboqs/build
```

*(Note: `install_dependency --cross-compile` inside `installer.sh` also supports cross-compiling `~/_oqs_arm64` from an `x86_64` host.)*

### 2. Install Python Dependencies

```bash
cd ~/GitHub/lockerpy
python3 -m venv cipherEnv
source cipherEnv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
pip install -e .
```

---

## <a name="environment-configuration-env"></a>Environment Configuration (`.env`)

Once configured, `locker` reads its default backend and key paths from `.env` in the repository root, allowing you to invoke `locker` from any directory without passing key flags:

```env
LOCKER_BACKEND=pqc

# Post-Quantum (ML-KEM) Key Paths (Default)
PQC_PRIVATE_KEY_PATH=/home/user/lockerpy/PQC_keys/locker.kem
PQC_PUBLIC_KEY_PATH=/home/user/lockerpy/PQC_keys/locker_kem.pub
AES_PQC_KEY_PATH=/home/user/lockerpy/AES_keys/aes_key_pqc.enc

# Legacy RSA Key Paths (Optional, kept for backward compatibility/migration)
RSA_KEY_PATH=/home/user/lockerpy/RSA/lock.pem
AES_KEY_PATH=/home/user/lockerpy/AES_keys/aes_key1.enc
```

---

## <a name="command-examples--workflows"></a>Command Examples & Workflows

### 1. Basic File Encryption & Decryption

Encrypting a file compresses it with `gzip`, encrypts it with AES-256, writes `<filename>.gz.enc`, and deletes the plaintext file:

```bash
# Create a sample file
echo "Text to cipher" > test

# Encrypt it (produces test.gz.enc and removes plaintext 'test')
locker -ae test

# Inspect the base64-encoded ciphertext on disk
cat test.gz.enc
# Output:
# AymJnEsbned1YWSwgSlrDcgRM2D4Y4z/m/Eccu9U/Zub69e9rGP4yxw1XdeaSyALl093pHWSktv8LcqAwYoIRA==

# Decrypt straight to stdout (leaves test.gz.enc intact on disk)
locker -ad test.gz.enc
# Output:
# Text to cipher
```

You can also use `-p` (`--path`) for single-file operations:

```bash
locker -ae -p test
locker -ad -p test.gz.enc
```

---

### 2. Decrypting to Disk (`-s` / `--save`) vs. `stdout`

By default, `locker -ad` prints the decrypted plaintext to `stdout` without modifying the encrypted file. Pass `-s` (`--save`) when you want to write the restored file back to disk and remove the `.enc` archive:

```bash
# Stream to stdout (safe inspection; test.gz.enc remains encrypted on disk)
locker -ad test.gz.enc

# Save decrypted file back to disk as 'test' and delete 'test.gz.enc'
locker -ad -s test.gz.enc
```

---

### 3. Managing Encrypted `.env` Secrets

Store production environment variables in `.env.gz.enc` and inspect, copy, or rotate them safely:

```bash
# Encrypt a plaintext .env file -> produces .env.gz.enc and deletes .env
locker -ae .env

# View the full decrypted .env in stdout without writing to disk
locker -ad .env.gz.enc

# View only the last 6 lines of the decrypted .env
locker -ad .env.gz.enc | tail -n 6

# Copy decrypted secrets directly to your clipboard
locker -ad .env.gz.enc | copy

# Full edit cycle: decrypt to disk -> edit -> re-encrypt
locker -ad .env.gz.enc -s
nano .env
locker -ae .env
```

---

### 4. Batch Encryption & Decryption with Wildcards

Both `-ae` and `-ad` accept multiple files or shell globs in a single command:

```bash
# Encrypt every .json file inside accounts/ (replaces *.json with *.json.gz.enc)
locker -ae accounts/*.json

# Decrypt specific account files to stdout
locker -ad accounts/grafana.json.gz.enc
locker -ad accounts/banamex.json.gz.enc
locker -ad accounts/oracle_cloud2.json.gz.enc
locker -ad accounts/ibkr.json.gz.enc
locker -ad accounts/von_secure_boot.json.gz.enc

# Decrypt multiple files matching a prefix to stdout
locker -ad accounts/ch230120580*

# Decrypt and restore all encrypted files in accounts/ back to disk
locker -ad -s accounts/*.enc
```

---

### 5. Batch Processing via File Lists (`-l`)

When managing files across different directories, place their paths (one per line, relative to the list file) in a text file and pass `-l`:

```bash
# Encrypt every file listed in samples/paths_for_encryption
locker -ae -l samples/paths_for_encryption

# Decrypt and restore every file listed in samples/paths_for_decryption
locker -ad -s -l samples/paths_for_decryption
```

---

### 6. Manual PQC Key Generation & Key Wrapping

To generate a fresh post-quantum key hierarchy manually from scratch:

```bash
# 1. Create directories with restricted permissions for private keys
mkdir -p PQC_keys AES_keys && chmod 700 PQC_keys

# 2. Generate an ML-KEM-768 key pair (creates PQC_keys/locker.kem and PQC_keys/locker_kem.pub)
locker -kg PQC_keys/locker -ka ML-KEM-768

# 3. Generate a random 256-bit AES symmetric key
locker -ag AES_keys/aes_key_pqc

# 4. Wrap the AES key with the ML-KEM public key
#    (writes AES_keys/aes_key_pqc.enc and deletes the plaintext AES key)
locker -ke AES_keys/aes_key_pqc -kpub PQC_keys/locker_kem.pub
```

---

### 7. Overriding Key Paths & Choosing ML-KEM-1024

You can use `ML-KEM-1024` (NIST Security Level 5) instead of `ML-KEM-768` (Level 3), or override `.env` key paths per command:

```bash
# Generate a higher-security ML-KEM-1024 key pair
locker -kg PQC_keys/locker_1024 -ka ML-KEM-1024

# Wrap an AES key using an explicit public key path
locker -ke AES_keys/aes_key_1024 -kpub PQC_keys/locker_1024_kem.pub

# Encrypt and decrypt using explicit PQC private/wrapped key paths
locker -kd AES_keys/aes_key_1024.enc -kpem PQC_keys/locker_1024.kem -ae report.pdf
locker -kd AES_keys/aes_key_1024.enc -kpem PQC_keys/locker_1024.kem -ad -s report.pdf.gz.enc
```

---

### 8. Legacy RSA Backend Compatibility

If you still have older files wrapped with RSA-4096, force the `rsa` backend with `-b rsa` or pass the legacy `-rd` / `-rpem` flags:

```bash
# Generate a legacy 4096-bit RSA key pair
locker -rg RSA/lock

# Encrypt a plaintext AES key with RSA
locker -re AES_keys/aes_key1 -rpub RSA/lock_pem.pub

# Decrypt an archive using the legacy RSA backend and explicit keys
locker -b rsa -rd AES_keys/aes_key1.enc -rpem RSA/lock.pem -ad -p legacy_archive.tar.gz.enc

# Decrypt using RSA paths configured in .env (RSA_KEY_PATH / AES_KEY_PATH)
locker -b rsa -ad -p legacy_archive.tar.gz.enc
```

---

### 9. Verbose Mode (`-v`) for Auditing & Debugging

Add `-v` (`--verbose`) to see key-unwrapping confirmation, compression steps, output paths, and file deletion logs:

```bash
locker -v -ae secrets.json
# [!] Key unwrapping success (pqc)!
# [!] File compresses using gzip: /path/to/secrets.json.gz
# [!] File has been deleted successfully: /path/to/secrets.json
# [!] File has been deleted successfully: /path/to/secrets.json.gz

locker -v -ad -s secrets.json.gz.enc
# [!] Key unwrapping success (pqc)!
# [!] Decrypted and saved: /path/to/secrets.json.gz.enc -> /path/to/secrets.json
# [!] File has been deleted successfully: /path/to/secrets.json.gz.enc
```

---

## <a name="migrating-from-legacy-rsa-to-ml-kem"></a>Migrating from Legacy RSA to ML-KEM

If you have an existing RSA deployment, run `migrate_rsa_to_kem.py` to re-wrap your existing AES key under ML-KEM. Because the underlying AES symmetric key does not change, **none of your existing `.enc` files need to be re-encrypted**, and your legacy RSA keys remain untouched:

```bash
mkdir -p keys && chmod 700 keys
python migrate_rsa_to_kem.py --out keys/locker
```

What `migrate_rsa_to_kem.py` does:
1. Unwraps your existing AES key using `RSA_KEY_PATH` and `AES_KEY_PATH`.
2. Generates a new ML-KEM key pair (`keys/locker.kem` and `keys/locker_kem.pub`) or reuses an existing pair.
3. Wraps the AES key into `<AES_KEY_PATH>.pqc` atomically and verifies round-trip unwrapping.
4. Appends `LOCKER_BACKEND=pqc`, `PQC_PRIVATE_KEY_PATH`, `PQC_PUBLIC_KEY_PATH`, and `AES_PQC_KEY_PATH` to `.env` if not already present.

---

## <a name="runtime-secret-decryption-in-python"></a>Runtime Secret Decryption in Python

Python services can decrypt `.env.gz.enc` directly into memory at startup without creating plaintext `.env` files on disk:

```python
import os
from lockerpy.utils.secret_loader import load_secret, runtime_decrypt_secret

# Option 1: Decrypt .env.gz.enc and inject all KEY=VALUE pairs into os.environ
load_secret(".env.gz.enc")
api_key = os.environ["MY_API_KEY"]

# Option 2: Decrypt a secret file into a string in memory (defaults to 'pqc' backend)
plaintext_config = runtime_decrypt_secret("accounts/grafana.json.gz.enc", backend="pqc")
```

---

## <a name="cli-options-reference"></a>CLI Options Reference

```bash
locker [options]
```

### General & File Operations
| Flag | Long Flag | Description |
| :--- | :--- | :--- |
| `-p` | `--path <file>` | Path to a single file for encryption or decryption. |
| `-l` | `--list <file>` | Path to a text file containing a list of paths to encrypt or decrypt. |
| `-b` | `--backend {pqc,rsa}` | Key-transport backend (`pqc` or `rsa`; defaults to `LOCKER_BACKEND` in `.env`, else `pqc`). |
| `-ag` | `--aes_gen <path>` | Generate a new 256-bit base64-encoded AES symmetric key. |
| `-ae` | `--aes_encrypt [FILE ...]` | Compress (`gzip`) and encrypt one or more files, deleting plaintext sources. |
| `-ad` | `--aes_decrypt [FILE ...]` | Decrypt and decompress one or more `.enc` files. |
| `-s` | `--save` | Save decrypted output to disk and delete the `.enc` source (default prints to `stdout`). |
| `-v` | `--verbose` | Enable detailed status logging. |

### Post-Quantum (`ML-KEM` — Default)
| Flag | Long Flag | Description |
| :--- | :--- | :--- |
| `-kg` | `--kem_gen <basename>` | Generate an ML-KEM key pair (`<basename>.kem` and `<basename>_kem.pub`). |
| `-ka` | `--kem_alg {ML-KEM-768,ML-KEM-1024}` | ML-KEM parameter set used with `--kem_gen` (default: `ML-KEM-768`). |
| `-ke` | `--kem_encrypt <aes_key>` | Wrap a plaintext AES key with ML-KEM (`<aes_key>.enc`) and delete the plaintext key. |
| `-kpub` | `--kem_public <path>` | Path to ML-KEM public key (defaults to `PQC_PUBLIC_KEY_PATH`). |
| `-kd` | `--kem_decrypt [path]` | Unwrap an ML-KEM wrapped AES key (defaults to `AES_PQC_KEY_PATH`). |
| `-kpem` | `--kem_private [path]` | Path to ML-KEM private key (defaults to `PQC_PRIVATE_KEY_PATH`). |

### Legacy RSA
| Flag | Long Flag | Description |
| :--- | :--- | :--- |
| `-rg` | `--rsa_gen <basename>` | `[legacy]` Generate a 4096-bit RSA key pair (`<basename>.pem` and `<basename>_pem.pub`). |
| `-re` | `--rsa_encrypt <aes_key>` | `[legacy]` Encrypt a plaintext AES key with RSA and delete the plaintext key. |
| `-rpub` | `--rsa_public <path>` | `[legacy]` Path to RSA public key. |
| `-rd` | `--rsa_decrypt [path]` | `[legacy]` Decrypt an RSA-encrypted AES key (defaults to `AES_KEY_PATH`). |
| `-rpem` | `--rsa_private [path]` | `[legacy]` Path to RSA private key (defaults to `RSA_KEY_PATH`). |

---

## <a name="license"></a>License

This project is licensed under the MIT License. You are free to use, modify, and distribute the code according to the terms of the license.
