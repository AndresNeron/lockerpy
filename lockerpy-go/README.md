# locker (Go)

Go port of lockerpy: AES-256 file encryption with the AES key protected by
post-quantum **ML-KEM (FIPS 203)** + HKDF-SHA256 + AES-256-GCM. Legacy RSA-OAEP
is kept for old data. One static binary, no Python, no liboqs.

    make install        # builds and copies to ~/.local/bin/locker
    locker -h

## Configuration

Same variables as before, in a `.env` file or the environment:

    LOCKER_BACKEND=pqc
    PQC_PRIVATE_KEY_PATH=~/keys/me.kem
    PQC_PUBLIC_KEY_PATH=~/keys/me_kem.pub
    AES_PQC_KEY_PATH=~/keys/aes.key.enc
    RSA_KEY_PATH=...        # legacy
    AES_KEY_PATH=...        # legacy

`.env` lookup (first found wins, real environment variables always win):
`-e FILE`, `$LOCKER_ENV_FILE`, `~/.config/lockerpy/.env`, `.env` next to the binary.
A `.env` in the current directory is deliberately NOT auto-loaded.

## Compatibility

Key files (`.kem`, `_kem.pub`), wrapped keys (`*.enc`) and encrypted data
(`*.gz.enc`) are byte-compatible with the Python version in both directions,
for ML-KEM-768 and ML-KEM-1024. Existing data and keys work unchanged.

## Library use (replacement for runtime_loader.py)

    import "lockerpy/pkg/runtimeload"
    err := runtimeload.Load(".env.gz.enc", "") // decrypts in memory -> os.Environ
