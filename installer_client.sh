#!/usr/bin/env bash
# First-time key setup for a new node. Defaults to post-quantum (ML-KEM / Kyber).
# Safe to re-run: valid matching keypairs are preserved; orphaned/half-generated keys are repaired.
#
#   curl -fsSL https://airflow.it.com/installer_client.sh | bash
#   KEM_ALG=ML-KEM-1024 KEYS_ROOT=/srv/locker bash installer_client.sh
set -euo pipefail

# Everything lives in main(), called on the LAST line: if the download is cut
# short, bash hits a syntax error and runs nothing (instead of half a script).
main() {
    # --- CONFIGURATION (each can be overridden from the environment) ---
    BASE_URL="${BASE_URL:-https://airflow.it.com/lockerpy}"
    KEM_ALG="${KEM_ALG:-ML-KEM-768}"                 # or ML-KEM-1024
    INSTALL_DIR="${INSTALL_DIR:-/usr/local/bin}"
    # Config the binary reads. Lookup order of locker: -e FILE > $LOCKER_ENV_FILE >
    # ~/.config/lockerpy/.env > .env next to the binary.
    ENV_FILE="${ENV_FILE:-${XDG_CONFIG_HOME:-$HOME/.config}/lockerpy/.env}"
    # -------------------------------------------------------------------

    die() { echo "[x] $*" >&2; exit 1; }
    umask 077

    # Determine if the architecture is x86 or aarch64
    ARCHITECTURE="$(uname -m)"
    case "$ARCHITECTURE" in
        x86_64)        F=locker_x86 ;;
        aarch64|arm64) F=locker_aarm_64 ;;
        *) die "unsupported architecture: $ARCHITECTURE" ;;
    esac

    # Where keys live: $HOME by default, however the script is run (piped or as a
    # file), so the private key never lands in a download/temp directory.
    # Override with KEYS_ROOT.
    PARENT_PATH="${KEYS_ROOT:-$HOME}"
    mkdir -p "$PARENT_PATH"
    cd "$PARENT_PATH"

    SUDO=""
    if [ "$(id -u)" -ne 0 ]; then
        command -v sudo >/dev/null 2>&1 || die "not root and 'sudo' is not available"
        SUDO="sudo"
    fi

    TMP_DIR="$(mktemp -d)"
    trap 'rm -rf "$TMP_DIR"' EXIT

    # ---------------------------------------------------------------- binary
    # Download + verify into a temp dir FIRST; the installed binary is only
    # replaced once everything checked out (a failed download never leaves a
    # node without a working locker).
    echo "==> Downloading $F ($ARCHITECTURE) from $BASE_URL ..."
    curl -fsSL -o "$TMP_DIR/$F"       "$BASE_URL/$F"       || die "download failed: $BASE_URL/$F"
    curl -fsSL -o "$TMP_DIR/SHA256SUMS" "$BASE_URL/SHA256SUMS" || die "download failed: $BASE_URL/SHA256SUMS"

    echo "==> Verifying checksum..."
    ( cd "$TMP_DIR" && grep -E "[[:space:]*]${F}\$" SHA256SUMS | sha256sum -c - ) \
        || die "checksum verification FAILED for $F - nothing was installed"

    chmod +x "$TMP_DIR/$F"
    "$TMP_DIR/$F" -V 2>/dev/null | grep -q '^locker ' \
        || die "$F does not run on this machine - nothing was installed"

    LOCKER_BIN="$INSTALL_DIR/locker"
    echo "==> Installing $LOCKER_BIN ..."
    $SUDO mkdir -p "$INSTALL_DIR"
    $SUDO rm -f "$LOCKER_BIN"                          # also replaces an old wrapper/symlink
    $SUDO install -m 0755 "$TMP_DIR/$F" "$LOCKER_BIN"
    echo "    $("$LOCKER_BIN" -V)"

    # ------------------------------------------------------------------ keys
    AES_DIR="$PARENT_PATH/AES_keys"
    PQC_DIR="$PARENT_PATH/PQC_keys"

    PQC_BASE="$PQC_DIR/locker"                 # -> locker.kem, locker_kem.pub
    PQC_PRIVATE="$PQC_BASE.kem"
    PQC_PUBLIC="${PQC_BASE}_kem.pub"

    AES_PLAIN="$AES_DIR/aes_key_pqc"           # temporary plaintext, deleted after wrapping
    AES_WRAPPED="$AES_PLAIN.enc"               # AES key wrapped with ML-KEM

    # Run locker with a clean, predictable environment: only $ENV_FILE counts
    # (real environment variables win over the file, so stale exports must not leak in).
    L() {
        env -u LOCKER_BACKEND -u PQC_PRIVATE_KEY_PATH -u PQC_PUBLIC_KEY_PATH \
            -u AES_PQC_KEY_PATH -u RSA_KEY_PATH -u AES_KEY_PATH -u ORIGINAL_PWD \
            LOCKER_ENV_FILE="$ENV_FILE" "$LOCKER_BIN" "$@"
    }

    # Create directories where keys will live
    mkdir -p "$AES_DIR" "$PQC_DIR" "$(dirname "$ENV_FILE")"
    chmod 700 "$PQC_DIR" "$AES_DIR"

    # Create ML-KEM key pair (only skip if BOTH private and public keys exist)
    if [ -f "$PQC_PRIVATE" ] && [ -f "$PQC_PUBLIC" ]; then
        echo "==> ML-KEM keys already exist, skipping generation."
    else
        if [ -f "$PQC_PRIVATE" ] || [ -f "$PQC_PUBLIC" ]; then
            echo "==> Incomplete ML-KEM key pair detected, cleaning up orphaned files..."
            rm -f "$PQC_PRIVATE" "$PQC_PUBLIC" "$AES_WRAPPED"
        fi
        echo "==> Generating $KEM_ALG key pair..."
        L -kg "$PQC_BASE" -ka "$KEM_ALG"
    fi

    # Create AES key and wrap it with the ML-KEM public key
    if [ -f "$AES_WRAPPED" ]; then
        echo "==> Wrapped AES key already exists, skipping."
    else
        echo "==> Generating AES key..."
        rm -f "$AES_PLAIN"
        L -ag "$AES_PLAIN"

        echo "==> Wrapping AES key with ML-KEM public key..."
        # Writes $AES_WRAPPED and deletes the plaintext key
        L -ke "$AES_PLAIN" -kpub "$PQC_PUBLIC"
    fi

    # ---------------------------------------------------------------- config
    # Older versions of this installer wrote $PARENT_PATH/.env, which the Go
    # binary never reads. Move it to the right place once.
    LEGACY_ENV="$PARENT_PATH/.env"
    if [ ! -f "$ENV_FILE" ] && [ -f "$LEGACY_ENV" ] && grep -q '^PQC_PRIVATE_KEY_PATH=' "$LEGACY_ENV"; then
        echo "==> Moving legacy config $LEGACY_ENV -> $ENV_FILE"
        mv "$LEGACY_ENV" "$ENV_FILE"
    fi

    touch "$ENV_FILE"
    chmod 600 "$ENV_FILE"
    set_env_var() {   # adds the variable if missing; never clobbers an existing value
        local current
        if grep -q "^$1=" "$ENV_FILE"; then
            current="$(grep -m1 "^$1=" "$ENV_FILE" | cut -d= -f2- | sed 's/[[:space:]]#.*//; s/[[:space:]]*$//')"
            if [ "$current" = "$2" ]; then
                echo "    $1 already set, keeping it."
            else
                echo "[!] $1 already points to a different value, keeping it:"
                echo "      in $ENV_FILE: $current"
                echo "      just created: $2"
            fi
        else
            echo "$1=$2" >> "$ENV_FILE"
        fi
    }
    echo "==> Updating $ENV_FILE ..."
    set_env_var LOCKER_BACKEND        "pqc"
    set_env_var PQC_PRIVATE_KEY_PATH  "$PQC_PRIVATE"
    set_env_var PQC_PUBLIC_KEY_PATH   "$PQC_PUBLIC"
    set_env_var AES_PQC_KEY_PATH      "$AES_WRAPPED"

    # ------------------------------------------------------------- self-test
    echo "==> Running self-test..."
    echo "locker-selftest-$(date +%s)" > "$TMP_DIR/selftest.txt"
    EXPECTED="$(cat "$TMP_DIR/selftest.txt")"

    RESULT=""
    if L -ae -p "$TMP_DIR/selftest.txt" >/dev/null 2>&1 && [ -f "$TMP_DIR/selftest.txt.gz.enc" ]; then
        RESULT="$(L -ad "$TMP_DIR/selftest.txt.gz.enc" 2>/dev/null || true)"
    fi

    if [ "$RESULT" = "$EXPECTED" ]; then
        echo "[+] Self-test OK."
    else
        echo "[x] Self-test FAILED. Check $ENV_FILE and the key files before using locker." >&2
        echo "    locker's own diagnosis:" >&2
        echo "locker-selftest-retry" > "$TMP_DIR/retry.txt"
        NO_COLOR=1 L -v -ae -p "$TMP_DIR/retry.txt" 2>&1 | sed 's/^/      /' >&2 || true
        exit 1
    fi

    echo
    echo "==> Done. Config: $ENV_FILE"
    echo "==> Back up this file securely (losing it means losing your data):"
    echo "    $PQC_PRIVATE"
}

main "$@"
