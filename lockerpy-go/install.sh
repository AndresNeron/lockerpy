#!/usr/bin/env bash
# Installer for the Go build of locker (replaces the Python/virtualenv/liboqs installer).
#
#   ./install.sh                      build from source (needs Go) and install
#   ./install.sh --cross              only build dist/locker_x86 and dist/locker_aarm_64
#   ./install.sh --binary FILE        install a prebuilt binary (no Go needed) <- cluster nodes
#
# Options:
#   --env FILE     .env to install as ~/.config/lockerpy/.env (default: ./.env or ../.env if found)
#   --no-env       do not touch the config
#   --prefix DIR   install directory (default /usr/local/bin)
#   -h, --help
set -euo pipefail

APP_NAME="${APP_NAME:-locker}"
PREFIX="${PREFIX:-/usr/local/bin}"
MODE="build"; BINARY=""; ENV_SRC=""; INSTALL_ENV=1

# Release binary names, one per architecture
ARCHITECTURE="$(uname -m)"
BIN_X86="locker_x86"            # linux/amd64  (uname -m: x86_64)
BIN_ARM64="locker_aarm_64"      # linux/arm64  (uname -m: aarch64 / arm64)

usage() { sed -n '2,13p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }
die()   { echo "[x] $*" >&2; exit 1; }
info()  { echo "==> $*"; }

while [ $# -gt 0 ]; do
  case "$1" in
    --cross)   MODE="cross" ;;
    --binary)  MODE="binary"; BINARY="${2:?--binary needs a file}"; shift ;;
    --env)     ENV_SRC="${2:?--env needs a file}"; shift ;;
    --no-env)  INSTALL_ENV=0 ;;
    --prefix)  PREFIX="${2:?--prefix needs a dir}"; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown argument: $1 (try --help)" ;;
  esac
  shift
done

# --- locate the Go module (works from the repo root or from lockerpy-go/) ---
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if   [ -f "$SCRIPT_DIR/go.mod" ];             then GO_DIR="$SCRIPT_DIR"
elif [ -f "$SCRIPT_DIR/lockerpy-go/go.mod" ]; then GO_DIR="$SCRIPT_DIR/lockerpy-go"
else GO_DIR=""; fi

# --- target user/home (same /etc/main_user convention as the Python installer) ---
if [ -e /etc/main_user ]; then
  TARGET_USER="$(cat /etc/main_user)"; CUSTOM_HOME="/home/$TARGET_USER"
else
  TARGET_USER="${SUDO_USER:-$(id -un)}"; CUSTOM_HOME="$(getent passwd "$TARGET_USER" | cut -d: -f6 || true)"
  CUSTOM_HOME="${CUSTOM_HOME:-$HOME}"
fi
CONFIG_DIR="${CONFIG_DIR:-$CUSTOM_HOME/.config/lockerpy}"

SUDO=""
if [ "$(id -u)" -ne 0 ] && { [ ! -w "$PREFIX" ] || [ "$MODE" = "binary-root" ]; }; then SUDO="sudo"; fi

# Go architecture and release binary name for THIS machine
goarch()     { case "$ARCHITECTURE" in x86_64|amd64) echo amd64;; aarch64|arm64) echo arm64;;
               *) die "unsupported architecture: $ARCHITECTURE";; esac; }
native_bin() { case "$ARCHITECTURE" in x86_64|amd64) echo "$BIN_X86";; aarch64|arm64) echo "$BIN_ARM64";;
               *) die "unsupported architecture: $ARCHITECTURE";; esac; }

build_one() {  # build_one GOOS GOARCH OUT
  local version; version="$(git -C "$GO_DIR" describe --tags --always --dirty 2>/dev/null || echo dev)"
  info "Building $1/$2 (version $version)"
  ( cd "$GO_DIR"
    [ -f go.sum ] || go mod tidy
    CGO_ENABLED=0 GOOS="$1" GOARCH="$2" go build -trimpath \
      -ldflags "-s -w -X main.version=$version" -o "$3" ./cmd/locker )
}

need_go() {
  [ -n "$GO_DIR" ] || die "Go module not found next to this script."
  command -v go >/dev/null || die "Go is not installed (need 1.25+). On machines without Go use: ./install.sh --binary <file>"
}

# --- produce / pick the binary ---
case "$MODE" in
  cross)
    need_go; mkdir -p "$GO_DIR/dist"
    build_one linux amd64 "$GO_DIR/dist/$BIN_X86"
    build_one linux arm64 "$GO_DIR/dist/$BIN_ARM64"
    ( cd "$GO_DIR/dist" && sha256sum "$BIN_X86" "$BIN_ARM64" > SHA256SUMS )
    info "Done. Copy the matching file to each node and run: ./install.sh --binary <$BIN_X86|$BIN_ARM64>"
    info "Checksums: $GO_DIR/dist/SHA256SUMS"
    exit 0 ;;
  binary)
    [ -f "$BINARY" ] || die "binary not found: $BINARY"
    SRC_BIN="$BINARY" ;;
  build)
    need_go; mkdir -p "$GO_DIR/dist"
    SRC_BIN="$GO_DIR/dist/$(native_bin)"
    build_one linux "$(goarch)" "$SRC_BIN" ;;
esac

# sanity check before replacing anything (runs the binary: catches wrong architecture)
"$SRC_BIN" -V >/dev/null 2>&1 || die "$SRC_BIN does not run on this machine (wrong architecture?)"

# --- install, keeping the old Python wrapper as a backup ---
TARGET="$PREFIX/$APP_NAME"
$SUDO mkdir -p "$PREFIX"
if [ -L "$TARGET" ] || { [ -f "$TARGET" ] && [ "$(head -c2 "$TARGET")" = "#!" ]; }; then
  if [ ! -e "$TARGET.python.bak" ]; then
    info "Backing up existing launcher -> $TARGET.python.bak"
    $SUDO mv "$TARGET" "$TARGET.python.bak"
  else
    $SUDO rm -f "$TARGET"
  fi
fi
info "Installing $TARGET"
$SUDO install -m 0755 "$SRC_BIN" "$TARGET"   # a real file: no repo, venv or liboqs needed at runtime

# --- config (.env) ---
if [ "$INSTALL_ENV" -eq 1 ]; then
  if [ -z "$ENV_SRC" ]; then
    for c in "${GO_DIR:+$GO_DIR/.env}" "${GO_DIR:+$GO_DIR/../.env}" "$SCRIPT_DIR/.env"; do
      [ -n "$c" ] && [ -f "$c" ] && { ENV_SRC="$c"; break; }
    done
  fi
  if [ -n "$ENV_SRC" ]; then
    if [ -e "$CONFIG_DIR/.env" ]; then
      info "Config already exists, not overwriting: $CONFIG_DIR/.env"
    else
      info "Installing config -> $CONFIG_DIR/.env"
      mkdir -p "$CONFIG_DIR"; install -m 0600 "$ENV_SRC" "$CONFIG_DIR/.env"
      [ "$(id -u)" -eq 0 ] && chown -R "$TARGET_USER" "$CONFIG_DIR" 2>/dev/null || true
    fi
    # relative paths no longer resolve against the repo root (the old wrapper did `cd` there)
    if grep -E '^[A-Z_]+_PATH=' "${CONFIG_DIR}/.env" 2>/dev/null | sed 's/[[:space:]]#.*//' \
         | awk -F= '{print $2}' | grep -vE '^["'"'"']?(/|~)' | grep -q .; then
      echo "[!] WARNING: $CONFIG_DIR/.env has relative *_PATH values; use absolute or ~/ paths." >&2
    fi
  else
    info "No .env found to install. Create $CONFIG_DIR/.env (see 'locker -h')."
  fi
fi

info "Installed: $("$TARGET" -V)"
echo "    config lookup: -e FILE > \$LOCKER_ENV_FILE > $CONFIG_DIR/.env > .env next to the binary"
echo "    verify with:   $APP_NAME -ad <file>.gz.enc -v"
echo "    note: running via sudo reads root's ~/.config, not yours."
