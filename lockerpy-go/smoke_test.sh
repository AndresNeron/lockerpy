#!/usr/bin/env bash
# Smoke test for the Go locker. Runs entirely in a throwaway temp dir; it never
# touches your real keys or .env.
#
#   cd lockerpy-go && make build && ./smoke_test.sh            # uses ./locker
#   LOCKER_BIN=~/.local/bin/locker-go ./smoke_test.sh          # custom binary
set -u
LOCKER_BIN="$(realpath "${LOCKER_BIN:-./locker}")"
[ -x "$LOCKER_BIN" ] || { echo "binary not found: $LOCKER_BIN (run: make build)"; exit 1; }

T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
cd "$T" && mkdir keys data
export NO_COLOR=1 LOCKER_ENV_FILE="$T/.env"
L() { "$LOCKER_BIN" "$@"; }

pass=0; fail=0
ok()  { echo "  PASS  $1"; pass=$((pass+1)); }
bad() { echo "  FAIL  $1"; fail=$((fail+1)); }
check() { local name="$1"; shift; if "$@" >/dev/null 2>&1; then ok "$name"; else bad "$name"; fi; }
check_fails() { local name="$1"; shift; if "$@" >/dev/null 2>&1; then bad "$name (should have failed)"; else ok "$name"; fi; }

cat > .env <<ENV
LOCKER_BACKEND=pqc
PQC_PRIVATE_KEY_PATH=$T/keys/me.kem
PQC_PUBLIC_KEY_PATH=$T/keys/me_kem.pub
AES_PQC_KEY_PATH=$T/keys/aes.key.enc
RSA_KEY_PATH=$T/keys/old.pem
AES_KEY_PATH=$T/keys/aes_rsa.key.enc
ENV

echo "== 1. Key setup (ML-KEM-768)"
check "generate ML-KEM key pair"        L -kg keys/me
check "generate AES key"                L -ag keys/aes.key
check "wrap AES key with ML-KEM"        L -ke keys/aes.key
[ ! -e keys/aes.key ]   && ok "plain AES key deleted after wrapping" || bad "plain AES key still on disk"
[ -e keys/aes.key.enc ] && ok "wrapped key written"                  || bad "wrapped key missing"
check_fails "refuses to overwrite existing keys" L -kg keys/me

echo "== 2. Encrypt / decrypt"
printf '{"user":"alice","token":"abc123","password":"s3cr3t-last"}\n' > data/a.json
printf 'plain text file\nline 2\n' > data/b.txt
cp data/a.json a.orig; cp data/b.txt b.orig
check "encrypt two files"               L -ae data/a.json data/b.txt
[ ! -e data/a.json ] && [ -e data/a.json.gz.enc ] && ok "originals replaced by .gz.enc" || bad "unexpected files after encrypt"
L -ad data/a.json.gz.enc 2>/dev/null | cmp -s - a.orig && ok "decrypt to stdout matches original" || bad "stdout decrypt differs"
L -ad data/b.txt.gz.enc -p data/b.txt.gz.enc 2>/dev/null | cmp -s - b.orig && ok "decrypt with -p matches original" || bad "-p decrypt differs"

echo "== 3. -s (save) and -l (list)"
printf 'a.json.gz.enc\nb.txt.gz.enc\n' > data/list.txt
L -l data/list.txt -ad 2>/dev/null | grep -q 'plain text file' && ok "decrypt via list file" || bad "list decrypt"
check "decrypt + save to disk"          L -ad data/a.json.gz.enc -s
cmp -s data/a.json a.orig && ok "saved file matches original" || bad "saved file differs"
[ ! -e data/a.json.gz.enc ] && ok "encrypted file removed after -s" || bad "encrypted file kept after -s"

echo "== 4. Wrong key / tampering"
L -kg keys/other >/dev/null
check_fails "wrong private key is rejected" L -ad data/b.txt.gz.enc -kpem keys/other.kem
cp data/b.txt.gz.enc tampered.enc
python3 - <<'PY' 2>/dev/null || true
import base64
d=bytearray(base64.b64decode(open("tampered.enc").read())); d[20]^=0xFF
open("tampered.enc","w").write(base64.b64encode(bytes(d)).decode())
PY
L -ad tampered.enc 2>/dev/null | cmp -s - b.orig && bad "tampered file decrypted identically" || ok "tampered file does not yield original (note: CBC has no integrity check)"

echo "== 5. ML-KEM-1024"
check "generate 1024 key pair"          L -kg keys/big -ka ML-KEM-1024
L -ag keys/aes1024.key >/dev/null
check "wrap with 1024 public key"       L -ke keys/aes1024.key -kpub keys/big_kem.pub
echo "hello" > data/c.txt
check "encrypt with 1024 setup"         env PQC_PRIVATE_KEY_PATH="$T/keys/big.kem" AES_PQC_KEY_PATH="$T/keys/aes1024.key.enc" "$LOCKER_BIN" -ae data/c.txt
[ "$(env PQC_PRIVATE_KEY_PATH="$T/keys/big.kem" AES_PQC_KEY_PATH="$T/keys/aes1024.key.enc" "$LOCKER_BIN" -ad data/c.txt.gz.enc 2>/dev/null)" = "hello" ] && ok "decrypt with 1024 setup" || bad "1024 decrypt"

echo "== 6. Clipboard (-c)"
printf '{"first":"x","last":"copy-me"}' > data/v.json
L -ae data/v.json >/dev/null 2>&1
if command -v xclip >/dev/null || command -v wl-copy >/dev/null || command -v pbcopy >/dev/null; then
  check "copy last JSON value"          L -ad data/v.json.gz.enc -c
else
  echo "  SKIP  no xclip / wl-copy / pbcopy installed"
fi
check_fails "-c rejects multiple files" L -ad data/v.json.gz.enc data/b.txt.gz.enc -c

echo "== 7. Legacy RSA backend"
check "generate RSA-4096 pair (slow)"   L -rg keys/old
L -ag keys/aes_rsa.key >/dev/null
check "wrap AES key with RSA"           L -re keys/aes_rsa.key -rpub keys/old_pem.pub
echo "rsa data" > data/r.txt
check "encrypt with -b rsa"             L -ae data/r.txt -b rsa
[ "$(L -ad data/r.txt.gz.enc -rd -rpem 2>/dev/null)" = "rsa data" ] && ok "decrypt with legacy flags (backend auto-selected)" || bad "rsa decrypt"

echo "== 8. CLI behaviour"
check "version flag"                    L -V
check "help flag"                       L -h
check_fails "unknown flag exits non-zero" L --bogus
check_fails "missing file exits non-zero" L -ad does-not-exist.enc

echo
echo "Result: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
