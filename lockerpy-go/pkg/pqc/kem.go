// Package pqc implements post-quantum key wrapping with ML-KEM (FIPS 203).
//
// ML-KEM is a KEM: encapsulation yields a random shared secret plus a
// ciphertext. The shared secret is expanded with HKDF-SHA256 into a key-
// encryption key, which wraps the payload with AES-256-GCM.
//
// All file formats are byte-compatible with the Python/liboqs version:
//
//	key file  = "LKPQ" | version(1) | alg_id(1) | kind(1) | body
//	wrap blob = base64( header(kind=3) | kem_ct | nonce(12) | AES-GCM(ct||tag) )
//
// Secret keys use the FIPS 203 expanded decapsulation-key encoding (2400 B
// for ML-KEM-768, 3168 B for ML-KEM-1024), identical to liboqs.
package pqc

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/cloudflare/circl/kem"
	"github.com/cloudflare/circl/kem/mlkem/mlkem1024"
	"github.com/cloudflare/circl/kem/mlkem/mlkem768"
)

var magic = []byte("LKPQ")

const (
	version   = 1
	headerLen = 7 // magic(4) + version(1) + alg_id(1) + kind(1)
	nonceLen  = 12
	tagLen    = 16

	KindPublic = 1
	KindSecret = 2
	KindWrap   = 3

	DefaultAlg = "ML-KEM-768"
)

var hkdfInfo = []byte("lockerpy/keywrap/v1")

var algNames = map[byte]string{1: "ML-KEM-768", 2: "ML-KEM-1024"}

// AlgNames lists the supported parameter sets.
func AlgNames() []string { return []string{"ML-KEM-768", "ML-KEM-1024"} }

func algID(name string) (byte, error) {
	for id, n := range algNames {
		if n == name {
			return id, nil
		}
	}
	return 0, fmt.Errorf("unsupported algorithm: %s (choose from %v)", name, AlgNames())
}

func scheme(id byte) (kem.Scheme, error) {
	switch id {
	case 1:
		return mlkem768.Scheme(), nil
	case 2:
		return mlkem1024.Scheme(), nil
	}
	return nil, fmt.Errorf("unknown PQC algorithm id: %d", id)
}

func header(id, kind byte) []byte {
	return append(append([]byte{}, magic...), version, id, kind)
}

func pack(id, kind byte, body []byte) []byte { return append(header(id, kind), body...) }

func unpack(data []byte, expectedKind byte) (id byte, body []byte, err error) {
	if len(data) < headerLen || string(data[:4]) != string(magic) {
		return 0, nil, errors.New("not a lockerpy PQC file (bad magic)")
	}
	if data[4] != version {
		return 0, nil, fmt.Errorf("unsupported lockerpy PQC format version: %d", data[4])
	}
	if data[6] != expectedKind {
		return 0, nil, errors.New("wrong PQC file type (public key / secret key / wrapped key mixed up)")
	}
	if _, ok := algNames[data[5]]; !ok {
		return 0, nil, fmt.Errorf("unknown PQC algorithm id: %d", data[5])
	}
	return data[5], data[headerLen:], nil
}

// kek = HKDF-SHA256(secret, salt=nil, info=HKDFInfo||alg_id, L=32).
// With L equal to the hash size, expand is a single HMAC block.
func kek(shared []byte, id byte) []byte {
	prk := hmac.New(sha256.New, make([]byte, sha256.Size))
	prk.Write(shared)
	exp := hmac.New(sha256.New, prk.Sum(nil))
	exp.Write(hkdfInfo)
	exp.Write([]byte{id, 0x01})
	return exp.Sum(nil)
}

func gcm(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b) // 12-byte nonce, 16-byte tag
}

func writeNew(path string, data []byte, mode os.FileMode) error {
	// O_EXCL: never silently overwrite an existing key.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// GenerateKeys writes <base>.kem (0600) and <base>_kem.pub (0644).
func GenerateKeys(base, algName string) (privPath, pubPath string, err error) {
	id, err := algID(algName)
	if err != nil {
		return "", "", err
	}
	sc, _ := scheme(id)
	pk, sk, err := sc.GenerateKeyPair()
	if err != nil {
		return "", "", err
	}
	pkb, err := pk.MarshalBinary()
	if err != nil {
		return "", "", err
	}
	skb, err := sk.MarshalBinary()
	if err != nil {
		return "", "", err
	}
	privPath, pubPath = base+".kem", base+"_kem.pub"
	if err := writeNew(privPath, pack(id, KindSecret, skb), 0o600); err != nil {
		return "", "", err
	}
	if err := writeNew(pubPath, pack(id, KindPublic, pkb), 0o644); err != nil {
		return "", "", err
	}
	return privPath, pubPath, nil
}

// Wrap encrypts plaintext to an ML-KEM public key blob. Returns base64 bytes.
func Wrap(publicKeyBlob, plaintext []byte) ([]byte, error) {
	id, pkBytes, err := unpack(publicKeyBlob, KindPublic)
	if err != nil {
		return nil, err
	}
	sc, err := scheme(id)
	if err != nil {
		return nil, err
	}
	pk, err := sc.UnmarshalBinaryPublicKey(pkBytes)
	if err != nil {
		return nil, fmt.Errorf("invalid public key: %w", err)
	}
	ct, shared, err := sc.Encapsulate(pk)
	if err != nil {
		return nil, err
	}
	aead, err := gcm(kek(shared, id))
	if err != nil {
		return nil, err
	}
	hdr := header(id, KindWrap)
	nonce := make([]byte, nonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	aad := append(append([]byte{}, hdr...), ct...)
	sealed := aead.Seal(nil, nonce, plaintext, aad)

	blob := make([]byte, 0, len(hdr)+len(ct)+nonceLen+len(sealed))
	blob = append(append(append(append(blob, hdr...), ct...), nonce...), sealed...)
	out := make([]byte, base64.StdEncoding.EncodedLen(len(blob)))
	base64.StdEncoding.Encode(out, blob)
	return out, nil
}

// Unwrap reverses Wrap and returns the plaintext.
func Unwrap(secretKeyBlob, wrappedB64 []byte) ([]byte, error) {
	secID, skBytes, err := unpack(secretKeyBlob, KindSecret)
	if err != nil {
		return nil, err
	}
	blob, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(wrappedB64)))
	if err != nil {
		return nil, errors.New("wrapped key is not valid base64")
	}
	id, body, err := unpack(blob, KindWrap)
	if err != nil {
		return nil, err
	}
	if id != secID {
		return nil, errors.New("secret key algorithm does not match the wrapped key algorithm")
	}
	sc, err := scheme(id)
	if err != nil {
		return nil, err
	}
	ctLen := sc.CiphertextSize()
	if len(body) < ctLen+nonceLen+tagLen {
		return nil, errors.New("wrapped key is truncated")
	}
	ct := body[:ctLen]
	nonce := body[ctLen : ctLen+nonceLen]
	sealed := body[ctLen+nonceLen:]

	sk, err := sc.UnmarshalBinaryPrivateKey(skBytes)
	if err != nil {
		return nil, fmt.Errorf("invalid secret key: %w", err)
	}
	shared, err := sc.Decapsulate(sk, ct)
	if err != nil {
		return nil, err
	}
	aead, err := gcm(kek(shared, id))
	if err != nil {
		return nil, err
	}
	aad := append(header(id, KindWrap), ct...)
	pt, err := aead.Open(nil, nonce, sealed, aad)
	if err != nil {
		return nil, errors.New("unwrap failed (wrong secret key or corrupted data)")
	}
	return pt, nil
}

// LoadKeyFile reads a key or wrapped-key file verbatim.
func LoadKeyFile(path string) ([]byte, error) { return os.ReadFile(path) }

// WrapFile wraps the contents of plainPath with the public key at pubPath
// and writes the base64 blob to encPath.
func WrapFile(pubPath, plainPath, encPath string) error {
	plain, err := os.ReadFile(plainPath)
	if err != nil {
		return err
	}
	pub, err := LoadKeyFile(pubPath)
	if err != nil {
		return err
	}
	blob, err := Wrap(pub, plain)
	if err != nil {
		return err
	}
	return os.WriteFile(encPath, blob, 0o600)
}
