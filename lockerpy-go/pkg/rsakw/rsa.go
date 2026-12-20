// Package rsakw is the legacy RSA-OAEP(SHA-256) key-transport backend, kept
// so old data can still be decrypted and migrated to ML-KEM.
package rsakw

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"
)

// GenerateKeys writes <base>.pem (PKCS#1, 0600) and <base>_pem.pub (SPKI, 0644).
func GenerateKeys(base string) (privPath, pubPath string, err error) {
	key, err := rsa.GenerateKey(rand.Reader, 4096)
	if err != nil {
		return "", "", err
	}
	priv := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return "", "", err
	}
	pub := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})

	privPath, pubPath = base+".pem", base+"_pem.pub"
	if err := writeNew(privPath, priv, 0o600); err != nil {
		return "", "", err
	}
	if err := writeNew(pubPath, pub, 0o644); err != nil {
		return "", "", err
	}
	return privPath, pubPath, nil
}

func writeNew(path string, data []byte, mode os.FileMode) error {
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

// LoadPublicKey parses a PEM public key (SPKI or PKCS#1).
func LoadPublicKey(pemBytes []byte) (*rsa.PublicKey, error) {
	blk, _ := pem.Decode(pemBytes)
	if blk == nil {
		return nil, errors.New("no PEM data found in public key file")
	}
	if k, err := x509.ParsePKIXPublicKey(blk.Bytes); err == nil {
		if rk, ok := k.(*rsa.PublicKey); ok {
			return rk, nil
		}
		return nil, errors.New("public key is not RSA")
	}
	return x509.ParsePKCS1PublicKey(blk.Bytes)
}

// LoadPrivateKey parses an unencrypted PEM private key (PKCS#1 or PKCS#8).
func LoadPrivateKey(pemBytes []byte) (*rsa.PrivateKey, error) {
	blk, _ := pem.Decode(pemBytes)
	if blk == nil {
		return nil, errors.New("no PEM data found in private key file")
	}
	if k, err := x509.ParsePKCS1PrivateKey(blk.Bytes); err == nil {
		return k, nil
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, errors.New("could not parse private key (encrypted keys are not supported)")
	}
	rk, ok := k.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("private key is not RSA")
	}
	return rk, nil
}

// EncryptFile encrypts plainPath with OAEP-SHA256 and writes base64 to encPath.
func EncryptFile(pub *rsa.PublicKey, plainPath, encPath string) error {
	data, err := os.ReadFile(plainPath)
	if err != nil {
		return err
	}
	max := pub.Size() - 2*sha256.Size - 2
	if len(data) > max {
		return fmt.Errorf("data size %d exceeds maximum RSA payload %d", len(data), max)
	}
	ct, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, data, nil)
	if err != nil {
		return err
	}
	return os.WriteFile(encPath, []byte(base64.StdEncoding.EncodeToString(ct)), 0o600)
}

// Decrypt reverses EncryptFile given the base64 file contents.
func Decrypt(priv *rsa.PrivateKey, b64 []byte) ([]byte, error) {
	ct, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b64)))
	if err != nil {
		return nil, errors.New("encrypted key is not valid base64")
	}
	pt, err := rsa.DecryptOAEP(sha256.New(), nil, priv, ct, nil)
	if err != nil {
		return nil, errors.New("RSA decryption failed")
	}
	return pt, nil
}
