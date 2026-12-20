// Package aescbc implements the symmetric layer of lockerpy: AES-256-CBC with
// PKCS#7 padding, IV prepended, whole blob base64-encoded on disk.
// The format is byte-compatible with the original Python implementation.
package aescbc

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"
)

// GenerateKey returns a random 256-bit key.
func GenerateKey() ([]byte, error) {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	return k, nil
}

// DecodeKey parses the base64 key text that lockerpy stores/wraps.
func DecodeKey(keyB64 []byte) ([]byte, error) {
	key, err := base64.StdEncoding.DecodeString(stripSpace(string(keyB64)))
	if err != nil {
		return nil, errors.New("AES key is not valid base64")
	}
	switch len(key) {
	case 16, 24, 32:
		return key, nil
	}
	return nil, fmt.Errorf("invalid AES key length: %d bytes", len(key))
}

// Encrypt returns IV || ciphertext.
func Encrypt(key, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	iv := make([]byte, aes.BlockSize)
	if _, err := rand.Read(iv); err != nil {
		return nil, err
	}
	pad := aes.BlockSize - len(plaintext)%aes.BlockSize
	padded := append(append([]byte{}, plaintext...), bytes.Repeat([]byte{byte(pad)}, pad)...)
	out := make([]byte, aes.BlockSize+len(padded))
	copy(out, iv)
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(out[aes.BlockSize:], padded)
	return out, nil
}

// Decrypt reverses Encrypt. All failures return the same generic error so
// the caller does not become a padding oracle.
func Decrypt(key, data []byte) ([]byte, error) {
	errBad := errors.New("decryption failed (wrong key or corrupted data)")
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	if len(data) < 2*aes.BlockSize || len(data)%aes.BlockSize != 0 {
		return nil, errBad
	}
	iv, ct := data[:aes.BlockSize], data[aes.BlockSize:]
	pt := make([]byte, len(ct))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(pt, ct)

	pad := int(pt[len(pt)-1])
	if pad == 0 || pad > aes.BlockSize || pad > len(pt) {
		return nil, errBad
	}
	for _, b := range pt[len(pt)-pad:] {
		if int(b) != pad {
			return nil, errBad
		}
	}
	return pt[:len(pt)-pad], nil
}

// EncryptFile encrypts plaintext with the base64 key and writes
// base64(IV||CT) to outPath (mode 0600).
func EncryptFile(keyB64 []byte, plaintext []byte, outPath string) error {
	key, err := DecodeKey(keyB64)
	if err != nil {
		return err
	}
	blob, err := Encrypt(key, plaintext)
	if err != nil {
		return err
	}
	return os.WriteFile(outPath, []byte(base64.StdEncoding.EncodeToString(blob)), 0o600)
}

// DecryptFile reads a base64 encrypted file and returns the plaintext.
func DecryptFile(keyB64 []byte, path string) ([]byte, error) {
	key, err := DecodeKey(keyB64)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	blob, err := base64.StdEncoding.DecodeString(stripSpace(string(raw)))
	if err != nil {
		return nil, errors.New("encrypted file is not valid base64")
	}
	return Decrypt(key, blob)
}

func stripSpace(s string) string {
	return strings.Map(func(r rune) rune {
		switch r {
		case ' ', '\t', '\n', '\r':
			return -1
		}
		return r
	}, s)
}
