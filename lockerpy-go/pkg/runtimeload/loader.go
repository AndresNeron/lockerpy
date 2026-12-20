// Package runtimeload decrypts an encrypted, gzipped .env-style secret file
// straight into memory (never touching disk) and exports it to os.Environ.
//
//	import "lockerpy/pkg/runtimeload"
//	if err := runtimeload.Load(".env.gz.enc", ""); err != nil { ... }
package runtimeload

import (
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"lockerpy/pkg/aescbc"
	"lockerpy/pkg/envfile"
	"lockerpy/pkg/keywrap"
)

const DefaultFile = ".env.gz.enc"

// Decrypt returns the plaintext of encFile. backend is "pqc", "rsa" or ""
// (then LOCKER_BACKEND, then "pqc").
func Decrypt(encFile, backend string) (string, error) {
	if encFile == "" {
		encFile = DefaultFile
	}
	resolved, err := filepath.Abs(keywrap.ExpandUser(encFile))
	if err != nil {
		return "", err
	}
	if _, err := os.Stat(resolved); err != nil {
		return "", fmt.Errorf("encrypted secret file not found: %s", resolved)
	}
	backend, err = keywrap.GetBackend(backend)
	if err != nil {
		return "", err
	}
	priv, wrapped, err := keywrap.ResolvePaths(backend, "", "")
	if err != nil {
		return "", fmt.Errorf("error (%s backend): %w", backend, err)
	}
	for _, p := range []string{priv, wrapped} {
		if _, err := os.Stat(p); err != nil {
			return "", fmt.Errorf("invalid key paths for runtime decryption (%s backend)", backend)
		}
	}
	key, err := keywrap.UnwrapSymmetricKey(backend, priv, wrapped)
	if err != nil {
		return "", err
	}
	raw, err := aescbc.DecryptFile(key, resolved)
	if err != nil {
		return "", fmt.Errorf("failed to decrypt %s: %w", resolved, err)
	}
	zr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return "", errors.New("decrypted payload is not gzip data")
	}
	defer zr.Close()
	plain, err := io.ReadAll(zr)
	if err != nil {
		return "", errors.New("could not decompress decrypted payload")
	}
	return string(plain), nil
}

// Load decrypts encFile and sets each KEY=VALUE in the process environment
// (overriding existing values, as the Python loader did).
func Load(encFile, backend string) error {
	text, err := Decrypt(encFile, backend)
	if err != nil {
		return err
	}
	for _, kv := range envfile.Parse(text) {
		if err := os.Setenv(kv[0], kv[1]); err != nil {
			return err
		}
	}
	return nil
}
