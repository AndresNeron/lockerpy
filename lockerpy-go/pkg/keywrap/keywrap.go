// Package keywrap selects the key-transport backend (the step that protects
// the AES key): "pqc" = ML-KEM (default), "rsa" = legacy RSA-OAEP.
//
// Environment variables:
//
//	LOCKER_BACKEND        pqc | rsa           (default: pqc)
//	PQC_PRIVATE_KEY_PATH  ML-KEM private key  (<name>.kem)
//	PQC_PUBLIC_KEY_PATH   ML-KEM public key   (<name>_kem.pub)
//	AES_PQC_KEY_PATH      AES key wrapped with ML-KEM
//	RSA_KEY_PATH          legacy RSA key
//	AES_KEY_PATH          AES key wrapped with RSA
package keywrap

import (
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strings"

	"lockerpy/pkg/pqc"
	"lockerpy/pkg/rsakw"
)

var Backends = []string{"pqc", "rsa"}

var envNames = map[string][2]string{ // {private, wrapped AES key}
	"pqc": {"PQC_PRIVATE_KEY_PATH", "AES_PQC_KEY_PATH"},
	"rsa": {"RSA_KEY_PATH", "AES_KEY_PATH"},
}

// GetBackend resolves: explicit value, then LOCKER_BACKEND, then "pqc".
func GetBackend(cli string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(firstNonEmpty(cli, os.Getenv("LOCKER_BACKEND"), "pqc")))
	for _, b := range Backends {
		if v == b {
			return v, nil
		}
	}
	return "", fmt.Errorf("unknown backend '%s'. Use one of %v", v, Backends)
}

// ResolvePaths returns (privateKeyPath, wrappedAESKeyPath), ~-expanded.
func ResolvePaths(backend, privOverride, encOverride string) (string, string, error) {
	names, ok := envNames[backend]
	if !ok {
		return "", "", fmt.Errorf("unknown backend: %s", backend)
	}
	priv := privOverride
	if priv == "" {
		if priv = os.Getenv(names[0]); priv == "" {
			return "", "", fmt.Errorf("%s not found in environment", names[0])
		}
	}
	enc := encOverride
	if enc == "" {
		if enc = os.Getenv(names[1]); enc == "" {
			return "", "", fmt.Errorf("%s not found in environment", names[1])
		}
	}
	return ExpandUser(priv), ExpandUser(enc), nil
}

// UnwrapSymmetricKey recovers the base64 AES key text with the chosen backend.
func UnwrapSymmetricKey(backend, privPath, encPath string) ([]byte, error) {
	switch backend {
	case "pqc":
		sk, err := pqc.LoadKeyFile(privPath)
		if err != nil {
			return nil, err
		}
		wrapped, err := pqc.LoadKeyFile(encPath)
		if err != nil {
			return nil, err
		}
		return pqc.Unwrap(sk, wrapped)
	case "rsa":
		pemBytes, err := os.ReadFile(privPath)
		if err != nil {
			return nil, err
		}
		priv, err := rsakw.LoadPrivateKey(pemBytes)
		if err != nil {
			return nil, err
		}
		wrapped, err := os.ReadFile(encPath)
		if err != nil {
			return nil, err
		}
		return rsakw.Decrypt(priv, wrapped)
	}
	return nil, fmt.Errorf("unknown backend: %s", backend)
}

// ExpandUser expands a leading "~" or "~/" like Python's os.path.expanduser.
func ExpandUser(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			if u, uerr := user.Current(); uerr == nil {
				home = u.HomeDir
			} else {
				return p
			}
		}
		return filepath.Join(home, p[1:])
	}
	return p
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
