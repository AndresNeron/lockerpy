package runtimeload

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"

	"lockerpy/pkg/aescbc"
	"lockerpy/pkg/pqc"
)

func TestLoadSecretEndToEnd(t *testing.T) {
	dir := t.TempDir()
	priv, pub, err := pqc.GenerateKeys(filepath.Join(dir, "k"), pqc.DefaultAlg)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := aescbc.GenerateKey()
	keyB64 := []byte(base64.StdEncoding.EncodeToString(key))
	wrappedPath := filepath.Join(dir, "aes.enc")
	keyPlain := filepath.Join(dir, "aes.key")
	os.WriteFile(keyPlain, keyB64, 0o600)
	if err := pqc.WrapFile(pub, keyPlain, wrappedPath); err != nil {
		t.Fatal(err)
	}

	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write([]byte("# comment\nLOCKER_TEST_TOKEN=abc123\nexport LOCKER_TEST_QUOTED=\"hello world\"\n"))
	zw.Close()
	encPath := filepath.Join(dir, ".env.gz.enc")
	if err := aescbc.EncryptFile(keyB64, gz.Bytes(), encPath); err != nil {
		t.Fatal(err)
	}

	t.Setenv("PQC_PRIVATE_KEY_PATH", priv)
	t.Setenv("AES_PQC_KEY_PATH", wrappedPath)
	t.Setenv("LOCKER_BACKEND", "")
	if err := Load(encPath, ""); err != nil {
		t.Fatal(err)
	}
	if os.Getenv("LOCKER_TEST_TOKEN") != "abc123" || os.Getenv("LOCKER_TEST_QUOTED") != "hello world" {
		t.Fatalf("env not loaded: %q %q", os.Getenv("LOCKER_TEST_TOKEN"), os.Getenv("LOCKER_TEST_QUOTED"))
	}
}
