package pqc

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestWrapUnwrapBothParamSets(t *testing.T) {
	for _, alg := range AlgNames() {
		dir := t.TempDir()
		base := filepath.Join(dir, "k")
		priv, pub, err := GenerateKeys(base, alg)
		if err != nil {
			t.Fatal(err)
		}
		sk, _ := os.ReadFile(priv)
		pk, _ := os.ReadFile(pub)
		msg := []byte("c2VjcmV0LWFlcy1rZXk=")
		w, err := Wrap(pk, msg)
		if err != nil {
			t.Fatal(err)
		}
		got, err := Unwrap(sk, w)
		if err != nil || !bytes.Equal(got, msg) {
			t.Fatalf("%s: roundtrip failed: %v", alg, err)
		}
		// tamper -> must fail
		w2 := append([]byte{}, w...)
		w2[len(w2)-6] ^= 1
		if _, err := Unwrap(sk, w2); err == nil {
			t.Fatalf("%s: tampered blob accepted", alg)
		}
		// kinds mixed up -> must fail
		if _, err := Unwrap(pk, w); err == nil {
			t.Fatalf("%s: public key accepted as secret key", alg)
		}
	}
}
