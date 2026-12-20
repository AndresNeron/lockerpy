// Command locker encrypts and decrypts files with AES-256-CBC, protecting the
// AES key with post-quantum ML-KEM (FIPS 203) + HKDF + AES-GCM, with legacy
// RSA-OAEP support for old data.
package main

import (
	"bytes"
	"compress/gzip"
	"crypto/rsa"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"lockerpy/pkg/aescbc"
	"lockerpy/pkg/clipboard"
	"lockerpy/pkg/envfile"
	"lockerpy/pkg/keywrap"
	"lockerpy/pkg/pqc"
	"lockerpy/pkg/rsakw"
)

var version = "dev"

var cRed, cGreen, cOrange, cBoldWhite, cReset string

func initColors() {
	if os.Getenv("NO_COLOR") != "" {
		return
	}
	cRed, cGreen, cOrange, cBoldWhite, cReset = "\033[0;31m", "\033[0;32m", "\033[1;32m", "\033[1;31m", "\033[0m"
}

func main() { os.Exit(run()) }

func run() int {
	initColors()
	o := &options{}
	if err := parseArgs(os.Args[1:], o); err != nil {
		fmt.Fprintf(os.Stderr, "locker: error: %v\n(run 'locker -h' for help)\n", err)
		return 2
	}
	if o.showVersion {
		fmt.Println("locker", version)
		return 0
	}
	if o.help || len(os.Args) == 1 {
		usage(os.Stdout)
		return 0
	}

	// -c needs exactly one file to decrypt and cannot be combined with -s, -ae or -l
	if o.copy {
		files := append([]string{}, o.aesDecrypt.vals...)
		if o.path != "" {
			files = append(files, o.path)
		}
		decrypting := o.aesDecrypt.set || o.kemDecrypt.set || o.rsaDecrypt.set
		if !decrypting || len(files) != 1 || o.save || o.list != "" || o.aesEncrypt.set {
			fmt.Fprintln(os.Stderr, "locker: error: -c needs exactly one file to decrypt and cannot be combined with -s, -ae or -l")
			return 2
		}
	}

	loadEnv(o)
	verbose := o.verbose

	// ---- key generation ----------------------------------------------------
	if o.aesGen != "" {
		key, err := aescbc.GenerateKey()
		if err != nil {
			return fail("AES key generation failed: %v", err)
		}
		if err := writeNew(o.aesGen, []byte(base64.StdEncoding.EncodeToString(key)), 0o600); err != nil {
			return fail("cannot write AES key: %v", err)
		}
		if verbose {
			fmt.Printf("%s[!] Key created successfully and saved into:\n%s%s\n", cGreen, o.aesGen, cReset)
		}
		return 0
	}

	if o.kemGen != "" {
		priv, pub, err := pqc.GenerateKeys(o.kemGen, o.kemAlg)
		if err != nil {
			return fail("%v", err)
		}
		fmt.Printf("ML-KEM (%s) key pair generated successfully:\n", o.kemAlg)
		fmt.Printf("Private key saved to: %s\nPublic key saved to: %s\n", priv, pub)
		return 0
	}

	if o.rsaGen != "" {
		priv, pub, err := rsakw.GenerateKeys(o.rsaGen)
		if err != nil {
			return fail("%v", err)
		}
		fmt.Println("RSA key pair generated successfully:")
		fmt.Printf("Private key saved to: %s\nPublic key saved to: %s\n", priv, pub)
		return 0
	}

	// ---- wrap the symmetric key -------------------------------------------
	if o.kemEncrypt != "" {
		encPath := o.kemEncrypt + ".enc"
		pubPath := firstNonEmpty(o.kemPublic, os.Getenv("PQC_PUBLIC_KEY_PATH"))
		if pubPath == "" {
			return fail("provide --kem_public or set PQC_PUBLIC_KEY_PATH.")
		}
		pubPath = keywrap.ExpandUser(pubPath)
		if _, err := os.Stat(pubPath); err != nil {
			return fail("Public key not found: %s", pubPath)
		}
		if err := pqc.WrapFile(pubPath, o.kemEncrypt, encPath); err != nil {
			return fail("ML-KEM wrapping failed: %v", err)
		}
		fmt.Println("[!] PQC (ML-KEM) key wrapping complete.")
		fmt.Printf("\n[!] Public key:\n%s\n\n[!] Wrapped key path:\n%s\n", pubPath, encPath)
		deleteFile(o.kemEncrypt, verbose)
		return 0
	}

	if o.rsaEncrypt != "" {
		if o.rsaPublic == "" {
			return fail("-re/--rsa_encrypt requires -rpub/--rsa_public.")
		}
		pemBytes, err := os.ReadFile(keywrap.ExpandUser(o.rsaPublic))
		if err != nil {
			return fail("Public key not found: %s", o.rsaPublic)
		}
		var pub *rsa.PublicKey
		if pub, err = rsakw.LoadPublicKey(pemBytes); err != nil {
			return fail("%v", err)
		}
		encPath := o.rsaEncrypt + ".enc"
		if err := rsakw.EncryptFile(pub, o.rsaEncrypt, encPath); err != nil {
			return fail("RSA encryption failed: %v", err)
		}
		fmt.Printf("[!] Encryption complete.\n\n[!] Public Key:\n%s\n\n[!] Encrypted path:\n%s\n", o.rsaPublic, encPath)
		deleteFile(o.rsaEncrypt, verbose)
		return 0
	}

	// ---- unwrap key + AES operations --------------------------------------
	isAES := o.aesDecrypt.set || o.aesEncrypt.set
	isKeyOp := o.rsaDecrypt.set || o.kemDecrypt.set
	if !isAES && !isKeyOp {
		fmt.Fprintln(os.Stderr, "locker: nothing to do (run 'locker -h' for help)")
		return 2
	}

	backend, privOv, encOv, err := selectBackend(o)
	if err != nil {
		reportError(o, "[x] "+err.Error())
		return 1
	}
	privPath, wrappedPath, err := keywrap.ResolvePaths(backend, privOv, encOv)
	if err != nil {
		reportError(o, fmt.Sprintf("[x] Error (%s backend): %v", backend, err))
		return 1
	}
	if !exists(wrappedPath) || !exists(privPath) {
		reportError(o, fmt.Sprintf("[x] Invalid input paths for %s key unwrapping.\nWrapped Key: %s\nPrivate Key: %s", backend, wrappedPath, privPath))
		return 1
	}
	key, err := keywrap.UnwrapSymmetricKey(backend, privPath, wrappedPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s[x] Key unwrapping failed (%s backend): %v%s\n", cRed, backend, err, cReset)
		return 1
	}
	if verbose {
		fmt.Printf("%s[!] Key unwrapping success (%s)!%s\n", cGreen, backend, cReset)
	}

	baseDir := os.Getenv("ORIGINAL_PWD")
	if baseDir == "" {
		baseDir, _ = os.Getwd()
	}
	resolve := func(base, p string) string {
		p = keywrap.ExpandUser(p)
		if !filepath.IsAbs(p) {
			p = filepath.Join(base, p)
		}
		return filepath.Clean(p)
	}

	allOK := true
	do := func(path string, encrypt bool) {
		if !treatFile(o, key, path, encrypt) {
			allOK = false
			if o.copy {
				os.Exit(1)
			}
		}
	}

	switch {
	case o.path != "":
		do(resolve(baseDir, o.path), o.aesEncrypt.set)

	case o.list != "":
		listPath := resolve(baseDir, o.list)
		data, err := os.ReadFile(listPath)
		if err != nil {
			return fail("cannot read list file: %v", err)
		}
		for _, line := range strings.Split(string(data), "\n") {
			if line = strings.TrimSpace(line); line != "" {
				do(resolve(filepath.Dir(listPath), line), o.aesEncrypt.set)
			}
		}

	case o.aesDecrypt.set:
		for _, f := range o.aesDecrypt.vals {
			do(resolve(baseDir, f), false)
		}

	case o.aesEncrypt.set:
		for _, f := range o.aesEncrypt.vals {
			do(resolve(baseDir, f), true)
		}
	}

	if !allOK {
		return 1
	}
	return 0
}

// ---------------------------------------------------------------- workflows

func treatFile(o *options, key []byte, path string, encrypt bool) bool {
	if !exists(path) {
		reportError(o, "[-] Skipping (path not found): "+path)
		return false
	}
	if encrypt {
		return encryptPath(o, key, path)
	}
	return decryptPath(o, key, path)
}

// gzip in memory -> AES-CBC -> <path>.gz.enc, then delete the original.
// (No plaintext .gz temp file ever touches the disk.)
func encryptPath(o *options, key []byte, path string) bool {
	data, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s[-] Cannot read %s: %v%s\n", cRed, path, err, cReset)
		return false
	}
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	if _, err = zw.Write(data); err == nil {
		err = zw.Close()
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s[-] Compression failed for %s: %v%s\n", cRed, path, err, cReset)
		return false
	}
	if o.verbose {
		fmt.Printf("%s\n[!] File compressed using gzip (in memory):\n%s.gz\n%s\n", cBoldWhite, path, cReset)
	}
	out := path + ".gz.enc"
	if err := aescbc.EncryptFile(key, gz.Bytes(), out); err != nil {
		fmt.Fprintf(os.Stderr, "%s[-] Encryption failed for %s: %v%s\n", cRed, path, err, cReset)
		return false
	}
	if o.verbose {
		fmt.Printf("%s[!] Encrypted: %s -> %s%s\n", cGreen, path, out, cReset)
	}
	deleteFile(path, o.verbose)
	return true
}

func decryptPath(o *options, key []byte, path string) bool {
	raw, err := aescbc.DecryptFile(key, path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s[-] Decryption error in %s: %v%s\n", cRed, path, err, cReset)
		if o.copy {
			reportError(o, "[-] Decryption failed, clipboard not updated: "+path)
		}
		return false
	}

	plain, err := gunzip(raw)
	if err != nil {
		reportError(o, fmt.Sprintf("[-] Error processing %s: %v", path, err))
		return false
	}

	switch {
	case o.copy:
		if err := clipboard.CopyLastValue(plain); err != nil {
			reportError(o, fmt.Sprintf("[-] Error processing %s: %v", path, err))
			return false
		}
		if o.verbose {
			fmt.Printf("%s[!] Last value copied to clipboard.%s\n", cGreen, cReset)
		}

	case o.save:
		outPath := path + ".decrypted"
		if strings.HasSuffix(path, ".enc") || strings.HasSuffix(path, ".bin") {
			outPath = path[:len(path)-4]
		}
		outPath = strings.TrimSuffix(outPath, ".gz")
		if err := os.WriteFile(outPath, plain, 0o600); err != nil {
			reportError(o, fmt.Sprintf("[-] Error processing %s: %v", path, err))
			return false
		}
		if o.verbose {
			fmt.Printf("%s[!] Decrypted and saved: %s -> %s%s\n", cGreen, path, outPath, cReset)
		}
		deleteFile(path, o.verbose)

	default:
		if o.verbose {
			fmt.Printf("%s\n[!] Decrypted content from %s:\n%s", cGreen, path, cReset)
		}
		os.Stdout.Write(plain)
	}
	return true
}

func gunzip(b []byte) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, fmt.Errorf("decrypted data is not gzip: %w", err)
	}
	defer zr.Close()
	return io.ReadAll(zr)
}

// Priority: --backend, then explicit legacy/kem flags, then LOCKER_BACKEND, then pqc.
func selectBackend(o *options) (backend, priv, enc string, err error) {
	rsaFlags := o.rsaDecrypt.set || o.rsaPrivate.set
	kemFlags := o.kemDecrypt.set || o.kemPrivate.set
	switch {
	case o.backend != "":
		backend = o.backend
	case rsaFlags && !kemFlags:
		backend = "rsa"
	case kemFlags && !rsaFlags:
		backend = "pqc"
	default:
		if backend, err = keywrap.GetBackend(""); err != nil {
			return
		}
	}
	if backend == "rsa" {
		return backend, o.rsaPrivate.val, o.rsaDecrypt.val, nil
	}
	return backend, o.kemPrivate.val, o.kemDecrypt.val, nil
}

// ------------------------------------------------------------------ helpers

func loadEnv(o *options) {
	var candidates []string
	add := func(p string) {
		if p != "" {
			candidates = append(candidates, keywrap.ExpandUser(p))
		}
	}
	add(o.envFile)
	add(os.Getenv("LOCKER_ENV_FILE"))
	if cfg, err := os.UserConfigDir(); err == nil {
		add(filepath.Join(cfg, "lockerpy", ".env"))
	}
	if exe, err := os.Executable(); err == nil {
		add(filepath.Join(filepath.Dir(exe), ".env"))
	}
	for _, p := range candidates {
		if envfile.Load(p) == nil {
			if o.verbose {
				fmt.Printf("%s[!] Loaded settings from %s%s\n", cGreen, p, cReset)
			}
			return
		}
	}
}

// Errors are shown in verbose mode, and always with -c so a stale clipboard
// is not pasted unnoticed.
func reportError(o *options, msg string) {
	if o.verbose || o.copy {
		fmt.Fprintln(os.Stderr, cRed+msg+cReset)
	}
}

func fail(format string, a ...any) int {
	fmt.Fprintf(os.Stderr, "%s[x] Error: %s%s\n", cRed, fmt.Sprintf(format, a...), cReset)
	return 1
}

func deleteFile(path string, verbose bool) {
	if !exists(path) {
		return
	}
	if err := os.Remove(path); err != nil {
		if verbose {
			fmt.Printf("%s[x] An error occurred while removing %s:\n%v%s\n", cRed, path, err, cReset)
		}
		return
	}
	if verbose {
		fmt.Printf("%s[!] File has been deleted successfully:\t%s%s\n", cOrange, path, cReset)
	}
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

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
