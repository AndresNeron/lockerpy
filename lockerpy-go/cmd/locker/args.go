package main

import (
	"fmt"
	"os"
	"strings"

	"lockerpy/pkg/pqc"
)

// optStr models argparse nargs="?" : flag may be given with or without a value.
type optStr struct {
	set bool
	val string // "" means "use the .env default"
}

// optList models argparse nargs="*".
type optList struct {
	set  bool
	vals []string
}

type options struct {
	path, list, aesGen, backend, envFile string

	kemGen, kemAlg, kemEncrypt, kemPublic string
	kemDecrypt, kemPrivate                optStr

	rsaGen, rsaEncrypt, rsaPublic string
	rsaDecrypt, rsaPrivate        optStr

	aesEncrypt, aesDecrypt optList

	copy, save, verbose, help, showVersion bool
}

type kind int

const (
	kString kind = iota
	kOptional
	kList
	kBool
)

type flagDef struct {
	names []string
	meta  string
	help  string
	group string
	kind  kind
	str   *string
	opt   *optStr
	list  *optList
	b     *bool
}

func defs(o *options) []flagDef {
	const (
		gen = "General"
		pq  = "Post-quantum (ML-KEM / Kyber)"
		rs  = "Legacy RSA"
		aes = "AES file operations"
		out = "Output"
	)
	return []flagDef{
		{names: []string{"-p", "--path"}, meta: "FILE", group: gen, kind: kString, str: &o.path, help: "File to encrypt or decrypt."},
		{names: []string{"-l", "--list"}, meta: "FILE", group: gen, kind: kString, str: &o.list, help: "Text file listing paths (relative to the list file) to process."},
		{names: []string{"-ag", "--aes_gen"}, meta: "FILE", group: gen, kind: kString, str: &o.aesGen, help: "Create a new random AES-256 key (base64) at FILE."},
		{names: []string{"-b", "--backend"}, meta: "pqc|rsa", group: gen, kind: kString, str: &o.backend, help: "Key transport backend (default: LOCKER_BACKEND, else pqc)."},
		{names: []string{"-e", "--env_file"}, meta: "FILE", group: gen, kind: kString, str: &o.envFile, help: "Load settings from this .env file (default: see 'Configuration')."},

		{names: []string{"-kg", "--kem_gen"}, meta: "BASE", group: pq, kind: kString, str: &o.kemGen, help: "Generate ML-KEM key pair <BASE>.kem and <BASE>_kem.pub."},
		{names: []string{"-ka", "--kem_alg"}, meta: "ALG", group: pq, kind: kString, str: &o.kemAlg, help: "ML-KEM-768 (default) or ML-KEM-1024, used with -kg."},
		{names: []string{"-ke", "--kem_encrypt"}, meta: "FILE", group: pq, kind: kString, str: &o.kemEncrypt, help: "Wrap the plain AES key FILE with ML-KEM -> FILE.enc (FILE is deleted)."},
		{names: []string{"-kpub", "--kem_public"}, meta: "FILE", group: pq, kind: kString, str: &o.kemPublic, help: "ML-KEM public key (default: PQC_PUBLIC_KEY_PATH)."},
		{names: []string{"-kd", "--kem_decrypt"}, meta: "[FILE]", group: pq, kind: kOptional, opt: &o.kemDecrypt, help: "Wrapped AES key to unwrap (default: AES_PQC_KEY_PATH)."},
		{names: []string{"-kpem", "--kem_private"}, meta: "[FILE]", group: pq, kind: kOptional, opt: &o.kemPrivate, help: "ML-KEM private key (default: PQC_PRIVATE_KEY_PATH)."},

		{names: []string{"-rg", "--rsa_gen"}, meta: "BASE", group: rs, kind: kString, str: &o.rsaGen, help: "[legacy] Generate RSA-4096 key pair <BASE>.pem and <BASE>_pem.pub."},
		{names: []string{"-re", "--rsa_encrypt"}, meta: "FILE", group: rs, kind: kString, str: &o.rsaEncrypt, help: "[legacy] Wrap the plain AES key FILE with RSA-OAEP -> FILE.enc."},
		{names: []string{"-rpub", "--rsa_public"}, meta: "FILE", group: rs, kind: kString, str: &o.rsaPublic, help: "[legacy] RSA public key for -re."},
		{names: []string{"-rd", "--rsa_decrypt"}, meta: "[FILE]", group: rs, kind: kOptional, opt: &o.rsaDecrypt, help: "[legacy] RSA-wrapped AES key (default: AES_KEY_PATH)."},
		{names: []string{"-rpem", "--rsa_private"}, meta: "[FILE]", group: rs, kind: kOptional, opt: &o.rsaPrivate, help: "[legacy] RSA private key (default: RSA_KEY_PATH)."},

		{names: []string{"-ae", "--aes_encrypt"}, meta: "FILE...", group: aes, kind: kList, list: &o.aesEncrypt, help: "Gzip + AES-encrypt files -> FILE.gz.enc (originals deleted)."},
		{names: []string{"-ad", "--aes_decrypt"}, meta: "FILE...", group: aes, kind: kList, list: &o.aesDecrypt, help: "AES-decrypt + gunzip files (to stdout unless -s / -c)."},

		{names: []string{"-c", "--copy"}, group: out, kind: kBool, b: &o.copy, help: "Copy the last JSON value of ONE decrypted file to the clipboard."},
		{names: []string{"-s", "--save"}, group: out, kind: kBool, b: &o.save, help: "Save decrypted content to disk and delete the encrypted file."},
		{names: []string{"-v", "--verbose"}, group: out, kind: kBool, b: &o.verbose, help: "Verbose logging."},
		{names: []string{"-V", "--version"}, group: out, kind: kBool, b: &o.showVersion, help: "Print version."},
		{names: []string{"-h", "--help"}, group: out, kind: kBool, b: &o.help, help: "Show this help."},
	}
}

func isFlagLike(s string) bool { return len(s) > 1 && strings.HasPrefix(s, "-") }

func parseArgs(args []string, o *options) error {
	o.kemAlg = pqc.DefaultAlg
	all := defs(o)
	idx := map[string]*flagDef{}
	for i := range all {
		for _, n := range all[i].names {
			idx[n] = &all[i]
		}
	}

	for i := 0; i < len(args); i++ {
		a := args[i]
		name, inline, hasInline := a, "", false
		if strings.HasPrefix(a, "--") {
			if eq := strings.IndexByte(a, '='); eq > 0 {
				name, inline, hasInline = a[:eq], a[eq+1:], true
			}
		}
		d, ok := idx[name]
		if !ok {
			return fmt.Errorf("unrecognized argument: %s", a)
		}
		switch d.kind {
		case kBool:
			if hasInline {
				return fmt.Errorf("argument %s: ignored explicit value", name)
			}
			*d.b = true

		case kString:
			switch {
			case hasInline:
				*d.str = inline
			case i+1 < len(args) && !isFlagLike(args[i+1]):
				i++
				*d.str = args[i]
			default:
				return fmt.Errorf("argument %s: expected one argument", name)
			}

		case kOptional:
			d.opt.set = true
			switch {
			case hasInline:
				d.opt.val = inline
			case i+1 < len(args) && !isFlagLike(args[i+1]):
				i++
				d.opt.val = args[i]
			default:
				d.opt.val = ""
			}

		case kList:
			d.list.set = true
			if hasInline {
				d.list.vals = append(d.list.vals, inline)
			}
			for i+1 < len(args) && !isFlagLike(args[i+1]) {
				i++
				d.list.vals = append(d.list.vals, args[i])
			}
		}
	}

	if o.backend != "" && o.backend != "pqc" && o.backend != "rsa" {
		return fmt.Errorf("argument -b/--backend: invalid choice: %q (choose from pqc, rsa)", o.backend)
	}
	if _, err := validAlg(o.kemAlg); err != nil {
		return fmt.Errorf("argument -ka/--kem_alg: %v", err)
	}
	return nil
}

func validAlg(a string) (string, error) {
	for _, n := range pqc.AlgNames() {
		if n == a {
			return a, nil
		}
	}
	return "", fmt.Errorf("invalid choice: %q (choose from %s)", a, strings.Join(pqc.AlgNames(), ", "))
}

func usage(w *os.File) {
	o := &options{}
	fmt.Fprintln(w, "locker - encrypt/decrypt files with AES-256 and post-quantum (ML-KEM) key wrapping")
	fmt.Fprintln(w, "\nUsage: locker [options]")
	last := ""
	for _, d := range defs(o) {
		if d.group != last {
			fmt.Fprintf(w, "\n%s:\n", d.group)
			last = d.group
		}
		n := strings.Join(d.names, ", ")
		if d.meta != "" {
			n += " " + d.meta
		}
		fmt.Fprintf(w, "  %-34s %s\n", n, d.help)
	}
	fmt.Fprint(w, `
Configuration (environment or .env file):
  LOCKER_BACKEND, PQC_PRIVATE_KEY_PATH, PQC_PUBLIC_KEY_PATH, AES_PQC_KEY_PATH,
  RSA_KEY_PATH, AES_KEY_PATH, ORIGINAL_PWD
  .env lookup order: -e FILE, $LOCKER_ENV_FILE, ~/.config/lockerpy/.env,
  then a .env next to the locker executable.

Examples:
  locker -kg keys/me                      # new ML-KEM-768 key pair
  locker -ag aes.key                      # new AES key
  locker -ke aes.key -kpub keys/me_kem.pub   # wrap it -> aes.key.enc
  locker -ae secrets/*.json               # encrypt  -> secrets/x.json.gz.enc
  locker -ad secrets/*.enc                # decrypt to stdout
  locker -ad vault.json.gz.enc -c         # copy last JSON value to clipboard
`)
}
