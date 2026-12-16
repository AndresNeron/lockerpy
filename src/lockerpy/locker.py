#!/usr/bin/env python3

# This code implement various workflows for encryption purposes.
# It is possible to encrypt a complete file system using this script.
#
# Key transport backends:
#   pqc (default) : ML-KEM (Kyber) + HKDF + AES-GCM key wrapping
#   rsa           : legacy RSA-OAEP (kept for decrypting/migrating old data)

import os
import sys
import gzip
import shutil
import base64
import argparse
from io import BytesIO
from pathlib import Path
from dotenv import load_dotenv
from cryptography.hazmat.primitives import serialization

# Load environment variables from .env file
script_dir = Path(__file__).resolve().parent
env_path = script_dir / "../../.env"

# Load environment variables from the calculated relative path
load_dotenv(dotenv_path=env_path)

# Personal packages
from lockerpy.utils.colors import Colors
from lockerpy.utils.clipboard import copy_last_value
from lockerpy.AES.decryption_aes import aes_decrypt_file
from lockerpy.RSA.encryption_rsa import rsa_generate_keys, rsa_encrypt_path
from lockerpy.AES.encryption_aes import aes_generate_key, aes_encrypt_file
from lockerpy.utils.keywrap import get_backend, resolve_paths, unwrap_symmetric_key


# Function to parse command-line arguments
def parse_arguments():
    parser = argparse.ArgumentParser(description="[!] Locker - A Python-based tool for encryption operations.")
    parser.add_argument("-p",   "--path",        help="\t\tPath to file for encryption or decryption.")
    parser.add_argument("-l",   "--list",        help="\t\tPath to file with list for encryption or decryption.")
    parser.add_argument("-ag",  "--aes_gen",     help="\t\tPath to new AES key.")
    parser.add_argument("-b",   "--backend",     choices=["pqc", "rsa"],
                        help="\t\tKey transport backend (default: LOCKER_BACKEND from .env, else pqc).")

    # --- Post-quantum (ML-KEM / Kyber) ---
    parser.add_argument("-kg",  "--kem_gen",     help="\t\tBasename for new ML-KEM key pair (<base>.kem, <base>_kem.pub).")
    parser.add_argument("-ka",  "--kem_alg",     choices=["ML-KEM-768", "ML-KEM-1024"], default="ML-KEM-768",
                        help="\t\tML-KEM parameter set used with --kem_gen.")
    parser.add_argument("-ke",  "--kem_encrypt", help="\t\tPath to plain text symmetric key to wrap with ML-KEM.")
    parser.add_argument("-kpub","--kem_public",  help="\t\tPath to ML-KEM public key (or uses PQC_PUBLIC_KEY_PATH from .env).")
    parser.add_argument("-kd",  "--kem_decrypt", nargs="?", const="ENV", help="\t\tPath to ML-KEM wrapped symmetric key (or uses AES_PQC_KEY_PATH if omitted).")
    parser.add_argument("-kpem","--kem_private", nargs="?", const="ENV", help="\t\tPath to ML-KEM private key (or uses PQC_PRIVATE_KEY_PATH if omitted).")

    # --- Legacy RSA ---
    parser.add_argument("-rg",  "--rsa_gen",     help="\t\t[legacy] Path to new RSA key pair.")
    parser.add_argument("-re",  "--rsa_encrypt",    help="\t\t[legacy] Path to plain text symmetric key.")
    parser.add_argument("-rpub","--rsa_public",     help="\t\t[legacy] Path to public key path for RSA encryption.")
    parser.add_argument("-rd",  "--rsa_decrypt",    nargs="?", const="ENV", help="\t\t[legacy] Path to RSA-encrypted symmetric key (or uses AES_KEY_PATH if omitted).")
    parser.add_argument("-rpem","--rsa_private",    nargs="?", const="ENV", help="\t\t[legacy] Path to RSA private key (or uses RSA_KEY_PATH if omitted).")

    # Changed from action="store_true" to nargs="*" to accept one or multiple files/globs
    parser.add_argument("-ae",  "--aes_encrypt", nargs="*", metavar="FILE", help="\t\tFiles to encrypt using AES algorithm and decrypted symmetric key.")
    parser.add_argument("-ad",  "--aes_decrypt", nargs="*", metavar="FILE", help="\t\tFiles to decrypt using AES algorithm.")

    parser.add_argument("-c",   "--copy",        action="store_true", help="\t\tCopy the last JSON value of one decrypted file to the clipboard.")
    parser.add_argument("-s",   "--save",        action="store_true", help="\t\tSave decrypted content to disk, delete encrypted file, instead of printing to stdout.")
    parser.add_argument("-v",   "--verbose",     action="store_true", help="\t\tEnable verbose logging output to stdout.")

    args = parser.parse_args()

    if args.copy:
        files = list(args.aes_decrypt or [])
        if args.path:
            files.append(args.path)
        decrypting = any(v is not None for v in (args.aes_decrypt, args.kem_decrypt, args.rsa_decrypt))
        if (not decrypting or len(files) != 1 or args.save or args.list is not None
                or args.aes_encrypt is not None):
            parser.error("-c needs exactly one file to decrypt and cannot be combined with -s, -ae or -l")

    return args


# Report an error: shown in verbose mode, and always with -c so a stale clipboard is not pasted unnoticed
def report_error(args, message):
    if args.verbose or args.copy:
        print(Colors.RED + message + Colors.R, file=sys.stderr)


# Delete old path for preserving the encrypted o decrypted version
def delete_file(path, verbose=True):
    if os.path.exists(path):
        try:
            os.remove(path)
            if verbose:
                print(Colors.ORANGE + f"[!] File has been deleted successfully:\t{path}" + Colors.R)
        except Exception as e:
            if verbose:
                print(Colors.RED + f"[x] An error ocurred while removing {path}:\n{e}" + Colors.R)


# Compress a file using gzip
def compress_gzip(input_file, verbose=True):
    output_file = input_file + ".gz"

    with open(input_file, 'rb') as f_in:
        with gzip.open(output_file, 'wb') as f_out:
            shutil.copyfileobj(f_in, f_out)

    if verbose:
        print(Colors.BOLD_WHITE + f"\n[!] File compresses using gzip:\n{output_file}\n" + Colors.R)
    return output_file


# Workflow for encrypting or decrypting with AES based in args
def aes_treat_file(args, symmetric_key, path, enc_path, is_encryption):
    verbose = args.verbose

    if path and not os.path.exists(path):
        report_error(args, f"[-] Skipping (path not found): {path}")
        if args.copy:
            sys.exit(1)
        return

    ## Case for encrypting using AES and decrypted symmetric key.
    if is_encryption and path:
        path_gz = compress_gzip(path, verbose=verbose)
        aes_encrypt_file(symmetric_key, path_gz)
        delete_file(path, verbose=verbose)
        delete_file(path_gz, verbose=verbose)

    ## Case for decryption using AES and decrypted symmetric key.
    elif not is_encryption and path:
        decrypted_content = aes_decrypt_file(symmetric_key, path)

        if decrypted_content is None:
            if args.copy:
                report_error(args, f"[-] Decryption failed, clipboard not updated: {path}")
                sys.exit(1)
            return

        try:
            # Decompress the gzip layer inside the decrypted content
            with gzip.GzipFile(fileobj=BytesIO(decrypted_content)) as gz:
                decompressed_content = gz.read()

            # If the copy flag (-c) is enabled, only the last JSON value goes to the clipboard
            if args.copy:
                copy_last_value(decompressed_content)
                if verbose:
                    print(Colors.GREEN + "[!] Last value copied to clipboard." + Colors.R)

            # If the save flag (-s) is enabled, write to disk and remove encrypted source
            elif args.save:
                if path.endswith(".enc"):
                    output_file_path = path[:-4]  # removes .enc -> filename.json.gz (or filename.json)
                elif path.endswith(".bin"):
                    output_file_path = path[:-4]
                else:
                    output_file_path = path + ".decrypted"

                if output_file_path.endswith(".gz"):
                    output_file_path = output_file_path[:-3]

                with open(output_file_path, 'wb') as out_f:
                    out_f.write(decompressed_content)

                if verbose:
                    print(Colors.GREEN + f"[!] Decrypted and saved: {path} -> {output_file_path}" + Colors.R)

                # Delete the encrypted source file after successful save
                delete_file(path, verbose=verbose)

            # Default behavior: print to stdout
            else:
                if verbose:
                    print(Colors.GREEN + f"\n[!] Decrypted content from {path}:\n{Colors.R}" + decompressed_content.decode('utf-8'))
                else:
                    print(decompressed_content.decode('utf-8'), end="")

        except Exception as e:
            report_error(args, f"[-] Error processing {path}: {e}")
            if args.copy:
                sys.exit(1)


# Decide which backend to use and which explicit path overrides apply
def select_backend_and_overrides(args):
    """
    Priority: --backend, then explicit legacy/kem flags, then LOCKER_BACKEND, then 'pqc'.
    Returns (backend, private_override, enc_key_override).
    """
    def clean(value):
        return None if value in (None, "ENV") else value

    rsa_flags = args.rsa_decrypt is not None or args.rsa_private is not None
    kem_flags = args.kem_decrypt is not None or args.kem_private is not None

    if args.backend:
        backend = args.backend
    elif rsa_flags and not kem_flags:
        backend = "rsa"
    elif kem_flags and not rsa_flags:
        backend = "pqc"
    else:
        backend = get_backend()

    if backend == "rsa":
        return backend, clean(args.rsa_private), clean(args.rsa_decrypt)
    return backend, clean(args.kem_private), clean(args.kem_decrypt)


def main():
    args = parse_arguments()
    verbose = args.verbose

    # Generate a new symmetric AES key
    if args.aes_gen:
        key = aes_generate_key()
        key_base64 = base64.b64encode(key).decode('utf-8')
        with open(args.aes_gen, 'w') as file:
            file.write(key_base64)
            if verbose:
                print(Colors.GREEN + f"[!] Key created successfully and saved into:\n{args.aes_gen}" + Colors.R)
        sys.exit(0)

    # Generate a new ML-KEM key pair
    if args.kem_gen:
        from lockerpy.PQC.kyber_kem import kem_generate_keys
        kem_generate_keys(args.kem_gen, args.kem_alg)
        sys.exit(0)

    # Generate a new RSA key pair (legacy)
    if args.rsa_gen:
        rsa_generate_keys(args.rsa_gen)
        sys.exit(0)

    # Case for ML-KEM wrapping of the symmetric key
    if args.kem_encrypt:
        from lockerpy.PQC.kyber_kem import kem_wrap_file
        enc_path = args.kem_encrypt + ".enc"
        public_key_path = args.kem_public or os.getenv("PQC_PUBLIC_KEY_PATH")

        if not public_key_path:
            print(Colors.RED + "[x] Error: provide --kem_public or set PQC_PUBLIC_KEY_PATH." + Colors.R)
            sys.exit(1)

        public_key_path = os.path.expanduser(public_key_path)
        if not os.path.exists(public_key_path):
            print(Colors.RED + f"[x] Public key not found: {public_key_path}" + Colors.R)
            sys.exit(1)

        kem_wrap_file(public_key_path, args.kem_encrypt, enc_path)
        delete_file(args.kem_encrypt, verbose=verbose)
        sys.exit(0)

    # Case for RSA encryption (legacy)
    if args.rsa_encrypt and args.rsa_public:
        enc_path = args.rsa_encrypt + ".enc"
        public_key_path = args.rsa_public

        if not os.path.exists(public_key_path):
            sys.exit(0)

        with open(public_key_path, 'rb') as file:
            public_key = file.read()

        public_key = serialization.load_pem_public_key(public_key)
        rsa_encrypt_path(public_key, args.rsa_encrypt, enc_path)
        delete_file(args.rsa_encrypt, verbose=verbose)
        sys.exit(0)

    # Check if AES encrypt or decrypt operations were requested via multi-arg lists
    is_aes_op = (args.aes_decrypt is not None) or (args.aes_encrypt is not None)
    is_key_op = (args.rsa_decrypt is not None) or (args.kem_decrypt is not None)

    # Case for key unwrapping (ML-KEM or RSA) & AES Operations
    if (is_key_op or is_aes_op) and not (args.rsa_encrypt or args.kem_encrypt):

        backend, private_override, enc_override = select_backend_and_overrides(args)

        try:
            private_key_path, enc_path = resolve_paths(backend, private_override, enc_override)
        except ValueError as e:
            report_error(args, f"[x] Error ({backend} backend): {e}")
            sys.exit(1)

        if not os.path.exists(enc_path) or not os.path.exists(private_key_path):
            report_error(args, f"[x] Invalid input paths for {backend} key unwrapping.\nWrapped Key: {enc_path}\nPrivate Key: {private_key_path}")
            sys.exit(1)

        # Recover the symmetric key with the selected backend
        try:
            symmetric_key = unwrap_symmetric_key(backend, private_key_path, enc_path)
        except Exception as e:
            print(Colors.RED + f"[x] Key unwrapping failed ({backend} backend): {e}" + Colors.R, file=sys.stderr)
            sys.exit(1)

        if verbose:
            print(f"{Colors.GREEN}[!] Key unwrapping success ({backend})!{Colors.R}")

        base_dir = os.getenv("ORIGINAL_PWD", os.getcwd())

        # When -p is provided apply workflow for a single file
        if args.path:
            resolved_path = os.path.abspath(os.path.expanduser(os.path.join(base_dir, args.path)))
            is_enc = args.aes_encrypt is not None
            aes_treat_file(args, symmetric_key, resolved_path, enc_path, is_encryption=is_enc)

        # When -l is provided apply workflow to each file in args.list
        elif args.list is not None:
            list_path = os.path.abspath(os.path.expanduser(os.path.join(base_dir, args.list)))
            if os.path.exists(list_path):
                with open(list_path, 'r') as file:
                    for path in file:
                        path = path.strip()
                        if path:
                            resolved_list_item = os.path.abspath(os.path.join(os.path.dirname(list_path), path))
                            is_enc = args.aes_encrypt is not None
                            aes_treat_file(args, symmetric_key, resolved_list_item, enc_path, is_encryption=is_enc)

        # When multiple files are passed directly via -ad / -ae (e.g., accounts/*enc)
        elif args.aes_decrypt is not None:
            for file_arg in args.aes_decrypt:
                resolved_path = os.path.abspath(os.path.expanduser(os.path.join(base_dir, file_arg)))
                aes_treat_file(args, symmetric_key, resolved_path, enc_path, is_encryption=False)

        elif args.aes_encrypt is not None:
            for file_arg in args.aes_encrypt:
                resolved_path = os.path.abspath(os.path.expanduser(os.path.join(base_dir, file_arg)))
                aes_treat_file(args, symmetric_key, resolved_path, enc_path, is_encryption=True)


if __name__ == "__main__":
    main()
