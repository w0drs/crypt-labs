"""Console interface for the hybrid document workflow."""

import argparse
from getpass import GetPassWarning, getpass
from pathlib import Path
import sys
import warnings


def _password(prompt: str) -> bytes:
    with warnings.catch_warnings():
        warnings.simplefilter("error", GetPassWarning)
        return getpass(prompt).encode("utf-8")


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="main.py hybrid", description="Encrypt files with AES-256-GCM and RSA-OAEP.")
    actions = parser.add_subparsers(dest="action", required=True)
    keygen = actions.add_parser("keygen", help="Create a recipient key pair (protected by a password).")
    keygen.add_argument("--public", required=True, type=Path, help="New public PEM path.")
    keygen.add_argument("--private", required=True, type=Path, help="New encrypted private PEM path.")
    keygen.add_argument("--bits", type=int, default=3072, help="RSA key size (minimum 2048; default 3072).")
    encrypt = actions.add_parser("encrypt", help="Encrypt a file to a new ZIP package.")
    encrypt.add_argument("--input", required=True, type=Path, help="Document to encrypt.")
    encrypt.add_argument("--public", required=True, type=Path, help="Recipient public PEM.")
    encrypt.add_argument("--output", required=True, type=Path, help="New ZIP package path.")
    decrypt = actions.add_parser("decrypt", help="Authenticate and recover a file from a ZIP package.")
    decrypt.add_argument("--input", required=True, type=Path, help="ZIP package to decrypt.")
    decrypt.add_argument("--private", required=True, type=Path, help="Recipient encrypted private PEM.")
    decrypt.add_argument("--output", required=True, type=Path, help="New path for the restored document.")
    args = parser.parse_args(argv)

    try:
        from ..hybrid import decrypt_document, encrypt_document, generate_keys
    except ModuleNotFoundError as error:
        if error.name != "cryptography":
            raise
        print("Error: install Lab 4 dependencies with: python -m pip install -r requirements-lab4.txt", file=sys.stderr)
        return 2

    try:
        if args.action == "keygen":
            password = _password("New private-key password: ")
            if password != _password("Confirm password: "):
                raise ValueError("Passwords do not match.")
            fingerprint = generate_keys(args.public, args.private, password, bits=args.bits)
            print(f"Recipient SHA-256 fingerprint: {fingerprint}")
        elif args.action == "encrypt":
            encrypt_document(args.input, args.public, args.output)
            print(f"Package created: {args.output}")
        else:
            decrypt_document(args.input, args.private, args.output, _password("Private-key password: "))
            print(f"GCM verified. Document restored: {args.output}")
    except (ValueError, OSError, EOFError, GetPassWarning, KeyboardInterrupt) as error:
        print(f"Error: {error or 'operation cancelled'}", file=sys.stderr)
        return 2
    return 0
