"""Console interface for signing and verifying files."""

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
    parser = argparse.ArgumentParser(prog="main.py signature", description="Sign files with RSA-PSS and SHA-256.")
    actions = parser.add_subparsers(dest="action", required=True)
    keygen = actions.add_parser("keygen", help="Create a dedicated RSA signing key pair.")
    keygen.add_argument("--public", required=True, type=Path, help="New public PEM path.")
    keygen.add_argument("--private", required=True, type=Path, help="New encrypted private PEM path.")
    keygen.add_argument("--bits", type=int, help="RSA key size (minimum 2048; default 3072).")
    signer = actions.add_parser("sign", help="Sign a file and write a detached binary signature.")
    signer.add_argument("--input", required=True, type=Path, help="File to sign.")
    signer.add_argument("--private", required=True, type=Path, help="Encrypted private PEM.")
    signer.add_argument("--output", required=True, type=Path, help="New binary signature path.")
    verifier = actions.add_parser("verify", help="Verify a file using a detached signature.")
    verifier.add_argument("--input", required=True, type=Path, help="File to verify.")
    verifier.add_argument("--public", required=True, type=Path, help="Signer's public PEM.")
    verifier.add_argument("--signature", required=True, type=Path, help="Binary signature path.")
    args = parser.parse_args(argv)

    try:
        from cryptography.exceptions import UnsupportedAlgorithm
        from ..rsa_signature import DEFAULT_RSA_BITS, generate_keys, load_private_key, load_public_key, sign, verify
    except ModuleNotFoundError as error:
        if error.name != "cryptography":
            raise
        print("Error: install dependencies with: python -m pip install -r requirements-lab4.txt", file=sys.stderr)
        return 2

    try:
        if args.action == "keygen":
            password = _password("New signing-key password: ")
            if password != _password("Confirm password: "):
                raise ValueError("Passwords do not match.")
            bits = DEFAULT_RSA_BITS if args.bits is None else args.bits
            generate_keys(args.public, args.private, password, bits=bits)
            print(f"RSA-{bits} signing keys created: {args.public}, {args.private}")
        elif args.action == "sign":
            key = load_private_key(args.private, _password("Signing-key password: "))
            signature = sign(args.input.read_bytes(), key)
            with args.output.open("xb") as output:
                output.write(signature)
            print(f"Signature saved: {args.output} ({len(signature)} bytes)")
        else:
            key = load_public_key(args.public)
            valid = verify(args.input.read_bytes(), args.signature.read_bytes(), key)
            print(f"Signature valid: {valid}")
            return 0 if valid else 1
    except (ValueError, OSError, EOFError, GetPassWarning, KeyboardInterrupt, UnsupportedAlgorithm) as error:
        print(f"Error: {error or 'operation cancelled'}", file=sys.stderr)
        return 2
    return 0
