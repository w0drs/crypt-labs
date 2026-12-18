"""Lab 5: detached RSA-PSS signatures over SHA-256 digests."""

import hashlib
import os
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils


MIN_RSA_BITS = 2048
DEFAULT_RSA_BITS = 3072
_SHA256 = hashes.SHA256()
_PSS = padding.PSS(mgf=padding.MGF1(_SHA256), salt_length=_SHA256.digest_size)


def sign(message: bytes, private_key: rsa.RSAPrivateKey) -> bytes:
    """Hash the exact message bytes and sign the digest with RSA-PSS."""
    if not isinstance(private_key, rsa.RSAPrivateKey) or private_key.key_size < MIN_RSA_BITS:
        raise ValueError("An RSA private key of at least 2048 bits is required.")
    digest = hashlib.sha256(message).digest()
    # Prehashed tells the library not to apply SHA-256 to the digest again.
    return private_key.sign(digest, _PSS, utils.Prehashed(_SHA256))


def verify(message: bytes, signature: bytes, public_key: rsa.RSAPublicKey) -> bool:
    """Return False for a nonmatching signature, given a supported public key."""
    if not isinstance(public_key, rsa.RSAPublicKey) or public_key.key_size < MIN_RSA_BITS:
        raise ValueError("An RSA public key of at least 2048 bits is required.")
    if len(signature) != (public_key.key_size + 7) // 8:
        return False
    digest = hashlib.sha256(message).digest()
    try:
        public_key.verify(signature, digest, _PSS, utils.Prehashed(_SHA256))
    except InvalidSignature:
        return False
    return True


def generate_keys(public_path: Path, private_path: Path, password: bytes,
                  *, bits: int = DEFAULT_RSA_BITS) -> None:
    """Write new public SPKI PEM and password-encrypted private PKCS#8 PEM files."""
    if not password:
        raise ValueError("A non-empty private-key password is required.")
    if bits < MIN_RSA_BITS or bits % 8:
        raise ValueError("RSA key size must be at least 2048 bits and divisible by 8.")
    if public_path.resolve() == private_path.resolve():
        raise ValueError("Public and private keys require separate paths.")

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    private_pem = private_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(password),
    )
    public_pem = private_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    _write_new(private_path, private_pem, mode=0o600)
    try:
        _write_new(public_path, public_pem)
    except BaseException:
        private_path.unlink(missing_ok=True)
        raise


def _write_new(path: Path, data: bytes, *, mode: int = 0o666) -> None:
    stream = open(path, "xb", opener=lambda name, flags: os.open(name, flags, mode))
    try:
        with stream:
            stream.write(data)
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def load_private_key(path: Path, password: bytes) -> rsa.RSAPrivateKey:
    data = path.read_bytes()
    try:
        key = serialization.load_pem_private_key(data, password)
    except (ValueError, TypeError) as error:
        raise ValueError("Cannot load the encrypted private PEM: wrong password or invalid key.") from error
    if not isinstance(key, rsa.RSAPrivateKey) or key.key_size < MIN_RSA_BITS:
        raise ValueError("An RSA private key of at least 2048 bits is required.")
    return key


def load_public_key(path: Path) -> rsa.RSAPublicKey:
    key = serialization.load_pem_public_key(path.read_bytes())
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size < MIN_RSA_BITS:
        raise ValueError("An RSA public key of at least 2048 bits is required.")
    return key
