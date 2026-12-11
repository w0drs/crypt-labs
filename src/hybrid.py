"""Lab 4: a versioned ZIP envelope for AES-256-GCM and RSA-OAEP."""

import hashlib
import json
import os
import re
from pathlib import Path
from zipfile import ZIP_STORED, BadZipFile, ZipFile

from cryptography.exceptions import InvalidTag, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


MAX_DOCUMENT = 64 * 1024 * 1024
KEY_SIZE, NONCE_SIZE, TAG_SIZE = 32, 12, 16
MIN_RSA_BITS = 2048
FORMAT = {"version": 1, "document_algorithm": "AES-256-GCM",
          "key_algorithm": "RSA-OAEP-SHA256-MGF1-SHA256"}
MEMBERS = ("metadata.json", "encrypted_key.bin", "ciphertext.bin")
METADATA_LIMIT = 4096


class HybridError(ValueError):
    """Invalid key or envelope; no plaintext is returned."""


def _oaep():
    return padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def _fingerprint(key: rsa.RSAPublicKey) -> str:
    der = key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).hexdigest()


def _password(password: bytes) -> None:
    if not isinstance(password, bytes) or not password:
        raise HybridError("A non-empty private-key password is required.")


def _read_limited(path: Path, limit: int, description: str) -> bytes:
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise HybridError(f"{description} exceeds the size limit ({limit} bytes).")
    return data


def _exclusive_write(path: Path, writer, *, private: bool = False) -> None:
    # Never overwrite an existing destination, including the input files.
    mode = 0o600 if private else 0o666
    stream = open(path, "xb", opener=lambda name, flags: os.open(name, flags, mode))
    try:
        with stream:
            writer(stream)
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def generate_keys(public_path: Path, private_path: Path, password: bytes, *, bits: int = 3072) -> str:
    """Create public SPKI PEM and password-encrypted private PKCS#8 PEM."""
    _password(password)
    if bits < MIN_RSA_BITS or bits % 8:
        raise HybridError("RSA key size must be at least 2048 bits and divisible by 8.")
    if public_path.resolve() == private_path.resolve():
        raise HybridError("Public and private keys require separate paths.")
    private = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    public = private.public_key()
    private_pem = private.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(password),
    )
    public_pem = public.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    _exclusive_write(private_path, lambda stream: stream.write(private_pem), private=True)
    try:
        _exclusive_write(public_path, lambda stream: stream.write(public_pem))
    except BaseException:
        private_path.unlink(missing_ok=True)
        raise
    return _fingerprint(public)


def _load_public(path: Path) -> rsa.RSAPublicKey:
    pem = _read_limited(path, 64 * 1024, "Public PEM")
    try:
        key = serialization.load_pem_public_key(pem)
    except (ValueError, UnsupportedAlgorithm) as error:
        raise HybridError("Cannot load the public PEM key.") from error
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size < MIN_RSA_BITS:
        raise HybridError("A public RSA key of at least 2048 bits is required.")
    return key


def _load_private(path: Path, password: bytes) -> rsa.RSAPrivateKey:
    _password(password)
    pem = _read_limited(path, 64 * 1024, "Private PEM")
    try:
        key = serialization.load_pem_private_key(pem, password)
    except (ValueError, TypeError, UnsupportedAlgorithm) as error:
        raise HybridError("Cannot load the encrypted private PEM key: wrong password or invalid key.") from error
    if not isinstance(key, rsa.RSAPrivateKey) or key.key_size < MIN_RSA_BITS:
        raise HybridError("A private RSA key of at least 2048 bits is required.")
    return key


def encrypt_document(source: Path, public_path: Path, package: Path) -> None:
    """Encrypt the document into a new ZIP package using the recipient's public key."""
    public = _load_public(public_path)
    document = _read_limited(source, MAX_DOCUMENT, "Document")
    session_key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(NONCE_SIZE)
    metadata = json.dumps({**FORMAT, "nonce": nonce.hex(), "filename": source.name,
                           "recipient_sha256": _fingerprint(public)},
                          sort_keys=True, separators=(",", ":")).encode("utf-8")
    if len(metadata) > METADATA_LIMIT:
        raise HybridError("Metadata exceeds the size limit.")
    encrypted_key = public.encrypt(session_key, _oaep())
    ciphertext = AESGCM(session_key).encrypt(nonce, document, metadata)

    def write_package(stream):
        with ZipFile(stream, "w", compression=ZIP_STORED) as archive:
            for name, data in zip(MEMBERS, (metadata, encrypted_key, ciphertext)):
                archive.writestr(name, data)

    _exclusive_write(package, write_package)


def _parse_metadata(raw: bytes) -> dict:
    def unique_fields(pairs):
        fields = dict(pairs)
        if len(pairs) != len(fields):
            raise HybridError("Duplicate metadata fields.")
        return fields

    try:
        fields = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_fields)
    except (UnicodeError, json.JSONDecodeError, RecursionError) as error:
        raise HybridError("Invalid metadata JSON.") from error
    if not isinstance(fields, dict) or fields.keys() != FORMAT.keys() | {"nonce", "filename", "recipient_sha256"}:
        raise HybridError("Unexpected metadata fields.")
    for key, value in FORMAT.items():
        if type(fields[key]) is not type(value) or fields[key] != value:
            raise HybridError("Unsupported package version or algorithms.")
    for key, digits in (("nonce", 2 * NONCE_SIZE), ("recipient_sha256", 64)):
        if not isinstance(fields[key], str) or re.fullmatch(rf"[0-9a-f]{{{digits}}}", fields[key]) is None:
            raise HybridError(f"Invalid metadata field: {key}.")
    if not isinstance(fields["filename"], str) or not fields["filename"]:
        raise HybridError("Invalid original filename.")
    return fields


def _read_package(package: Path, rsa_bytes: int) -> tuple[bytes, bytes, bytes]:
    limits = (METADATA_LIMIT, rsa_bytes, MAX_DOCUMENT + TAG_SIZE)
    try:
        with package.open("rb") as stream:
            if os.fstat(stream.fileno()).st_size > sum(limits) + 4096:
                raise HybridError("Package exceeds the size limit.")
            with ZipFile(stream) as archive:
                entries = archive.infolist()
                if len(entries) != len(MEMBERS) or {item.filename for item in entries} != set(MEMBERS):
                    raise HybridError("Unexpected or duplicate ZIP entries.")
                for name, limit in zip(MEMBERS, limits):
                    item = archive.getinfo(name)
                    if (item.compress_type != ZIP_STORED or item.flag_bits & 1
                            or item.file_size > limit or item.compress_size != item.file_size):
                        raise HybridError(f"Invalid storage method or size for {name}.")
                metadata, encrypted_key, ciphertext = (archive.read(name) for name in MEMBERS)
    except (BadZipFile, UnicodeError, NotImplementedError) as error:
        raise HybridError("Invalid ZIP package.") from error
    if not metadata or len(ciphertext) < TAG_SIZE:
        raise HybridError("Missing metadata or GCM tag.")
    return metadata, encrypted_key, ciphertext


def decrypt_document(package: Path, private_path: Path, destination: Path, password: bytes) -> None:
    """Verify the GCM tag before creating a new output file."""
    private = _load_private(private_path, password)
    rsa_bytes = (private.key_size + 7) // 8
    # A package for a larger RSA key must still reach the recipient fingerprint check.
    metadata, encrypted_key, ciphertext = _read_package(package, max(rsa_bytes, 8192))
    fields = _parse_metadata(metadata)
    if fields["recipient_sha256"] != _fingerprint(private.public_key()):
        raise HybridError("Wrong recipient key: public-key fingerprint does not match.")
    if len(encrypted_key) != rsa_bytes:
        raise HybridError("Invalid encrypted session-key size.")
    try:
        session_key = private.decrypt(encrypted_key, _oaep())
    except ValueError as error:
        raise HybridError("RSA-OAEP could not recover the session key.") from error
    if len(session_key) != KEY_SIZE:
        raise HybridError("Invalid recovered AES key size.")
    try:
        document = AESGCM(session_key).decrypt(bytes.fromhex(fields["nonce"]), ciphertext, metadata)
    except InvalidTag as error:
        raise HybridError("GCM authentication failed: package data was changed or is invalid.") from error
    _exclusive_write(destination, lambda stream: stream.write(document), private=True)
