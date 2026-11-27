"""Strict hex input and byte validation for the lab 3 algorithms."""


def parse_hex(value: str, name: str = "Data") -> bytes:
    if not isinstance(value, str) or len(value) % 2 or any(
        char not in "0123456789abcdefABCDEF" for char in value
    ):
        raise ValueError(f"{name} must be hex with an even number of digits (no 0x or spaces)")
    return bytes.fromhex(value)


def validate_bytes(value: bytes, name: str, size: int | None = None) -> None:
    if not isinstance(value, bytes):
        raise ValueError(f"{name} must be bytes")
    if size is not None and len(value) != size:
        raise ValueError(f"{name} must contain exactly {size} bytes")
