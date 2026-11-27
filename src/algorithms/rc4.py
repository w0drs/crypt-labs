from collections.abc import Iterator

from ..base import EncoderDecoderClass
from ..tools.hex_data import parse_hex, validate_bytes


class RC4Cipher(EncoderDecoderClass):
    """Original RC4 (no drop, nonce or IV). Educational use only: RC4 is broken.

    Each public operation starts from KSA again; retain stream() for chunks.
    """

    @staticmethod
    def _ksa(key: bytes) -> list[int]:
        validate_bytes(key, "Key")
        if not 1 <= len(key) <= 256:
            raise ValueError("RC4 key must contain 1..256 bytes")
        state = list(range(256))
        j = 0
        for i in range(256):
            j = (j + state[i] + key[i % len(key)]) % 256
            state[i], state[j] = state[j], state[i]
        return state

    def stream(self, key: bytes) -> Iterator[int]:
        state = self._ksa(key)

        def prga() -> Iterator[int]:
            i = j = 0
            while True:
                i = (i + 1) % 256
                j = (j + state[i]) % 256
                state[i], state[j] = state[j], state[i]
                yield state[(state[i] + state[j]) % 256]

        return prga()

    def keystream(self, key: bytes, length: int) -> bytes:
        if type(length) is not int or length < 0:
            raise ValueError("Keystream length must be a nonnegative integer")
        stream = self.stream(key)
        return bytes(next(stream) for _ in range(length))

    def crypt(self, data: bytes, key: bytes) -> bytes:
        validate_bytes(data, "Data")
        stream = self.stream(key)
        return bytes(value ^ next(stream) for value in data)

    def encrypt(self, text: str, key: str) -> str:
        return self.crypt(parse_hex(text), parse_hex(key, "Key")).hex()

    def decrypt(self, text: str, key: str) -> str:
        return self.encrypt(text, key)
