from ..base import EncoderDecoderClass
from ..tools.hex_data import parse_hex, validate_bytes


# RFC 4357, id-Gost28147-89-TestParamSet. Row 0 substitutes the LOW nibble.
TEST_SBOX = (
    (4, 2, 15, 5, 9, 1, 0, 8, 14, 3, 11, 12, 13, 7, 10, 6),
    (12, 9, 15, 14, 8, 1, 3, 10, 2, 7, 4, 13, 6, 0, 11, 5),
    (13, 8, 14, 12, 7, 3, 9, 10, 1, 5, 2, 4, 6, 15, 0, 11),
    (14, 9, 11, 2, 5, 15, 7, 1, 0, 13, 12, 6, 10, 4, 3, 8),
    (3, 14, 5, 9, 6, 8, 0, 13, 10, 11, 7, 12, 2, 1, 15, 4),
    (8, 15, 6, 11, 1, 9, 12, 5, 13, 3, 7, 10, 0, 14, 2, 4),
    (9, 11, 12, 0, 3, 6, 7, 5, 4, 8, 14, 15, 1, 10, 2, 13),
    (12, 6, 5, 2, 11, 0, 9, 13, 3, 14, 7, 10, 15, 4, 1, 8),
)


class GOST28147Cipher(EncoderDecoderClass):
    """One 64-bit block, 256-bit key, TestParamSet, little-endian words.

    No padding, chaining mode, IV, or text encoding is applied.
    """

    sbox_name = "id-Gost28147-89-TestParamSet"

    @staticmethod
    def _round_function(word: int, subkey: int) -> int:
        value = (word + subkey) & 0xFFFFFFFF
        substituted = sum(TEST_SBOX[i][(value >> (4 * i)) & 15] << (4 * i) for i in range(8))
        return ((substituted << 11) | (substituted >> 21)) & 0xFFFFFFFF

    def _transform(self, block: bytes, key: bytes, *, decrypt: bool) -> bytes:
        validate_bytes(block, "Block", 8)
        validate_bytes(key, "Key", 32)
        words = [int.from_bytes(key[i:i + 4], "little") for i in range(0, 32, 4)]
        indices = list(range(8)) * 3 + list(reversed(range(8)))
        if decrypt:
            indices.reverse()
        n1 = int.from_bytes(block[:4], "little")
        n2 = int.from_bytes(block[4:], "little")
        for index in indices:
            n1, n2 = n2 ^ self._round_function(n1, words[index]), n1
        # Undo the last swap: output is N2 || N1, both little-endian.
        return n2.to_bytes(4, "little") + n1.to_bytes(4, "little")

    def encrypt_block(self, block: bytes, key: bytes) -> bytes:
        return self._transform(block, key, decrypt=False)

    def decrypt_block(self, block: bytes, key: bytes) -> bytes:
        return self._transform(block, key, decrypt=True)

    def encrypt(self, text: str, key: str) -> str:
        return self.encrypt_block(parse_hex(text), parse_hex(key, "Key")).hex()

    def decrypt(self, text: str, key: str) -> str:
        return self.decrypt_block(parse_hex(text), parse_hex(key, "Key")).hex()
