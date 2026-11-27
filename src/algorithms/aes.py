from ..base import EncoderDecoderClass
from ..tools.hex_data import parse_hex, validate_bytes


def gf_multiply(a: int, b: int) -> int:
    """Multiply in GF(2^8), modulo x^8 + x^4 + x^3 + x + 1."""
    result = 0
    for _ in range(8):
        if b & 1:
            result ^= a
        a = ((a << 1) ^ (0x11B if a & 0x80 else 0)) & 0xFF
        b >>= 1
    return result


def _substitution(value: int) -> int:
    # The inverse is a^254 for nonzero a; zero maps to zero before the affine map.
    inverse, base, exponent = 1, value, 254
    while exponent:
        if exponent & 1:
            inverse = gf_multiply(inverse, base)
        base = gf_multiply(base, base)
        exponent >>= 1
    result = inverse ^ 0x63
    for shift in range(1, 5):
        result ^= ((inverse << shift) | (inverse >> (8 - shift))) & 0xFF
    return result


SBOX = tuple(_substitution(value) for value in range(256))
_inverse = [0] * 256
for _index, _value in enumerate(SBOX):
    _inverse[_value] = _index
INV_SBOX = tuple(_inverse)


class AES128Cipher(EncoderDecoderClass):
    """AES-128: one block, no padding; State index = row + 4 * column."""

    @staticmethod
    def expand_key(key: bytes) -> list[bytes]:
        validate_bytes(key, "Key", 16)
        expanded = list(key)
        rcon = 1
        while len(expanded) < 176:
            temp = expanded[-4:]
            if len(expanded) % 16 == 0:
                temp = [SBOX[value] for value in temp[1:] + temp[:1]]
                temp[0] ^= rcon
                rcon = gf_multiply(rcon, 2)
            for value in temp:
                expanded.append(expanded[-16] ^ value)
        return [bytes(expanded[i:i + 16]) for i in range(0, 176, 16)]

    @staticmethod
    def _add_round_key(state: list[int], key: bytes) -> list[int]:
        return [value ^ key[i] for i, value in enumerate(state)]

    @staticmethod
    def _sub_bytes(state: list[int], *, inverse: bool = False) -> list[int]:
        table = INV_SBOX if inverse else SBOX
        return [table[value] for value in state]

    @staticmethod
    def _shift_rows(state: list[int], *, inverse: bool = False) -> list[int]:
        direction = -1 if inverse else 1
        return [state[row + 4 * ((column + direction * row) % 4)]
                for column in range(4) for row in range(4)]

    @staticmethod
    def _mix_columns(state: list[int], *, inverse: bool = False) -> list[int]:
        matrix = ((14, 11, 13, 9), (9, 14, 11, 13), (13, 9, 14, 11), (11, 13, 9, 14)) if inverse else (
            (2, 3, 1, 1), (1, 2, 3, 1), (1, 1, 2, 3), (3, 1, 1, 2))
        result = []
        for column in range(4):
            values = state[4 * column:4 * column + 4]
            for row in matrix:
                value = 0
                for coefficient, byte in zip(row, values):
                    value ^= gf_multiply(coefficient, byte)
                result.append(value)
        return result

    def encrypt_block(self, block: bytes, key: bytes) -> bytes:
        validate_bytes(block, "Block", 16)
        keys = self.expand_key(key)
        state = self._add_round_key(list(block), keys[0])
        for round_number in range(1, 11):
            state = self._sub_bytes(state)
            state = self._shift_rows(state)
            if round_number != 10:
                state = self._mix_columns(state)
            state = self._add_round_key(state, keys[round_number])
        return bytes(state)

    def decrypt_block(self, block: bytes, key: bytes) -> bytes:
        validate_bytes(block, "Block", 16)
        keys = self.expand_key(key)
        state = self._add_round_key(list(block), keys[10])
        for round_number in range(9, -1, -1):
            state = self._shift_rows(state, inverse=True)
            state = self._sub_bytes(state, inverse=True)
            state = self._add_round_key(state, keys[round_number])
            if round_number != 0:
                state = self._mix_columns(state, inverse=True)
        return bytes(state)

    def encrypt(self, text: str, key: str) -> str:
        return self.encrypt_block(parse_hex(text), parse_hex(key, "Key")).hex()

    def decrypt(self, text: str, key: str) -> str:
        return self.decrypt_block(parse_hex(text), parse_hex(key, "Key")).hex()
