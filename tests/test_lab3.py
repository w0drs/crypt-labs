import contextlib
import io
import random
import unittest

from src import AES128Cipher, EncoderDecoderClass, GOST28147Cipher, RC4Cipher
from src.algorithms.aes import INV_SBOX, SBOX, gf_multiply
from src.algorithms.gost import TEST_SBOX
from src.console.app import main
from src.console.lab3 import CIPHERS, VECTORS
from src.tools.hex_data import parse_hex


class BlockCipherTests(unittest.TestCase):
    def test_published_vectors_both_directions(self):
        for name in ("gost", "aes"):
            vector, cipher = VECTORS[name], CIPHERS[name]()
            with self.subTest(algorithm=name):
                self.assertIsInstance(cipher, EncoderDecoderClass)
                self.assertEqual(cipher.encrypt(vector["plaintext"], vector["key"]), vector["ciphertext"])
                self.assertEqual(cipher.decrypt(vector["ciphertext"], vector["key"]), vector["plaintext"])

    def test_gost_additional_libgcl3_blocks(self):
        key = VECTORS["gost"]["key"]
        for plain, expected in (("0f0e0d0c0b0a0908", "1ec35709b3bc2ed1"),
                                ("1716151413121110", "e0d1f222652d5918")):
            self.assertEqual(GOST28147Cipher().encrypt(plain, key), expected)
            self.assertEqual(GOST28147Cipher().decrypt(expected, key), plain)
        self.assertTrue(all(sorted(row) == list(range(16)) for row in TEST_SBOX))

    def test_aes_nist_sp800_38a_ecb_vectors(self):
        cipher = AES128Cipher()
        key = "2b7e151628aed2a6abf7158809cf4f3c"
        for plain, expected in (
            ("6bc1bee22e409f96e93d7e117393172a", "3ad77bb40d7a3660a89ecaf32466ef97"),
            ("ae2d8a571e03ac9c9eb76fac45af8e51", "f5d3d58503b9699de785895a96fdbaaf"),
            ("30c81c46a35ce411e5fbc1191a0a52ef", "43b1cd7f598ece23881b00e3ed030688"),
            ("f69f2445df4f9b17ad2b417be66c3710", "7b0c785e27e8ad3f8223207104725dd4"),
        ):
            self.assertEqual(cipher.encrypt(plain, key), expected)
            self.assertEqual(cipher.decrypt(expected, key), plain)

    def test_aes_primitives_and_expansion(self):
        self.assertEqual(gf_multiply(0x57, 0x83), 0xC1)
        self.assertEqual(SBOX[0], 0x63)
        self.assertEqual(SBOX[0x53], 0xED)
        self.assertEqual([INV_SBOX[SBOX[i]] for i in range(256)], list(range(256)))
        cipher = AES128Cipher()
        keys = cipher.expand_key(bytes.fromhex(VECTORS["aes"]["key"]))
        self.assertEqual(len(keys), 11)
        self.assertEqual(keys[1].hex(), "d6aa74fdd2af72fadaa678f1d6ab76fe")
        self.assertEqual(keys[-1].hex(), "13111d7fe3944a17f307a78b4d2b30c5")
        state = list(range(16))
        self.assertEqual(cipher._shift_rows(cipher._shift_rows(state), inverse=True), state)
        self.assertEqual(cipher._mix_columns(cipher._mix_columns(state), inverse=True), state)

    def test_reversible_blocks_and_input_validation(self):
        rng = random.Random(3)
        for cipher, block_size, key_size in ((AES128Cipher(), 16, 16), (GOST28147Cipher(), 8, 32)):
            for _ in range(20):
                block, key = rng.randbytes(block_size), rng.randbytes(key_size)
                self.assertEqual(cipher.decrypt_block(cipher.encrypt_block(block, key), key), block)
            for operation in (cipher.encrypt_block, cipher.decrypt_block):
                for bad in (None, "00", bytearray(block_size), b"", bytes(block_size - 1), bytes(block_size + 1)):
                    with self.subTest(bad=bad), self.assertRaises(ValueError):
                        operation(bad, bytes(key_size))
                for bad in (None, "00", b"", bytes(key_size - 1), bytes(key_size + 1)):
                    with self.assertRaises(ValueError):
                        operation(bytes(block_size), bad)


class RC4Tests(unittest.TestCase):
    def test_rfc6229(self):
        cipher = RC4Cipher()
        key = bytes.fromhex("0102030405")
        gamma = cipher.keystream(key, 32)
        self.assertEqual(gamma[:16].hex(), VECTORS["rc4"]["ciphertext"])
        self.assertEqual(gamma[16:].hex(), "6982944f18fc82d589c403a47a0d0919")
        # Independent decryption of a known ciphertext, not just a round trip.
        self.assertEqual(cipher.crypt(gamma, key), bytes(32))

    def test_nonzero_known_message(self):
        # Widely published RC4 example: Key / Plaintext.
        cipher = RC4Cipher()
        self.assertEqual(cipher.crypt(b"Plaintext", b"Key").hex(), "bbf316e8d940af0ad3")
        self.assertEqual(cipher.crypt(bytes.fromhex("bbf316e8d940af0ad3"), b"Key"), b"Plaintext")

    def test_arbitrary_length_reset_and_chunks(self):
        cipher, key = RC4Cipher(), b"test key"
        for data in (b"", b"a", bytes(range(256)) * 4, "Привет, мир! 🙂".encode("utf-8")):
            encrypted = cipher.crypt(data, key)
            self.assertEqual(len(encrypted), len(data))
            self.assertEqual(cipher.crypt(encrypted, key), data)
            self.assertEqual(cipher.crypt(data, key), encrypted)
        stream = cipher.stream(key)
        first = bytes(next(stream) for _ in range(17))
        second = bytes(next(stream) for _ in range(31))
        self.assertEqual(first + second, cipher.keystream(key, 48))

    def test_invalid_inputs(self):
        cipher = RC4Cipher()
        for key in (None, "key", b"", bytes(257)):
            with self.assertRaises(ValueError):
                cipher.crypt(b"", key)
        for size in (-1, True, 1.5, "16"):
            with self.assertRaises(ValueError):
                cipher.keystream(b"Key", size)
        for size in (1, 256):
            self.assertEqual(len(cipher.keystream(bytes(size), 2)), 2)

    def test_reused_gamma(self):
        cipher = RC4Cipher()
        m1, m2, key = b"attack at dawn", b"retreat at six", b"same key"
        c1, c2 = cipher.crypt(m1, key), cipher.crypt(m2, key)
        xor = lambda a, b: bytes(x ^ y for x, y in zip(a, b))
        self.assertEqual(xor(c1, c2), xor(m1, m2))
        self.assertEqual(xor(xor(c1, c2), m1), m2)


class Lab3ConsoleTests(unittest.TestCase):
    def run_app(self, *args):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = main(list(args))
        return code, stdout.getvalue(), stderr.getvalue()

    def test_demos(self):
        for algorithm in CIPHERS:
            code, output, error = self.run_app(algorithm, "demo")
            self.assertEqual(code, 0, error)
            self.assertIn("Vector matches: True", output)
            self.assertIn("Dk(Ek(m)) == m: True", output)

    def test_encrypt_decrypt_check(self):
        for algorithm, vector in VECTORS.items():
            for action, data, expected in (("encrypt", vector["plaintext"], vector["ciphertext"]),
                                           ("decrypt", vector["ciphertext"], vector["plaintext"])):
                code, output, error = self.run_app(algorithm, action, "--text", data, "--key", vector["key"])
                self.assertEqual((code, output.strip(), error), (0, expected, ""))
            code, output, error = self.run_app(algorithm, "check", "--text", vector["plaintext"].upper(),
                                               "--key", vector["key"], "--expected", vector["ciphertext"].upper())
            self.assertEqual(code, 0, error)
            self.assertIn("Vector matches: True", output)
            code, output, error = self.run_app(algorithm, "check", "--text", vector["plaintext"],
                                               "--key", vector["key"], "--expected", "00")
            self.assertEqual(code, 1, error)
            self.assertIn("Vector matches: False", output)

    def test_hex_validation_and_invalid_options(self):
        for value in (None, 0, "0", "0x12", "00 11", "gg", "00\n0"):
            with self.assertRaises(ValueError):
                parse_hex(value)
        self.assertEqual(parse_hex(""), b"")
        for args in (("aes", "avalanche"), ("rc4", "check", "--rounds", "8"),
                     ("gost", "check", "--original-length", "8"), ("caesar", "demo"),
                     ("aes", "decrypt", "--expected", "00"), ("aes", "demo", "--text", "00"),
                     ("aes", "encrypt", "--text", "xyz", "--key", "00")):
            code, _, error = self.run_app(*args)
            self.assertEqual(code, 2)
            self.assertIn("Error:", error)


if __name__ == "__main__":
    unittest.main()
