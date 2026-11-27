"""Reproducible lab 3 demonstrations; all constants are external test vectors."""

from ..algorithms import AES128Cipher, GOST28147Cipher, RC4Cipher


# GOST: first ECB block of libgcl3 vector, reproduced in PyGOST test_gost28147.py.
# AES: FIPS 197, Appendix C.1 (2001). RC4: RFC 6229, 40-bit key, offset 0.
VECTORS = {
    "gost": {
        "key": "0475f6e05038fbfad2c7c390edb3ca3d1547124291ae1e8a2f79cd9ed2bcefbd",
        "plaintext": "0706050403020100",
        "ciphertext": "4b8c4c9815f24aea",
        "source": "https://github.com/mosquito/pygost/blob/master/pygost/test_gost28147.py (ECBTest.test_gcl)",
    },
    "aes": {
        "key": "000102030405060708090a0b0c0d0e0f",
        "plaintext": "00112233445566778899aabbccddeeff",
        "ciphertext": "69c4e0d86a7b0430d8cdb78070b4c55a",
        "source": "https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.197.pdf (Appendix C.1)",
    },
    "rc4": {
        "key": "0102030405",
        "plaintext": "00000000000000000000000000000000",
        "ciphertext": "b2396305f03dc027ccc3524a0a1118a8",
        "source": "https://www.rfc-editor.org/rfc/rfc6229#section-2 (40-bit key, offset 0)",
    },
}

CIPHERS = {"gost": GOST28147Cipher, "aes": AES128Cipher, "rc4": RC4Cipher}


def describe(algorithm: str) -> None:
    if algorithm == "gost":
        print("GOST 28147-89; S-box: id-Gost28147-89-TestParamSet")
        print("32-bit words: little-endian; input N1 || N2; output N2 || N1 after 32 swaps")
    elif algorithm == "aes":
        print("AES-128; State[row, column] = block[row + 4 * column]; no padding")
    else:
        print("RC4; KSA + PRGA; no nonce/IV; drop=0; generator reset for every operation")


def demo(algorithm: str) -> int:
    vector = VECTORS[algorithm]
    cipher = CIPHERS[algorithm]()
    describe(algorithm)
    print(f"Source: {vector['source']}")
    print(f"Key: {vector['key']}")
    print(f"Plaintext: {vector['plaintext']}")
    if algorithm == "rc4":
        print(f"Keystream (first 16 bytes): {cipher.keystream(bytes.fromhex(vector['key']), 16).hex()}")
    encrypted = cipher.encrypt(vector["plaintext"], vector["key"])
    decrypted = cipher.decrypt(encrypted, vector["key"])
    vector_ok = encrypted == vector["ciphertext"]
    restored_ok = bytes.fromhex(decrypted) == bytes.fromhex(vector["plaintext"])
    print(f"Expected: {vector['ciphertext']}")
    print(f"Computed: {encrypted}")
    print(f"Vector matches: {vector_ok}")
    print(f"Decrypted: {decrypted}")
    print(f"Dk(Ek(m)) == m: {restored_ok}")
    return 0 if vector_ok and restored_ok else 1
