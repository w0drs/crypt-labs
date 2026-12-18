import contextlib
import io
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from src.console.app import main

try:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, rsa
    from src.rsa_signature import generate_keys, load_private_key, load_public_key, sign, verify
except ModuleNotFoundError as error:
    if error.name != "cryptography":
        raise
    raise unittest.SkipTest("Install requirements-lab4.txt to test Lab 5") from error


class SignatureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        cls.public_path = Path(folder.name) / "signer.pub.pem"
        cls.private_path = Path(folder.name) / "signer.pem"
        cls.password = b"test-only passphrase"
        generate_keys(cls.public_path, cls.private_path, cls.password)
        cls.private_key = load_private_key(cls.private_path, cls.password)
        cls.public_key = load_public_key(cls.public_path)
        cls.message = b"Meet at 10:00."
        cls.signature = sign(cls.message, cls.private_key)

    def test_pem_formats_and_default_size(self):
        self.assertTrue(self.private_path.read_bytes().startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----"))
        self.assertTrue(self.public_path.read_bytes().startswith(b"-----BEGIN PUBLIC KEY-----"))
        self.assertEqual(self.public_key.key_size, 3072)
        self.assertEqual(len(self.signature), 384)
        with self.assertRaisesRegex(ValueError, "wrong password"):
            load_private_key(self.private_path, b"incorrect")

    def test_pss_interoperability_without_prehashed(self):
        sha256 = hashes.SHA256()
        pss = padding.PSS(mgf=padding.MGF1(sha256), salt_length=32)
        # The library hashes the original bytes itself in these calls.
        self.public_key.verify(self.signature, self.message, pss, sha256)
        signature = self.private_key.sign(self.message, pss, sha256)
        self.assertTrue(verify(self.message, signature, self.public_key))

    def test_original_and_single_bit_change(self):
        self.assertTrue(verify(self.message, self.signature, self.public_key))
        changed = self.message.replace(b"10", b"11")
        self.assertFalse(verify(changed, self.signature, self.public_key))

    def test_modified_truncated_and_empty_signatures(self):
        modified = bytes([self.signature[0] ^ 1]) + self.signature[1:]
        for signature in (modified, self.signature[:-1], b""):
            with self.subTest(length=len(signature)):
                self.assertFalse(verify(self.message, signature, self.public_key))

    def test_wrong_public_key_of_same_size(self):
        other = rsa.generate_private_key(public_exponent=65537, key_size=3072).public_key()
        self.assertFalse(verify(self.message, self.signature, other))

    def test_pss_randomizes_signatures(self):
        second = sign(self.message, self.private_key)
        self.assertNotEqual(second, self.signature)
        self.assertTrue(verify(self.message, second, self.public_key))

    def test_key_size_limits_and_no_overwrite(self):
        with TemporaryDirectory() as folder:
            public = Path(folder) / "public.pem"
            private = Path(folder) / "private.pem"
            with self.assertRaisesRegex(ValueError, "at least 2048"):
                generate_keys(public, private, self.password, bits=1024)
            self.assertFalse(public.exists())
            self.assertFalse(private.exists())
            public.touch()
            with self.assertRaises(FileExistsError):
                generate_keys(public, private, self.password, bits=2048)
            self.assertEqual(public.read_bytes(), b"")
            self.assertFalse(private.exists())

    def test_cli_sign_verify_and_exit_statuses(self):
        with TemporaryDirectory() as folder, contextlib.redirect_stdout(io.StringIO()) as stdout:
            public = str(Path(folder) / "signer.pub.pem")
            private = str(Path(folder) / "signer.pem")
            message = Path(folder) / "document.txt"
            message.write_bytes(self.message)
            signature = Path(folder) / "signature.bin"
            with patch("src.console.lab5.getpass", return_value=self.password.decode("ascii")):
                self.assertEqual(main(["signature", "keygen", "--public", public, "--private", private, "--bits", "2048"]), 0)
                sign_args = ["signature", "sign", "--input", str(message), "--private", private, "--output", str(signature)]
                self.assertEqual(main(sign_args), 0)
                original_signature = signature.read_bytes()
                self.assertEqual(len(original_signature), 256)
                with contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(main(sign_args), 2)
                self.assertEqual(signature.read_bytes(), original_signature)
            verify_args = ["signature", "verify", "--input", str(message), "--public", public, "--signature", str(signature)]
            self.assertEqual(main(verify_args), 0)
            message.write_bytes(self.message.replace(b"10", b"11"))
            self.assertEqual(main(verify_args), 1)
            self.assertIn("Signature valid: True", stdout.getvalue())
            self.assertIn("Signature valid: False", stdout.getvalue())
            signature.unlink()
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main(verify_args), 2)


if __name__ == "__main__":
    unittest.main()
