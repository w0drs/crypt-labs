import contextlib
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from src.console.app import main

try:
    from src.hybrid import HybridError, decrypt_document, encrypt_document, generate_keys
except ModuleNotFoundError as error:
    if error.name != "cryptography":
        raise
    raise unittest.SkipTest("Install requirements-lab4.txt to test Lab 4") from error


class HybridTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        root = Path(temp.name)
        cls.password = b"test-only passphrase"
        cls.public, cls.private = root / "public.pem", root / "private.pem"
        cls.other_private = root / "other-private.pem"
        cls.fingerprint = generate_keys(cls.public, cls.private, cls.password)
        generate_keys(root / "other-public.pem", cls.other_private, cls.password, bits=2048)

    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.source = self.root / "Документ.bin"
        self.data = bytes(range(256)) + b"\x00\xff"
        self.source.write_bytes(self.data)
        self.package, self.output = self.root / "package.zip", self.root / "restored.bin"
        encrypt_document(self.source, self.public, self.package)

    def entries(self, path=None):
        with ZipFile(path or self.package) as archive:
            return {name: archive.read(name) for name in archive.namelist()}

    def write_altered(self, name, data):
        entries = self.entries()
        entries[name] = data
        altered = self.root / "altered.zip"
        with ZipFile(altered, "w") as archive:
            for entry, content in entries.items():
                archive.writestr(entry, content)
        return altered

    def reject(self, package, message, *, key=None, password=None):
        with self.assertRaisesRegex(HybridError, message):
            decrypt_document(package, key or self.private, self.output,
                             self.password if password is None else password)
        self.assertFalse(self.output.exists())

    def test_round_trip_and_package_contents(self):
        decrypt_document(self.package, self.private, self.output, self.password)
        self.assertEqual(self.output.read_bytes(), self.data)
        entries = self.entries()
        self.assertEqual(set(entries), {"metadata.json", "encrypted_key.bin", "ciphertext.bin"})
        self.assertTrue(self.private.read_bytes().startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----"))
        self.assertTrue(self.public.read_bytes().startswith(b"-----BEGIN PUBLIC KEY-----"))
        metadata = json.loads(entries["metadata.json"])
        self.assertEqual(metadata["filename"], self.source.name)
        self.assertEqual(metadata["recipient_sha256"], self.fingerprint)
        self.assertEqual(len(bytes.fromhex(metadata["nonce"])), 12)
        self.assertEqual(len(entries["encrypted_key.bin"]), 384)
        self.assertEqual(len(entries["ciphertext.bin"]), len(self.data) + 16)

    def test_tampered_ciphertext_and_tag(self):
        original = self.entries()["ciphertext.bin"]
        for index in (0, len(original) - 1):
            with self.subTest(index=index):
                modified = bytearray(original)
                modified[index] ^= 1
                self.reject(self.write_altered("ciphertext.bin", modified), "GCM authentication failed")

    def test_metadata_is_authenticated(self):
        metadata = json.loads(self.entries()["metadata.json"])
        metadata["filename"] = "different.bin"
        modified = self.write_altered("metadata.json", json.dumps(metadata).encode("utf-8"))
        self.reject(modified, "GCM authentication failed")

    def test_wrong_recipient_and_password(self):
        self.reject(self.package, "Wrong recipient key", key=self.other_private)
        self.reject(self.package, "wrong password or invalid key", password=b"wrong")

    def test_repeated_encryption(self):
        second = self.root / "second.zip"
        encrypt_document(self.source, self.public, second)
        first_entries, second_entries = self.entries(), self.entries(second)
        self.assertNotEqual(first_entries["ciphertext.bin"], second_entries["ciphertext.bin"])
        self.assertNotEqual(json.loads(first_entries["metadata.json"])["nonce"],
                            json.loads(second_entries["metadata.json"])["nonce"])
        self.assertNotEqual(self.package.read_bytes(), second.read_bytes())
        decrypt_document(second, self.private, self.output, self.password)
        self.assertEqual(self.output.read_bytes(), self.data)

    def test_empty_document_and_existing_destination(self):
        self.source.write_bytes(b"")
        second = self.root / "empty.zip"
        encrypt_document(self.source, self.public, second)
        decrypt_document(second, self.private, self.output, self.password)
        self.assertEqual(self.output.read_bytes(), b"")
        self.output.write_bytes(b"keep")
        with self.assertRaises(FileExistsError):
            decrypt_document(second, self.private, self.output, self.password)
        self.assertEqual(self.output.read_bytes(), b"keep")

    def test_demo_preserves_artifacts_without_keys(self):
        from scripts.demo_lab4 import create_run_directory, run_demo

        source = self.root / "input.txt"
        source.write_bytes(b"first line\r\nsecond line\n")
        output_dir = self.root / "results"
        with contextlib.redirect_stdout(io.StringIO()) as stdout:
            work = run_demo(source, output_dir=output_dir)
        self.assertIn(str(work), stdout.getvalue())
        self.assertEqual(work.parent, output_dir.resolve())
        self.assertEqual({path.name for path in work.iterdir()}, {
            "document.zip", "ciphertext.txt", "restored.txt", "second.zip", "tampered.zip",
        })
        self.assertEqual((work / "restored.txt").read_bytes(), source.read_bytes())
        ciphertext = bytes.fromhex((work / "ciphertext.txt").read_text(encoding="ascii"))
        self.assertEqual(ciphertext, self.entries(work / "document.zip")["ciphertext.bin"])
        self.assertNotEqual(work, create_run_directory(output_dir))
        self.assertTrue((work / "document.zip").is_file())

    def test_bad_zip_and_extra_entry(self):
        invalid = self.root / "invalid.zip"
        invalid.write_bytes(b"not a ZIP")
        self.reject(invalid, "Invalid ZIP")
        altered = self.write_altered("../unexpected", b"extra")
        self.reject(altered, "Unexpected or duplicate ZIP entries")
        self.assertFalse((self.root.parent / "unexpected").exists())

    def test_cli_round_trip_and_error(self):
        public, private = self.root / "cli.pub.pem", self.root / "cli.pem"
        package = self.root / "cli.zip"
        stdout, stderr = io.StringIO(), io.StringIO()
        receive = ["hybrid", "decrypt", "--input", str(package), "--private", str(private), "--output", str(self.output)]
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            with patch("src.console.lab4.getpass", return_value=self.password.decode()):
                self.assertEqual(main(["hybrid", "keygen", "--public", str(public), "--private", str(private), "--bits", "2048"]), 0)
            self.assertEqual(main(["hybrid", "encrypt", "--input", str(self.source), "--public", str(public), "--output", str(package)]), 0)
            with patch("src.console.lab4.getpass", return_value="wrong"):
                self.assertEqual(main(receive), 2)
                self.assertFalse(self.output.exists())
            with patch("src.console.lab4.getpass", return_value=self.password.decode()):
                self.assertEqual(main(receive), 0)
        self.assertIn("GCM verified", stdout.getvalue())
        self.assertIn("wrong password", stderr.getvalue())
        self.assertEqual(self.output.read_bytes(), self.data)
