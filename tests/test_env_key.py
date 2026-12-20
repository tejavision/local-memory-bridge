import base64
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from local_memory_bridge.errors import VaultError
from local_memory_bridge.keys import load_key


@unittest.skipIf(os.name == "nt", "env key is the non-Windows path; DPAPI stays mandatory on Windows")
class EnvKeyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.vault = Path(self.tmp.name) / "vault"
        self.secret = os.urandom(32)
        self.encoded = base64.b64encode(self.secret).decode()

    def tearDown(self):
        self.tmp.cleanup()

    def test_env_key_loads_and_creates_vault_dir_without_key_file(self):
        with mock.patch.dict(os.environ, {"LMB_VAULT_KEY": self.encoded}):
            self.assertEqual(load_key(self.vault, create=True), self.secret)
        self.assertTrue(self.vault.is_dir())
        self.assertFalse((self.vault / "vault.key").exists())

    def test_missing_env_key_still_refuses(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(VaultError):
                load_key(self.vault, create=True)

    def test_invalid_base64_rejected(self):
        with mock.patch.dict(os.environ, {"LMB_VAULT_KEY": "not-base64!!"}):
            with self.assertRaises(VaultError) as ctx:
                load_key(self.vault, create=True)
        self.assertTrue(str(ctx.exception).startswith("invalid_env_key_not_base64"))

    def test_urlsafe_key_is_rejected_and_the_error_says_what_is_expected(self):
        # A urlsafe key only differs from the standard one when it contains - or _, so pin such a key.
        secret = bytes([0xFB, 0xFF] + [0x00] * 30)
        urlsafe = base64.urlsafe_b64encode(secret).decode()
        self.assertTrue(set(urlsafe) & set("-_"), "the fixture must exercise the urlsafe alphabet")
        self.assertEqual(base64.urlsafe_b64decode(urlsafe), secret)
        with mock.patch.dict(os.environ, {"LMB_VAULT_KEY": urlsafe}):
            with self.assertRaises(VaultError) as ctx:
                load_key(self.vault, create=True)
        message = str(ctx.exception)
        self.assertTrue(message.startswith("invalid_env_key_not_base64"))
        self.assertIn("standard base64", message)
        self.assertIn("urlsafe", message)

    def test_the_standard_encoding_of_the_same_key_is_accepted(self):
        secret = bytes([0xFB, 0xFF] + [0x00] * 30)
        standard = base64.b64encode(secret).decode()
        self.assertIn("+", standard)
        with mock.patch.dict(os.environ, {"LMB_VAULT_KEY": standard}):
            self.assertEqual(load_key(self.vault, create=True), secret)

    def test_wrong_length_rejected(self):
        short = base64.b64encode(os.urandom(16)).decode()
        with mock.patch.dict(os.environ, {"LMB_VAULT_KEY": short}):
            with self.assertRaises(VaultError) as ctx:
                load_key(self.vault, create=True)
        self.assertEqual(str(ctx.exception), "invalid_env_key_length")


if __name__ == "__main__":
    unittest.main()
