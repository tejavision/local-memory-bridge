import base64
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from local_memory_bridge.admin import backup_portable, restore_portable, export_plaintext
from local_memory_bridge.crypto import password_unpack
from local_memory_bridge.errors import VaultError
from local_memory_bridge.store import Vault


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.secret = os.urandom(32)
        self.v = Vault(self.root / "vault", self.secret)

    def tearDown(self):
        self.v.close()
        self.tmp.cleanup()

    def test_portable_backup_is_encrypted_and_wrong_password_fails(self):
        self.v.save("p", "RECOVERY_SYNTHETIC_MARKER")
        target = self.root / "portable.lmb"
        backup_portable(self.v, target, "twelve-plus-test-password")
        data = target.read_bytes()
        self.assertNotIn(self.secret, data)
        self.assertNotIn(b"RECOVERY_SYNTHETIC_MARKER", data)
        clear = password_unpack(data, "twelve-plus-test-password")
        self.assertEqual(clear[:36], b"LMD1" + self.secret)
        with self.assertRaises(VaultError):
            password_unpack(data, "incorrect-password")
        with self.assertRaises(VaultError):
            backup_portable(self.v, target, "twelve-plus-test-password")

    @unittest.skipUnless(os.name == "nt", "Windows DPAPI restore")
    def test_restore_preserves_tombstones_and_refuses_existing_destination(self):
        item = self.v.save("p", "deleted fixture", fingerprint="fp", origin="origin")
        self.v.forget("p", item["id"])
        kept = self.v.save("p", "restored fixture")
        target = self.root / "portable.lmb"
        backup_portable(self.v, target, "twelve-plus-test-password")
        destination = self.root / "restored"
        restored = restore_portable(target, destination, "twelve-plus-test-password")
        try:
            self.assertEqual(restored.get("p", kept["id"])["content"], "restored fixture")
            self.assertIsNone(restored.save("p", "deleted fixture", fingerprint="other", origin="origin"))
        finally:
            restored.close()
        with self.assertRaises(VaultError):
            restore_portable(target, destination, "twelve-plus-test-password")

    @unittest.skipIf(os.name == "nt", "non-Windows restore uses LMB_VAULT_KEY")
    def test_portable_restore_on_non_windows_requires_the_same_env_key(self):
        self.v.save("p", "PORTABLE_RESTORE_SYNTHETIC_MARKER")
        target = self.root / "portable.lmb"
        backup_portable(self.v, target, "twelve-plus-test-password")
        encoded = base64.b64encode(self.secret).decode()
        destination = self.root / "restored"
        with mock.patch.dict(os.environ, {"LMB_VAULT_KEY": encoded}):
            restored = restore_portable(target, destination, "twelve-plus-test-password")
            try:
                found = restored.search("p", "PORTABLE_RESTORE_SYNTHETIC_MARKER")
                self.assertEqual(found[0]["content"], "PORTABLE_RESTORE_SYNTHETIC_MARKER")
            finally:
                restored.close()
        self.assertFalse((destination / "vault.key").exists())

    @unittest.skipIf(os.name == "nt", "non-Windows restore uses LMB_VAULT_KEY")
    def test_portable_restore_rejects_missing_or_different_env_key_without_partial_directory(self):
        target = self.root / "portable.lmb"
        backup_portable(self.v, target, "twelve-plus-test-password")
        with mock.patch.dict(os.environ, {}, clear=True):
            missing = self.root / "missing-key"
            with self.assertRaises(VaultError) as ctx:
                restore_portable(target, missing, "twelve-plus-test-password")
            self.assertTrue(str(ctx.exception).startswith("portable_restore_requires_vault_key"))
            self.assertFalse(missing.exists())
        different = base64.b64encode(os.urandom(32)).decode()
        with mock.patch.dict(os.environ, {"LMB_VAULT_KEY": different}):
            other = self.root / "different-key"
            with self.assertRaises(VaultError) as ctx:
                restore_portable(target, other, "twelve-plus-test-password")
            self.assertTrue(str(ctx.exception).startswith("portable_restore_key_mismatch"))
            self.assertFalse(other.exists())

    def test_bad_backup_never_creates_a_destination(self):
        bad = self.root / "bad.lmb"
        bad.write_bytes(b"not a backup")
        destination = self.root / "new"
        with self.assertRaises(VaultError):
            restore_portable(bad, destination, "password")
        self.assertFalse(destination.exists())

    def test_restore_rejects_a_missing_tombstone_table(self):
        self.v.db.execute("DROP TABLE tombstones")
        target = self.root / "incomplete.lmb"
        backup_portable(self.v, target, "twelve-plus-test-password")
        destination = self.root / "rejected"
        with self.assertRaises(VaultError):
            restore_portable(target, destination, "twelve-plus-test-password")
        self.assertFalse(destination.exists())

    def test_plaintext_export_excludes_quarantine_and_internal_plans(self):
        self.v.save("p", "VISIBLE_SYNTHETIC_MARKER")
        self.v.save("p", "QUARANTINED_SYNTHETIC_MARKER", quarantine=True)
        self.v.save("p", "INTERNAL_PLAN_MARKER", kind="import_plan", quarantine=True)
        target = self.root / "export.jsonl"
        self.assertEqual(export_plaintext(self.v, "p", target), 1)
        data = target.read_text()
        self.assertIn("VISIBLE_SYNTHETIC_MARKER", data)
        self.assertNotIn("QUARANTINED_SYNTHETIC_MARKER", data)
        self.assertNotIn("INTERNAL_PLAN_MARKER", data)
        with self.assertRaises(VaultError):
            export_plaintext(self.v, "p", target)
