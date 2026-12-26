"""Vaults indexed by a release with older normalization rules are reindexed once on open."""

from pathlib import Path
import re
import sqlite3
import tempfile
import unicodedata
import unittest
from unittest import mock

from local_memory_bridge import store
from local_memory_bridge.errors import VaultError
from local_memory_bridge.store import Vault

SECRET = b"r" * 32


def normalize_0_1_2(text):
    text = unicodedata.normalize("NFKC", text).casefold()
    return "".join(c for c in text if not unicodedata.combining(c) and c != "ـ")


def tokens_0_1_2(text):
    return set(re.findall(r"[^\W_]+(?:_[^\W_]+)*", normalize_0_1_2(text)))


class ReindexTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name) / "vault"
        with mock.patch.object(store, "tokens", tokens_0_1_2), Vault(self.path, SECRET) as old:
            self.visible = old.save("p", "قاعدة البيانات أساسية")["id"]
            self.hidden = old.save("p", "قاعدة سرية", quarantine=True)["id"]
            old.save("p", "قاعدة plan", kind="import_plan")
            old.save("other", "قاعدة منفصلة")
            old.db.execute("DELETE FROM meta WHERE k='index'")

    def test_old_records_are_found_by_either_spelling(self):
        with Vault(self.path, SECRET) as vault:
            for word in ("قاعدة", "قاعده", "أساسية", "اساسيه", "البيانات"):
                with self.subTest(word=word):
                    self.assertEqual([x["id"] for x in vault.search("p", word)], [self.visible])

    def test_quarantined_records_stay_out_of_the_index(self):
        with Vault(self.path, SECRET) as vault:
            self.assertEqual(vault.search("p", "سرية"), [])
            rows = vault.db.execute("SELECT COUNT(*) FROM terms WHERE rid=?", (self.hidden,)).fetchone()
            self.assertEqual(rows[0], 0)

    def test_reindex_runs_only_once(self):
        Vault(self.path, SECRET).close()
        with mock.patch.object(store, "tokens", side_effect=AssertionError("reindexed again")):
            Vault(self.path, SECRET).close()

    def test_failed_reindex_leaves_the_old_index_intact(self):
        def terms():
            db = sqlite3.connect(self.path / "memory.db")
            try:
                return sorted(db.execute("SELECT scope,term,rid FROM terms").fetchall())
            finally:
                db.close()

        before = terms()
        with mock.patch.object(store, "tokens", side_effect=VaultError("synthetic_failure")):
            with self.assertRaisesRegex(VaultError, "synthetic_failure"):
                Vault(self.path, SECRET)
        self.assertEqual(terms(), before)
        with Vault(self.path, SECRET) as vault:
            self.assertEqual(len(vault.search("p", "قاعدة")), 1)

    def test_one_damaged_record_does_not_lock_the_vault(self):
        db = sqlite3.connect(self.path / "memory.db")
        with db:
            other = "SELECT id FROM records WHERE id NOT IN (?,?) AND quarantine=0 LIMIT 1"
            damaged = db.execute(other, (self.visible, self.hidden)).fetchone()[0]
            db.execute("UPDATE records SET payload=zeroblob(64) WHERE id=?", (damaged,))
        db.close()
        with Vault(self.path, SECRET) as vault:
            self.assertEqual([x["id"] for x in vault.search("p", "قاعدة")], [self.visible])


if __name__ == "__main__":
    unittest.main()
