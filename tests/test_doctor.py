import base64
import contextlib
import io
import json
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from local_memory_bridge.cli import main
from local_memory_bridge.store import Vault


def run_doctor(argv):
    """Run doctor and return (exit code, parsed JSON result)."""
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = main(argv)
    return code, json.loads(out.getvalue())


def key_env(secret):
    return {"LMB_VAULT_KEY": base64.b64encode(secret).decode()}


def schema_check(result):
    return next(item for item in result["checks"] if item["check"] == "schema")


class DoctorTests(unittest.TestCase):
    def test_missing_vault_fails_and_is_not_created(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = Path(tmp) / "absent"
            with mock.patch.dict(os.environ, key_env(os.urandom(32)), clear=False):
                code, result = run_doctor(["--vault", str(vault), "doctor"])
            self.assertEqual(code, 1)
            self.assertFalse(result["ok"])
            self.assertFalse(vault.exists())

    def test_healthy_vault_reports_ok_and_exits_zero(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = Path(tmp)
            secret = os.urandom(32)
            with Vault(vault, secret):
                pass
            with mock.patch.dict(os.environ, key_env(secret), clear=False):
                code, result = run_doctor(["--vault", str(vault), "doctor"])
            self.assertEqual(code, 0)
            self.assertTrue(result["ok"])

    def test_doctor_creates_no_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = Path(tmp)
            secret = os.urandom(32)
            with Vault(vault, secret):
                pass
            before = sorted(os.listdir(vault))
            with mock.patch.dict(os.environ, key_env(secret), clear=False):
                code, _result = run_doctor(["--vault", str(vault), "doctor"])
            self.assertEqual(code, 0)
            self.assertEqual(sorted(os.listdir(vault)), before)

    def test_a_vault_path_with_a_hash_is_read(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = Path(tmp) / "a#b"
            secret = os.urandom(32)
            with Vault(vault, secret):
                pass
            with mock.patch.dict(os.environ, key_env(secret), clear=False):
                code, result = run_doctor(["--vault", str(vault), "doctor"])
            self.assertEqual(code, 0, result)
            self.assertEqual(schema_check(result)["status"], "OK")
            # The URI used to be cut at the #, which created an empty file named "a".
            self.assertFalse((Path(tmp) / "a").exists())

    @unittest.skipIf(sys.platform == "win32", "a Windows vault is opened with its own DPAPI key")
    def test_a_key_from_another_vault_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = Path(tmp)
            with Vault(vault, os.urandom(32)):
                pass
            with mock.patch.dict(os.environ, key_env(os.urandom(32)), clear=False):
                code, result = run_doctor(["--vault", str(vault), "doctor"])
            self.assertEqual(code, 1)
            self.assertIn("does not belong to this vault", schema_check(result)["detail"])

    def test_unsupported_schema_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = Path(tmp)
            secret = os.urandom(32)
            with Vault(vault, secret):
                pass
            with sqlite3.connect(vault / "memory.db") as db:
                db.execute("PRAGMA user_version=99")
            with mock.patch.dict(os.environ, key_env(secret), clear=False):
                code, result = run_doctor(["--vault", str(vault), "doctor"])
            self.assertEqual(code, 1)
            self.assertIn("unsupported schema version 99", schema_check(result)["detail"])

    def test_a_directory_without_a_vault_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, key_env(os.urandom(32)), clear=False):
                code, result = run_doctor(["--vault", tmp, "doctor"])
            self.assertEqual(code, 1)
            self.assertEqual(schema_check(result)["detail"], "memory.db is missing")

    def test_the_record_count_covers_only_the_selected_project(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = Path(tmp)
            secret = os.urandom(32)
            with Vault(vault, secret) as open_vault:
                open_vault.save("alpha", "the alpha project keeps one note", kind="note")
            with mock.patch.dict(os.environ, key_env(secret), clear=False):
                alpha_code, alpha = run_doctor(["--vault", str(vault), "--project", "alpha", "doctor"])
                beta_code, beta = run_doctor(["--vault", str(vault), "--project", "beta", "doctor"])
            self.assertEqual((alpha_code, beta_code), (0, 0))
            self.assertIn("1 record(s) in project alpha", schema_check(alpha)["detail"])
            self.assertIn("0 record(s) in project beta", schema_check(beta)["detail"])

    @unittest.skipIf(sys.platform == "win32", "the environment key is not read on Windows")
    def test_invalid_env_key_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = Path(tmp)
            with Vault(vault, os.urandom(32)):
                pass
            with mock.patch.dict(os.environ, {"LMB_VAULT_KEY": "not-base64"}, clear=False):
                code, result = run_doctor(["--vault", str(vault), "doctor"])
            self.assertEqual(code, 1)
            self.assertFalse(result["ok"])


if __name__ == "__main__":
    unittest.main()
