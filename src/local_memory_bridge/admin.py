"""User-side recovery/export. None of these operations is an MCP tool."""

import hashlib
import json
import math
import os
from pathlib import Path
import sqlite3

from .adapters import MAX_INPUT, MAX_LINE
from .crypto import Cipher, password_pack, password_unpack
from .errors import VaultError
from .imports import sanitize
from .keys import install_key, require_matching_env_key, restrict_directory
from .store import KINDS, SCHEMA, STATUSES, Vault, valid_timestamp, validate_layout

EXPORT_VERSION = 1
EXPORT_KINDS = KINDS - {"import_plan"}
EXPORT_KEYS = frozenset(
    "id revision project content kind client status evidence_ids supersedes meta created_at quarantined".split()
)
_FP_KEYS = ("id", "revision", "kind", "content", "client", "status", "created_at", "meta")


def _write_new(target, data):
    try:
        fd = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError as exc:
        raise VaultError("target_exists") from exc
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def backup_portable(vault, target, password):
    payload = b"LMD1" + vault.secret + vault.serialized()
    if len(payload) > 384 * 1024 * 1024:
        raise VaultError("portable_backup_limit")
    _write_new(target, password_pack(payload, password))


def restore_portable(source, destination, password):
    source, destination = Path(source), Path(destination)
    if destination.exists():
        raise VaultError("restore_destination_exists")
    if source.stat().st_size > 512 * 1024 * 1024:
        raise VaultError("portable_backup_limit")
    payload = password_unpack(source.read_bytes(), password)
    if not payload.startswith(b"LMD1") or len(payload) < 136:
        raise VaultError("invalid_backup_payload")
    secret, db_bytes = payload[4:36], payload[36:]
    check = sqlite3.connect(":memory:")
    try:
        if not db_bytes.startswith(b"SQLite format 3\0") or len(db_bytes) < 100:
            raise VaultError("invalid_backup_database")
        # SQLite deserialize requires rollback-mode header bytes for an in-memory image.
        # The backup API already folded committed WAL pages into this complete image.
        check.deserialize(db_bytes[:18] + b"\x01\x01" + db_bytes[20:])
        check.execute("PRAGMA query_only=ON")
        version = check.execute("PRAGMA user_version").fetchone()[0]
        if version not in (1, SCHEMA):
            raise VaultError("unsupported_schema")
        validate_layout(check)
        if check.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise VaultError("invalid_backup_database")
        row = check.execute("SELECT v FROM meta WHERE k='check'").fetchone()
        if not row or Cipher(secret).open(row[0], b"lmb-check-v1") != {"schema": version}:
            raise VaultError("backup_authentication_failed")
    except sqlite3.Error as exc:
        raise VaultError("invalid_backup_database") from exc
    finally:
        check.close()
    # On non-Windows the vault key comes from LMB_VAULT_KEY. Check it before
    # creating the destination so a missing or different key leaves no folder.
    require_matching_env_key(secret)
    try:
        destination.mkdir(mode=0o700)
    except FileExistsError as exc:
        raise VaultError("restore_destination_exists") from exc
    try:
        restrict_directory(destination)
        if os.name == "nt":
            install_key(destination, secret)
        _write_new(destination / "memory.db", db_bytes)
        return Vault(destination, secret)
    except BaseException:
        # Only known files in the directory created exclusively by this call.
        for name in ("memory.db-wal", "memory.db-shm", "memory.db", "vault.key", ".startup.lock"):
            (destination / name).unlink(missing_ok=True)
        destination.rmdir()
        raise


def export_plaintext(vault, project, target, include_quarantine=False):
    records = list(vault.iter_records(project, include_quarantine=include_quarantine))
    rows = [x for x in records if x["kind"] != "import_plan"]
    encoded = "".join(json.dumps(x, ensure_ascii=False) + "\n" for x in rows).encode()
    _write_new(target, encoded)
    return len(rows)


def _reject_json_constant(_value):
    raise ValueError("invalid_json_constant")


def _reject_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate_json_key")
        result[key] = value
    return result


def _validate_json_value(root, max_depth=32):
    stack = [(root, 0)]
    while stack:
        value, depth = stack.pop()
        if depth > max_depth:
            raise VaultError("invalid_export_file")
        if isinstance(value, str):
            try:
                value.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise VaultError("invalid_export_file") from exc
        elif isinstance(value, float) and not math.isfinite(value):
            raise VaultError("invalid_export_file")
        elif isinstance(value, dict):
            stack.extend((x, depth + 1) for pair in value.items() for x in pair)
        elif isinstance(value, list):
            stack.extend((item, depth + 1) for item in value)


def _nonempty_str(value, limit):
    return isinstance(value, str) and bool(value.strip()) and len(value) <= limit


def _parse_export_row(row):
    if not isinstance(row, dict):
        raise VaultError("invalid_export_record")
    if "export_version" in row and (
        type(row["export_version"]) is not int or row["export_version"] != EXPORT_VERSION
    ):
        raise VaultError("unsupported_export_version")
    if set(row) - {"export_version"} != EXPORT_KEYS:
        raise VaultError("invalid_export_record")

    meta, evidence, supersedes = row["meta"], row["evidence_ids"], row["supersedes"]
    if (
        not _nonempty_str(row["id"], 256)
        or type(row["revision"]) is not int
        or row["revision"] < 1
        or not _nonempty_str(row["project"], 2048)
        or not isinstance(row["kind"], str)
        or row["kind"] not in EXPORT_KINDS
        or not _nonempty_str(row["content"], 100000)
        or not _nonempty_str(row["client"], 256)
        or not isinstance(row["status"], str)
        or row["status"] not in STATUSES
        or not valid_timestamp(row["created_at"])
        or not isinstance(row["quarantined"], bool)
        or not isinstance(meta, dict)
        or (
            "timestamp" in meta
            and meta["timestamp"] is not None
            and type(meta["timestamp"]) not in (int, float, str)
        )
        or not isinstance(evidence, list)
        or len(evidence) > 1000
        or not all(_nonempty_str(item, 256) for item in evidence)
        or (supersedes is not None and not _nonempty_str(supersedes, 256))
    ):
        raise VaultError("invalid_export_record")

    cleaned, sensitive = sanitize(row["content"])
    if not cleaned.strip() or len(cleaned) > 100000:
        raise VaultError("invalid_export_record")
    entry = {
        **row,
        "content": cleaned,
        "quarantined": row["quarantined"] or sensitive,
        "evidence_ids": list(evidence),
    }
    canonical = json.dumps(
        {k: entry[k] for k in _FP_KEYS}, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    )
    entry["fingerprint"] = "export-v1:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return entry


def _read_export_records(source):
    source = Path(source)
    if source.is_symlink():
        raise VaultError("source_symlink_not_allowed")
    if not source.exists() or not source.is_file():
        raise VaultError("source_unavailable")
    if source.stat().st_size > MAX_INPUT:
        raise VaultError("input_limit")

    parsed, seen_quarantine, total = [], {}, 0
    with source.open("rb") as stream:
        while raw_line := stream.readline(MAX_LINE + 1):
            total += len(raw_line)
            if len(raw_line) > MAX_LINE or total > MAX_INPUT:
                raise VaultError("input_limit")
            if not raw_line.strip():
                continue
            try:
                row = json.loads(
                    raw_line.decode("utf-8"),
                    parse_constant=_reject_json_constant,
                    object_pairs_hook=_reject_duplicate_keys,
                )
            except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
                raise VaultError("invalid_export_file") from exc
            _validate_json_value(row)
            entry = _parse_export_row(row)
            prev = seen_quarantine.get(entry["fingerprint"])
            if prev is not None and prev != entry["quarantined"]:
                raise VaultError("invalid_export_record")
            seen_quarantine[entry["fingerprint"]] = entry["quarantined"]
            parsed.append(entry)
    return parsed


def _get_if_available(vault, project, rid, *, include_quarantine=False):
    try:
        return vault.get(project, rid, include_quarantine=include_quarantine)
    except VaultError as exc:
        if str(exc) == "record_unavailable":
            return None
        raise


def _resolve_visible_ref(vault, project, ref, id_map):
    if ref is None:
        return None
    if ref in id_map:
        return id_map[ref]
    existing = _get_if_available(vault, project, ref)
    return existing["id"] if existing is not None else None


def import_plaintext(vault, project, source):
    vault.scope(project)
    records = _read_export_records(source)
    counts = {"imported": 0, "skipped_duplicate": 0, "quarantined": 0, "forgotten": 0}
    id_map = {}

    with vault.transaction():
        for entry in records:
            row_id = entry["id"]
            existing = _get_if_available(vault, project, row_id, include_quarantine=True)
            if existing is not None and all(existing[k] == entry[k] for k in _FP_KEYS[2:]):
                if entry["quarantined"] and not existing["quarantined"]:
                    raise VaultError("invalid_export_record")
                if not existing["quarantined"]:
                    id_map[row_id] = existing["id"]
                counts["skipped_duplicate"] += 1
                continue

            evidence = [
                r
                for ref in entry["evidence_ids"]
                if (r := _resolve_visible_ref(vault, project, ref, id_map)) is not None
            ]
            supersedes = _resolve_visible_ref(vault, project, entry["supersedes"], id_map)

            changes = vault.db.total_changes
            item = vault.save(
                project,
                entry["content"],
                kind=entry["kind"],
                client=entry["client"],
                fingerprint=entry["fingerprint"],
                origin=row_id,
                quarantine=entry["quarantined"],
                evidence_ids=evidence or None,
                supersedes=supersedes,
                meta=entry["meta"],
                created_at=entry["created_at"],
                status=entry["status"],
            )
            if item is None:
                counts["forgotten"] += 1
            elif vault.db.total_changes == changes:
                if entry["quarantined"] and not item["quarantined"]:
                    raise VaultError("invalid_export_record")
                if not item["quarantined"]:
                    id_map[row_id] = item["id"]
                counts["skipped_duplicate"] += 1
            else:
                if not item["quarantined"]:
                    id_map[row_id] = item["id"]
                counts["imported"] += 1
                counts["quarantined"] += int(item["quarantined"])
    return counts
