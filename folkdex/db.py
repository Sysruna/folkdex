# SPDX-License-Identifier: Apache-2.0
"""Thread-safe SQLite WAL storage + Crypto-Shredded RFC 8785 HMAC Audit Chain."""
from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import math
import os
import sqlite3
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Iterator

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS persons (
    person_id TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    sex TEXT CHECK (sex IN ('M', 'F', 'X', 'U')) DEFAULT 'U',
    birth_year INTEGER,
    cohort_scope TEXT NOT NULL DEFAULT 'personal_household'
        CHECK (cohort_scope IN ('personal_household', 'business_crm')),
    is_self INTEGER NOT NULL DEFAULT 0 CHECK (is_self IN (0, 1)),
    custom_honorific TEXT,
    cloud_egress_consented INTEGER NOT NULL DEFAULT 0 CHECK (cloud_egress_consented IN (0, 1)),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_persons_single_self
    ON persons(is_self) WHERE is_self = 1;

CREATE TABLE IF NOT EXISTS person_fields (
    field_id TEXT PRIMARY KEY,
    person_id TEXT NOT NULL REFERENCES persons(person_id) ON DELETE CASCADE,
    field_type TEXT NOT NULL,
    field_label TEXT DEFAULT '',
    field_value TEXT,
    vault_ref TEXT,
    sensitivity TEXT NOT NULL DEFAULT 'private'
        CHECK (sensitivity IN ('shareable', 'household', 'private', 'restricted', 'vault_ref')),
    source_taint TEXT NOT NULL DEFAULT 'owner_verified'
        CHECK (source_taint IN ('owner_verified', 'imported_vcard', 'external_untrusted')),
    is_primary INTEGER NOT NULL DEFAULT 0 CHECK (is_primary IN (0, 1)),
    updated_at TEXT NOT NULL,
    CHECK (
        (sensitivity = 'vault_ref' AND vault_ref IS NOT NULL AND vault_ref GLOB '{{vault:?*}}' AND field_value IS NULL)
        OR (sensitivity <> 'vault_ref' AND vault_ref IS NULL AND field_value IS NOT NULL)
    )
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_fields_unique_plain
    ON person_fields(person_id, field_type, field_value) WHERE field_value IS NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS idx_fields_unique_vault
    ON person_fields(person_id, field_type, vault_ref) WHERE vault_ref IS NOT NULL;

CREATE TABLE IF NOT EXISTS edges (
    edge_id TEXT PRIMARY KEY,
    from_person_id TEXT NOT NULL REFERENCES persons(person_id) ON DELETE CASCADE,
    to_person_id TEXT NOT NULL REFERENCES persons(person_id) ON DELETE CASCADE,
    edge_type TEXT NOT NULL CHECK (edge_type IN (
        'parent_of', 'adoptive_parent_of', 'spouse_of',
        'sibling_of', 'friend_of', 'colleague_of', 'met_at'
    )),
    cohort_scope TEXT NOT NULL DEFAULT 'personal_household'
        CHECK (cohort_scope IN ('personal_household', 'business_crm')),
    started_at TEXT,
    ended_at TEXT,
    end_reason TEXT CHECK (end_reason IS NULL OR end_reason IN ('divorce', 'bereavement', 'dissolved', 'other')),
    notes TEXT,
    created_at TEXT NOT NULL,
    CHECK (from_person_id <> to_person_id)
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_edges_active_unique
    ON edges(from_person_id, to_person_id, edge_type) WHERE ended_at IS NULL;

CREATE TABLE IF NOT EXISTS events (
    event_id TEXT PRIMARY KEY,
    person_id TEXT NOT NULL REFERENCES persons(person_id) ON DELETE CASCADE,
    event_type TEXT NOT NULL CHECK (event_type IN ('birthday', 'memorial', 'anniversary', 'custom')),
    title TEXT NOT NULL,
    calendar_type TEXT NOT NULL DEFAULT 'gregorian' CHECK (calendar_type IN ('gregorian', 'kr_lunar')),
    event_year INTEGER,
    event_month INTEGER NOT NULL CHECK (event_month BETWEEN 1 AND 12),
    event_day INTEGER NOT NULL CHECK (event_day BETWEEN 1 AND 31),
    is_leap_month INTEGER NOT NULL DEFAULT 0 CHECK (is_leap_month IN (0, 1)),
    fallback_policy TEXT NOT NULL DEFAULT 'regular_month'
        CHECK (fallback_policy IN ('regular_month', 'leap_else_regular', 'both_if_leap')),
    short_month_policy TEXT NOT NULL DEFAULT 'clamp_to_29'
        CHECK (short_month_policy IN ('clamp_to_29', 'roll_next_day')),
    sensitivity TEXT NOT NULL DEFAULT 'household'
        CHECK (sensitivity IN ('shareable', 'household', 'private', 'restricted')),
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS interactions (
    interaction_id TEXT PRIMARY KEY,
    person_id TEXT NOT NULL REFERENCES persons(person_id) ON DELETE CASCADE,
    channel TEXT NOT NULL,
    summary TEXT NOT NULL,
    occurred_at TEXT NOT NULL,
    source_taint TEXT NOT NULL DEFAULT 'owner_verified'
        CHECK (source_taint IN ('owner_verified', 'imported_vcard', 'external_untrusted')),
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS person_audit_salts (
    person_id TEXT PRIMARY KEY REFERENCES persons(person_id) ON DELETE CASCADE,
    audit_salt BLOB NOT NULL CHECK (length(audit_salt) = 32),
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_receipts (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    receipt_id TEXT UNIQUE NOT NULL,
    receipt_version TEXT NOT NULL DEFAULT '0.2.2',
    receipt_type TEXT NOT NULL CHECK (receipt_type IN ('execution', 'decision', 'settlement', 'sync', 'revocation')),
    issued_at TEXT NOT NULL,
    actor_urn TEXT NOT NULL,
    target_subject_tokens TEXT NOT NULL,
    outcome TEXT NOT NULL CHECK (outcome IN ('ok', 'denied', 'failed', 'closed', 'partial', 'unknown')),
    payload_jcs TEXT NOT NULL,
    payload_digest TEXT NOT NULL,
    prev_hmac TEXT NOT NULL,
    chain_hmac TEXT NOT NULL
);

CREATE TRIGGER IF NOT EXISTS trg_audit_no_update BEFORE UPDATE ON audit_receipts
BEGIN
    SELECT RAISE(ABORT, 'audit_receipts is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_audit_no_delete BEFORE DELETE ON audit_receipts
BEGIN
    SELECT RAISE(ABORT, 'audit_receipts cannot be deleted (use crypto-shredding on person_audit_salts)');
END;
"""


def jcs_canonical(obj: Any) -> str:
    """Deterministic RFC 8785 subset JSON canonicalizer for Python primitives."""
    if obj is None or isinstance(obj, bool):
        return json.dumps(obj)
    if isinstance(obj, int):
        return str(obj)
    if isinstance(obj, float):
        if not math.isfinite(obj):
            raise ValueError("Non-finite float disallowed in JCS")
        if obj == 0:
            return "0"
        return repr(int(obj)) if obj.is_integer() else json.dumps(obj)
    if isinstance(obj, str):
        return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
    if isinstance(obj, (list, tuple)):
        return "[" + ",".join(jcs_canonical(v) for v in obj) + "]"
    if isinstance(obj, dict):
        items = sorted(((str(k), v) for k, v in obj.items()), key=lambda kv: kv[0])
        return "{" + ",".join(f"{json.dumps(k, ensure_ascii=False)}:{jcs_canonical(v)}" for k, v in items) + "}"
    return json.dumps(str(obj), ensure_ascii=False)


def utc_now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


class FolkdexStore:
    def __init__(
        self,
        db_path: str | Path = ":memory:",
        *,
        audit_hmac_key: bytes | None = None,
        db_driver: Any = sqlite3,
    ) -> None:
        self.db_path = str(db_path)
        self._driver = db_driver
        self._write_lock = threading.Lock()
        env_key = os.environ.get("FOLKDEX_AUDIT_HMAC_KEY", "").encode("utf-8")
        self._hmac_key = audit_hmac_key or (hashlib.sha256(env_key).digest() if env_key else os.urandom(32))
        self._conn = self._open_conn()
        self.init_schema()

    def _open_conn(self) -> sqlite3.Connection:
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        conn = self._driver.connect(self.db_path, isolation_level=None, check_same_thread=False, timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        if self.db_path != ":memory:":
            conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute("PRAGMA synchronous = NORMAL;")
        conn.execute("PRAGMA busy_timeout = 5000;")
        conn.execute("PRAGMA secure_delete = ON;")
        return conn

    def close(self) -> None:
        try:
            self._conn.close()
        except Exception:
            pass

    @contextlib.contextmanager
    def write_tx(self) -> Iterator[sqlite3.Connection]:
        with self._write_lock:
            self._conn.execute("BEGIN IMMEDIATE;")
            try:
                yield self._conn
                self._conn.execute("COMMIT;")
            except Exception:
                self._conn.execute("ROLLBACK;")
                raise

    def init_schema(self) -> None:
        with self._write_lock:
            self._conn.executescript(_SCHEMA_SQL)

    def _ensure_person_salt(self, conn: sqlite3.Connection, person_id: str) -> bytes:
        row = conn.execute("SELECT audit_salt FROM person_audit_salts WHERE person_id = ?", (person_id,)).fetchone()
        if row:
            return bytes(row["audit_salt"])
        salt = os.urandom(32)
        conn.execute(
            "INSERT INTO person_audit_salts(person_id, audit_salt, created_at) VALUES (?, ?, ?)",
            (person_id, salt, utc_now_iso()),
        )
        return salt

    def append_receipt_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        receipt_type: str,
        actor_urn: str,
        subject_person_ids: list[str],
        outcome: str,
        payload: dict[str, Any],
        extra_subject_tokens: list[str] | None = None,
    ) -> dict[str, Any]:
        tokens: list[str] = list(extra_subject_tokens or [])
        for pid in subject_person_ids:
            salt = self._ensure_person_salt(conn, pid)
            tokens.append("hmac:" + hmac.new(salt, pid.encode("utf-8"), hashlib.sha256).hexdigest())

        last = conn.execute("SELECT chain_hmac FROM audit_receipts ORDER BY seq DESC LIMIT 1").fetchone()
        prev_hmac = str(last["chain_hmac"]) if last else ("0" * 64)
        issued_at = utc_now_iso()
        receipt_id = f"rcpt-{uuid.uuid4()}"
        envelope_payload = {
            "receipt_version": "0.2.2",
            "receipt_id": receipt_id,
            "receipt_type": receipt_type,
            "issued_at": issued_at,
            "actor_urn": actor_urn,
            "subject_tokens": sorted(set(tokens)),
            "outcome": outcome,
            "body": payload,
        }
        payload_jcs = jcs_canonical(envelope_payload)
        payload_digest = "sha256:" + hashlib.sha256(payload_jcs.encode("utf-8")).hexdigest()
        chain_input = f"{prev_hmac}|{payload_jcs}".encode("utf-8")
        chain_hmac = hmac.new(self._hmac_key, chain_input, hashlib.sha256).hexdigest()

        conn.execute(
            """
            INSERT INTO audit_receipts(
                receipt_id, receipt_version, receipt_type, issued_at, actor_urn,
                target_subject_tokens, outcome, payload_jcs, payload_digest, prev_hmac, chain_hmac
            ) VALUES (?, '0.2.2', ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                receipt_id,
                receipt_type,
                issued_at,
                actor_urn,
                json.dumps(sorted(set(tokens))),
                outcome,
                payload_jcs,
                payload_digest,
                prev_hmac,
                chain_hmac,
            ),
        )
        return {
            "receipt_version": "0.2.2",
            "receipt_id": receipt_id,
            "receipt_type": receipt_type,
            "issued_at": issued_at,
            "actor_urn": actor_urn,
            "outcome": outcome,
            "payload_digest": payload_digest,
        }

    def verify_audit_chain(self) -> tuple[bool, int, str]:
        rows = self._conn.execute("SELECT * FROM audit_receipts ORDER BY seq ASC").fetchall()
        expected_prev = "0" * 64
        for r in rows:
            if r["prev_hmac"] != expected_prev:
                return False, int(r["seq"]), f"Broken prev_hmac link at seq {r['seq']}"
            expected_digest = "sha256:" + hashlib.sha256(str(r["payload_jcs"]).encode("utf-8")).hexdigest()
            if r["payload_digest"] != expected_digest:
                return False, int(r["seq"]), f"Digest mismatch at seq {r['seq']}"
            expected_hmac = hmac.new(
                self._hmac_key,
                f"{expected_prev}|{r['payload_jcs']}".encode("utf-8"),
                hashlib.sha256,
            ).hexdigest()
            if not hmac.compare_digest(str(r["chain_hmac"]), expected_hmac):
                return False, int(r["seq"]), f"Chain HMAC mismatch at seq {r['seq']}"
            expected_prev = str(r["chain_hmac"])
        return True, len(rows), "ok"

    def erase_person(self, person_id: str, actor_urn: str = "urn:x-sysruna:agent:folkdex/erasure@0.1.0") -> dict[str, Any]:
        """Crypto-shredding + cascading deletion + VACUUM + v0.2.2 memseal revocation receipt."""
        with self.write_tx() as conn:
            row = conn.execute("SELECT person_id FROM persons WHERE person_id = ?", (person_id,)).fetchone()
            if not row:
                raise KeyError(f"Unknown person_id: {person_id}")
            salt_row = conn.execute("SELECT audit_salt FROM person_audit_salts WHERE person_id = ?", (person_id,)).fetchone()
            tombstone_token = (
                "hmac:" + hmac.new(bytes(salt_row["audit_salt"]), person_id.encode("utf-8"), hashlib.sha256).hexdigest()
                if salt_row
                else "hmac:shredded"
            )
            # Delete salt & cascade-delete person (records removed cleanly; prior HMAC chain stays intact via opaque token)
            conn.execute("DELETE FROM person_audit_salts WHERE person_id = ?", (person_id,))
            conn.execute("DELETE FROM persons WHERE person_id = ?", (person_id,))
            revocation = self.append_receipt_in_tx(
                conn,
                receipt_type="revocation",
                actor_urn=actor_urn,
                subject_person_ids=[],
                extra_subject_tokens=[tombstone_token],
                outcome="ok",
                payload={"action": "crypto_shred_erasure", "revocation_token": tombstone_token, "propagate_to": ["memseal"]},
            )
        # Reclaim freed B-tree pages after transaction commit
        with self._write_lock:
            self._conn.execute("VACUUM;")
        return {
            "erased": True,
            "crypto_shredded": True,
            "memseal_revocation_receipt": revocation,
        }
