from __future__ import annotations

import sqlite3
from pathlib import Path

from flask import Flask, current_app, g


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS evidence (
    id TEXT PRIMARY KEY,
    original_filename TEXT NOT NULL,
    stored_filename TEXT NOT NULL UNIQUE,
    file_size INTEGER NOT NULL,
    mime_type TEXT NOT NULL,
    sha256_hash TEXT NOT NULL,
    case_reference TEXT NOT NULL DEFAULT '',
    custodian TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    client_last_modified TEXT,
    metadata_json TEXT NOT NULL,
    uploaded_at TEXT NOT NULL,
    integrity_status TEXT NOT NULL DEFAULT 'INTACT',
    last_verified_at TEXT,
    last_verified_hash TEXT
);

CREATE TABLE IF NOT EXISTS custody_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    event_type TEXT NOT NULL,
    actor TEXT NOT NULL,
    description TEXT NOT NULL,
    details_json TEXT NOT NULL,
    occurred_at TEXT NOT NULL,
    prev_event_hash TEXT NOT NULL,
    event_hash TEXT NOT NULL,
    global_prev_hash TEXT NOT NULL,
    global_event_hash TEXT NOT NULL,
    UNIQUE(evidence_id, seq),
    FOREIGN KEY(evidence_id) REFERENCES evidence(id)
);

CREATE INDEX IF NOT EXISTS idx_custody_evidence_seq
    ON custody_events(evidence_id, seq);

CREATE TRIGGER IF NOT EXISTS trg_custody_no_update
BEFORE UPDATE ON custody_events
BEGIN
    SELECT RAISE(ABORT, 'custody_events is append-only: UPDATE is forbidden');
END;

CREATE TRIGGER IF NOT EXISTS trg_custody_no_delete
BEFORE DELETE ON custody_events
BEGIN
    SELECT RAISE(ABORT, 'custody_events is append-only: DELETE is forbidden');
END;

CREATE TABLE IF NOT EXISTS timestamps (
    id TEXT PRIMARY KEY,
    evidence_id TEXT NOT NULL,
    tsa_url TEXT NOT NULL,
    hash_algorithm TEXT NOT NULL,
    imprint_hash TEXT NOT NULL,
    nonce TEXT,
    tsq_filename TEXT NOT NULL,
    tsr_filename TEXT NOT NULL,
    gen_time TEXT,
    serial_number TEXT,
    policy_oid TEXT,
    signer_subject TEXT,
    signer_issuer TEXT,
    signer_cert_fingerprint TEXT,
    status TEXT NOT NULL,
    crypto_valid INTEGER NOT NULL,
    ca_trust_status TEXT NOT NULL,
    verification_details_json TEXT NOT NULL,
    requested_at TEXT NOT NULL,
    last_verified_at TEXT NOT NULL,
    FOREIGN KEY(evidence_id) REFERENCES evidence(id)
);

CREATE INDEX IF NOT EXISTS idx_timestamps_evidence
    ON timestamps(evidence_id, requested_at DESC);

CREATE TABLE IF NOT EXISTS signing_keys (
    fingerprint TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    algorithm TEXT NOT NULL,
    public_key_pem TEXT NOT NULL,
    private_key_filename TEXT,
    is_encrypted INTEGER NOT NULL DEFAULT 0,
    is_active INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS signatures (
    id TEXT PRIMARY KEY,
    evidence_id TEXT NOT NULL,
    key_fingerprint TEXT NOT NULL,
    algorithm TEXT NOT NULL,
    signer_label TEXT NOT NULL,
    signed_payload_json TEXT NOT NULL,
    signature_b64 TEXT NOT NULL,
    public_key_pem TEXT NOT NULL,
    custody_head_hash TEXT,
    signed_at TEXT NOT NULL,
    last_verified_at TEXT,
    last_verified_valid INTEGER,
    FOREIGN KEY(evidence_id) REFERENCES evidence(id),
    FOREIGN KEY(key_fingerprint) REFERENCES signing_keys(fingerprint)
);

CREATE INDEX IF NOT EXISTS idx_signatures_evidence
    ON signatures(evidence_id, signed_at DESC);
"""


def connect_db(db_path: Path | str) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path), timeout=15.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA busy_timeout = 5000;")
    return conn


def init_db(db_path: Path | str) -> None:
    conn = connect_db(db_path)
    try:
        conn.executescript(SCHEMA_SQL)
        conn.commit()
    finally:
        conn.close()


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = connect_db(current_app.config["DB_PATH"])
    return g.db


def close_db(_exc=None) -> None:
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def register_db(app: Flask) -> None:
    init_db(app.config["DB_PATH"])
    app.teardown_appcontext(close_db)
