from __future__ import annotations

import json
import sqlite3
from typing import Any

from .hashing import canonical_json, compare_hashes, sha256_bytes, utc_now_iso

GENESIS_HASH = "0" * 64


def compute_event_hash(
    *,
    evidence_id: str,
    seq: int,
    event_type: str,
    actor: str,
    description: str,
    details_json: str,
    occurred_at: str,
    prev_event_hash: str,
) -> str:
    payload = {
        "evidence_id": evidence_id,
        "seq": seq,
        "event_type": event_type,
        "actor": actor,
        "description": description,
        "details_json": details_json,
        "occurred_at": occurred_at,
        "prev_event_hash": prev_event_hash,
    }
    return sha256_bytes(canonical_json(payload).encode("utf-8"))


def compute_global_hash(
    *,
    evidence_id: str,
    seq: int,
    event_hash: str,
    global_prev_hash: str,
) -> str:
    payload = {
        "evidence_id": evidence_id,
        "seq": seq,
        "event_hash": event_hash,
        "global_prev_hash": global_prev_hash,
    }
    return sha256_bytes(canonical_json(payload).encode("utf-8"))


def append_event(
    conn: sqlite3.Connection,
    *,
    evidence_id: str,
    event_type: str,
    actor: str = "System",
    description: str,
    details: dict[str, Any] | None = None,
    occurred_at: str | None = None,
) -> dict[str, Any]:
    """Append a tamper-evident event to the per-evidence and global hash chains."""
    timestamp = occurred_at or utc_now_iso()
    actor_clean = (actor or "System").strip() or "System"
    details_str = canonical_json(details or {})

    last_ev = conn.execute(
        "SELECT seq, event_hash FROM custody_events WHERE evidence_id = ? ORDER BY seq DESC LIMIT 1",
        (evidence_id,),
    ).fetchone()
    if last_ev:
        seq = int(last_ev["seq"]) + 1
        prev_event_hash = str(last_ev["event_hash"])
    else:
        seq = 1
        prev_event_hash = GENESIS_HASH

    last_global = conn.execute(
        "SELECT global_event_hash FROM custody_events ORDER BY id DESC LIMIT 1"
    ).fetchone()
    global_prev_hash = str(last_global["global_event_hash"]) if last_global else GENESIS_HASH

    event_hash = compute_event_hash(
        evidence_id=evidence_id,
        seq=seq,
        event_type=event_type,
        actor=actor_clean,
        description=description,
        details_json=details_str,
        occurred_at=timestamp,
        prev_event_hash=prev_event_hash,
    )
    global_event_hash = compute_global_hash(
        evidence_id=evidence_id,
        seq=seq,
        event_hash=event_hash,
        global_prev_hash=global_prev_hash,
    )

    cursor = conn.execute(
        """
        INSERT INTO custody_events (
            evidence_id, seq, event_type, actor, description, details_json,
            occurred_at, prev_event_hash, event_hash, global_prev_hash, global_event_hash
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            evidence_id,
            seq,
            event_type,
            actor_clean,
            description,
            details_str,
            timestamp,
            prev_event_hash,
            event_hash,
            global_prev_hash,
            global_event_hash,
        ),
    )

    return {
        "id": cursor.lastrowid,
        "evidence_id": evidence_id,
        "seq": seq,
        "event_type": event_type,
        "actor": actor_clean,
        "description": description,
        "details": details or {},
        "details_json": details_str,
        "occurred_at": timestamp,
        "prev_event_hash": prev_event_hash,
        "event_hash": event_hash,
        "global_prev_hash": global_prev_hash,
        "global_event_hash": global_event_hash,
    }


def serialize_event_row(row: sqlite3.Row) -> dict[str, Any]:
    try:
        details = json.loads(row["details_json"])
    except (ValueError, TypeError):
        details = {}
    return {
        "id": row["id"],
        "evidence_id": row["evidence_id"],
        "seq": row["seq"],
        "event_type": row["event_type"],
        "actor": row["actor"],
        "description": row["description"],
        "details": details,
        "details_json": row["details_json"],
        "occurred_at": row["occurred_at"],
        "prev_event_hash": row["prev_event_hash"],
        "event_hash": row["event_hash"],
        "global_prev_hash": row["global_prev_hash"],
        "global_event_hash": row["global_event_hash"],
    }


def get_evidence_events(conn: sqlite3.Connection, evidence_id: str) -> list[dict[str, Any]]:
    rows = conn.execute(
        "SELECT * FROM custody_events WHERE evidence_id = ? ORDER BY seq ASC",
        (evidence_id,),
    ).fetchall()
    return [serialize_event_row(r) for r in rows]


def get_latest_event_hash(conn: sqlite3.Connection, evidence_id: str) -> str | None:
    row = conn.execute(
        "SELECT event_hash FROM custody_events WHERE evidence_id = ? ORDER BY seq DESC LIMIT 1",
        (evidence_id,),
    ).fetchone()
    return str(row["event_hash"]) if row else None


def verify_evidence_chain(
    events: list[dict[str, Any]],
    *,
    expected_evidence_id: str | None = None,
    expected_head_hash: str | None = None,
) -> dict[str, Any]:
    """Pure verifier for a single evidence item's per-evidence custody hash chain."""
    errors: list[str] = []
    if not events:
        if expected_head_hash:
            errors.append("Chain of custody is empty, but an expected head hash was provided.")
        return {
            "valid": len(errors) == 0,
            "event_count": 0,
            "head_hash": None,
            "errors": errors,
        }

    expected_prev = GENESIS_HASH
    for idx, ev in enumerate(events, start=1):
        ev_id = str(ev.get("evidence_id", ""))
        seq = ev.get("seq")
        if expected_evidence_id and ev_id != expected_evidence_id:
            errors.append(
                f"Event #{idx} has mismatched evidence_id '{ev_id}' (expected '{expected_evidence_id}')."
            )
        if seq != idx:
            errors.append(f"Sequence break at position {idx}: found seq={seq}.")
        prev_hash = str(ev.get("prev_event_hash", ""))
        if not compare_hashes(expected_prev, prev_hash):
            errors.append(
                f"Broken prev_event_hash link at seq={seq}: expected {expected_prev}, found {prev_hash}."
            )

        details_json = ev.get("details_json")
        if details_json is None:
            details_json = canonical_json(ev.get("details") or {})

        recomputed = compute_event_hash(
            evidence_id=ev_id,
            seq=seq if isinstance(seq, int) else -1,
            event_type=str(ev.get("event_type", "")),
            actor=str(ev.get("actor", "")),
            description=str(ev.get("description", "")),
            details_json=str(details_json),
            occurred_at=str(ev.get("occurred_at", "")),
            prev_event_hash=prev_hash,
        )
        stored_hash = str(ev.get("event_hash", ""))
        if not compare_hashes(recomputed, stored_hash):
            errors.append(
                f"Event hash mismatch at seq={seq}: expected {recomputed}, found {stored_hash}."
            )
        expected_prev = stored_hash

    head_hash = expected_prev if events else None
    if expected_head_hash and not compare_hashes(expected_head_hash, head_hash or ""):
        errors.append(
            f"Chain head hash mismatch: expected {expected_head_hash}, found {head_hash}."
        )

    return {
        "valid": len(errors) == 0,
        "event_count": len(events),
        "head_hash": head_hash,
        "errors": errors,
    }


def verify_global_chain(conn: sqlite3.Connection) -> dict[str, Any]:
    """Verify both the global ledger chain and every per-evidence chain in SQLite."""
    rows = conn.execute("SELECT * FROM custody_events ORDER BY id ASC").fetchall()
    errors: list[str] = []
    by_evidence: dict[str, list[dict[str, Any]]] = {}

    expected_global_prev = GENESIS_HASH
    for row in rows:
        ev = serialize_event_row(row)
        by_evidence.setdefault(ev["evidence_id"], []).append(ev)

        if not compare_hashes(expected_global_prev, ev["global_prev_hash"]):
            errors.append(
                f"Global prev hash mismatch at id={ev['id']}: "
                f"expected {expected_global_prev}, found {ev['global_prev_hash']}."
            )

        recomputed_global = compute_global_hash(
            evidence_id=ev["evidence_id"],
            seq=ev["seq"],
            event_hash=ev["event_hash"],
            global_prev_hash=ev["global_prev_hash"],
        )
        if not compare_hashes(recomputed_global, ev["global_event_hash"]):
            errors.append(
                f"Global event hash mismatch at id={ev['id']}: "
                f"expected {recomputed_global}, found {ev['global_event_hash']}."
            )
        expected_global_prev = ev["global_event_hash"]

    evidence_results: dict[str, dict[str, Any]] = {}
    for ev_id, events in by_evidence.items():
        res = verify_evidence_chain(events, expected_evidence_id=ev_id)
        evidence_results[ev_id] = res
        if not res["valid"]:
            for err in res["errors"]:
                errors.append(f"[{ev_id}] {err}")

    return {
        "valid": len(errors) == 0,
        "total_events": len(rows),
        "evidence_chains_checked": len(evidence_results),
        "global_head_hash": expected_global_prev if rows else None,
        "errors": errors,
        "checked_at": utc_now_iso(),
    }
