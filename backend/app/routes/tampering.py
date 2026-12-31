from __future__ import annotations

from pathlib import Path
from typing import Any

from flask import Blueprint, current_app, jsonify, request

from ..db import get_db
from ..services.custody import append_event
from ..services.hashing import (
    compare_hashes,
    human_file_size,
    is_valid_sha256_hex,
    sha256_file,
    sha256_stream,
    utc_now_iso,
)

bp = Blueprint("tampering", __name__)


@bp.post("/tampering/verify-all")
def verify_all_stored_evidence():
    db = get_db()
    payload = request.get_json(silent=True) or {}
    actor = (payload.get("actor") or "System").strip() or "System"
    uploads_dir = Path(current_app.config["UPLOADS_DIR"]).resolve()
    rows = db.execute("SELECT * FROM evidence ORDER BY uploaded_at DESC").fetchall()

    results: list[dict[str, Any]] = []
    intact_count = 0
    tampered_count = 0
    missing_count = 0
    checked_at = utc_now_iso()

    db.execute("BEGIN IMMEDIATE")
    for row in rows:
        target = (uploads_dir / row["stored_filename"]).resolve()
        if uploads_dir not in target.parents or not target.exists():
            status = "MISSING"
            live_hash = None
            live_size = None
            missing_count += 1
            event_type = "FILE_MISSING"
            desc = "Stored evidence file is missing during system-wide integrity scan."
        else:
            live_hash, live_size = sha256_file(target)
            if compare_hashes(row["sha256_hash"], live_hash) and int(row["file_size"]) == live_size:
                status = "INTACT"
                intact_count += 1
                event_type = "HASH_VERIFIED"
                desc = "Stored evidence file passed SHA-256 verification during system-wide scan."
            else:
                status = "TAMPERED"
                tampered_count += 1
                event_type = "TAMPERING_DETECTED"
                desc = (
                    f"TAMPERING DETECTED during system-wide scan "
                    f"(recorded: {row['sha256_hash'][:16]}..., live: {live_hash[:16]}...)."
                )

        db.execute(
            """
            UPDATE evidence
            SET integrity_status = ?, last_verified_at = ?, last_verified_hash = ?
            WHERE id = ?
            """,
            (status, checked_at, live_hash, row["id"]),
        )
        append_event(
            db,
            evidence_id=row["id"],
            event_type=event_type,
            actor=actor,
            description=desc,
            details={
                "status": status,
                "recorded_sha256": row["sha256_hash"],
                "live_sha256": live_hash,
                "recorded_size": int(row["file_size"]),
                "live_size": live_size,
            },
            occurred_at=checked_at,
        )
        results.append(
            {
                "id": row["id"],
                "original_filename": row["original_filename"],
                "case_reference": row["case_reference"],
                "status": status,
                "recorded_sha256": row["sha256_hash"],
                "live_sha256": live_hash,
                "recorded_size": int(row["file_size"]),
                "live_size": live_size,
                "checked_at": checked_at,
            }
        )
    db.commit()

    return jsonify(
        {
            "checked_at": checked_at,
            "total_checked": len(results),
            "intact_count": intact_count,
            "tampered_count": tampered_count,
            "missing_count": missing_count,
            "results": results,
        }
    )


@bp.post("/tampering/compare")
def compare_suspect_file():
    if "file" not in request.files:
        return jsonify({"error": "Upload a file to compare against the original SHA-256 hash."}), 400
    uploaded = request.files["file"]
    if not uploaded or not uploaded.filename:
        return jsonify({"error": "Please select a file to compare."}), 400

    evidence_id = (request.form.get("evidence_id") or "").strip() or None
    expected_hash_input = (request.form.get("expected_sha256") or "").strip().lower() or None
    log_event = (request.form.get("log_event") or "true").lower() in ("true", "1", "yes")
    actor = (request.form.get("actor") or "Unspecified Examiner").strip() or "Unspecified Examiner"

    if not evidence_id and not expected_hash_input:
        return (
            jsonify(
                {
                    "error": "Select an evidence record or provide an expected 64-character SHA-256 hash."
                }
            ),
            400,
        )

    db = get_db()
    evidence_row = None
    expected_size = None
    if evidence_id:
        evidence_row = db.execute("SELECT * FROM evidence WHERE id = ?", (evidence_id,)).fetchone()
        if evidence_row is None:
            return jsonify({"error": "Selected evidence record was not found."}), 404
        expected_hash = str(evidence_row["sha256_hash"]).lower()
        expected_size = int(evidence_row["file_size"])
    else:
        if not is_valid_sha256_hex(expected_hash_input or ""):
            return (
                jsonify({"error": "Expected SHA-256 hash must be exactly 64 hexadecimal characters."}),
                400,
            )
        expected_hash = str(expected_hash_input)

    actual_hash, actual_size = sha256_stream(uploaded.stream)
    hash_match = compare_hashes(expected_hash, actual_hash)
    size_match = (expected_size == actual_size) if expected_size is not None else True
    is_intact = hash_match and size_match
    checked_at = utc_now_iso()

    logged_to_custody = False
    if evidence_row is not None and log_event:
        event_type = "HASH_VERIFIED" if is_intact else "TAMPERING_DETECTED"
        desc = (
            f"Uploaded copy '{uploaded.filename}' matched original SHA-256 hash."
            if is_intact
            else f"TAMPERING DETECTED: Uploaded copy '{uploaded.filename}' did NOT match original SHA-256 hash."
        )
        db.execute("BEGIN IMMEDIATE")
        append_event(
            db,
            evidence_id=evidence_row["id"],
            event_type=event_type,
            actor=actor,
            description=desc,
            details={
                "source": "uploaded_copy_comparison",
                "compared_filename": uploaded.filename,
                "expected_sha256": expected_hash,
                "actual_sha256": actual_hash,
                "expected_size": expected_size,
                "actual_size": actual_size,
                "match": is_intact,
            },
            occurred_at=checked_at,
        )
        db.commit()
        logged_to_custody = True

    return jsonify(
        {
            "result": "INTACT" if is_intact else "TAMPERED",
            "hash_match": hash_match,
            "size_match": size_match,
            "compared_filename": uploaded.filename,
            "expected_sha256": expected_hash,
            "actual_sha256": actual_hash,
            "expected_size": expected_size,
            "actual_size": actual_size,
            "actual_size_human": human_file_size(actual_size),
            "size_delta_bytes": (actual_size - expected_size) if expected_size is not None else None,
            "evidence_id": evidence_row["id"] if evidence_row else None,
            "evidence_filename": evidence_row["original_filename"] if evidence_row else None,
            "logged_to_custody": logged_to_custody,
            "checked_at": checked_at,
        }
    )
