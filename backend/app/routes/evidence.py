from __future__ import annotations

import hashlib
import json
import os
import stat
import uuid
from pathlib import Path
from typing import Any

from flask import Blueprint, current_app, jsonify, request, send_file

from ..db import get_db
from ..services.custody import (
    append_event,
    get_evidence_events,
    get_latest_event_hash,
    verify_evidence_chain,
)
from ..services.hashing import (
    CHUNK_SIZE,
    compare_hashes,
    human_file_size,
    sanitize_filename,
    sha256_file,
    utc_now_iso,
)
from ..services.metadata import extract_metadata
from ..services.signing import (
    serialize_signature_row,
    sign_evidence,
    verify_signature_record,
)
from ..services.timestamping import (
    request_timestamp,
    validate_tsa_url,
    verify_timestamp_response,
)

bp = Blueprint("evidence", __name__)


def _serialize_timestamp_row(row) -> dict[str, Any]:
    try:
        details = json.loads(row["verification_details_json"])
    except (ValueError, TypeError):
        details = {}
    return {
        "id": row["id"],
        "evidence_id": row["evidence_id"],
        "tsa_url": row["tsa_url"],
        "hash_algorithm": row["hash_algorithm"],
        "imprint_hash": row["imprint_hash"],
        "nonce": row["nonce"],
        "gen_time": row["gen_time"],
        "serial_number": row["serial_number"],
        "policy_oid": row["policy_oid"],
        "signer_subject": row["signer_subject"],
        "signer_issuer": row["signer_issuer"],
        "signer_cert_fingerprint": row["signer_cert_fingerprint"],
        "status": row["status"],
        "crypto_valid": bool(row["crypto_valid"]),
        "ca_trust_status": row["ca_trust_status"],
        "verification_details": details,
        "requested_at": row["requested_at"],
        "last_verified_at": row["last_verified_at"],
    }


def _get_evidence_or_404(evidence_id: str):
    db = get_db()
    row = db.execute("SELECT * FROM evidence WHERE id = ?", (evidence_id,)).fetchone()
    return row


def _safe_evidence_path(stored_filename: str) -> Path:
    uploads_dir = Path(current_app.config["UPLOADS_DIR"]).resolve()
    target = (uploads_dir / stored_filename).resolve()
    if uploads_dir not in target.parents:
        raise ValueError("Invalid stored file path.")
    return target


@bp.get("/evidence")
def list_evidence():
    db = get_db()
    q = (request.args.get("q") or "").strip()
    status_filter = (request.args.get("status") or "").strip().upper()

    clauses: list[str] = []
    params: list[Any] = []
    if q:
        like = f"%{q}%"
        clauses.append(
            "(e.original_filename LIKE ? OR e.sha256_hash LIKE ? OR e.case_reference LIKE ? "
            "OR e.custodian LIKE ? OR e.id LIKE ?)"
        )
        params.extend([like, like, like, like, like])
    if status_filter in ("INTACT", "TAMPERED", "MISSING"):
        clauses.append("e.integrity_status = ?")
        params.append(status_filter)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    rows = db.execute(
        f"""
        SELECT e.*,
               (SELECT COUNT(*) FROM timestamps t WHERE t.evidence_id = e.id AND t.crypto_valid = 1) AS timestamp_count,
               (SELECT COUNT(*) FROM signatures s WHERE s.evidence_id = e.id) AS signature_count,
               (SELECT COUNT(*) FROM custody_events c WHERE c.evidence_id = e.id) AS custody_count
        FROM evidence e
        {where_sql}
        ORDER BY e.uploaded_at DESC
        """,
        params,
    ).fetchall()

    items = [
        {
            "id": r["id"],
            "original_filename": r["original_filename"],
            "file_size": r["file_size"],
            "file_size_human": human_file_size(r["file_size"]),
            "mime_type": r["mime_type"],
            "sha256_hash": r["sha256_hash"],
            "case_reference": r["case_reference"],
            "custodian": r["custodian"],
            "description": r["description"],
            "uploaded_at": r["uploaded_at"],
            "integrity_status": r["integrity_status"],
            "last_verified_at": r["last_verified_at"],
            "timestamp_count": r["timestamp_count"],
            "signature_count": r["signature_count"],
            "custody_count": r["custody_count"],
        }
        for r in rows
    ]
    return jsonify({"items": items, "total": len(items)})


@bp.post("/evidence")
def upload_evidence():
    if "file" not in request.files:
        return jsonify({"error": "No file field was provided in the multipart upload."}), 400
    uploaded = request.files["file"]
    if not uploaded or not uploaded.filename:
        return jsonify({"error": "Please select a file to upload."}), 400

    original_filename = sanitize_filename(uploaded.filename)
    case_reference = (request.form.get("case_reference") or "").strip()
    custodian = (request.form.get("custodian") or "").strip()
    description = (request.form.get("description") or "").strip()
    client_last_modified = (request.form.get("client_last_modified") or "").strip() or None
    actor = custodian or "Unspecified Examiner"

    evidence_id = str(uuid.uuid4())
    ext = os.path.splitext(original_filename)[1].lower()
    if ext and len(ext) <= 16 and ext[1:].isalnum():
        stored_filename = f"{evidence_id}{ext}"
    else:
        stored_filename = f"{evidence_id}.bin"

    uploads_dir = Path(current_app.config["UPLOADS_DIR"]).resolve()
    dest_path = (uploads_dir / stored_filename).resolve()
    if uploads_dir not in dest_path.parents:
        return jsonify({"error": "Resolved upload path is invalid."}), 400

    # Stream file directly to disk while computing exact SHA-256 hash.
    digest = hashlib.sha256()
    file_size = 0
    try:
        with open(dest_path, "wb") as out_fh:
            while True:
                chunk = uploaded.stream.read(CHUNK_SIZE)
                if not chunk:
                    break
                out_fh.write(chunk)
                digest.update(chunk)
                file_size += len(chunk)
        sha256_hex = digest.hexdigest()
        # Best-effort read-only flag on stored original evidence.
        try:
            os.chmod(dest_path, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
        except OSError:
            pass
    except Exception as exc:
        dest_path.unlink(missing_ok=True)
        return jsonify({"error": f"Failed to store uploaded file: {exc}"}), 500

    uploaded_at = utc_now_iso()
    mime_type, metadata = extract_metadata(
        dest_path,
        original_filename=original_filename,
        file_size=file_size,
        uploaded_at=uploaded_at,
        client_last_modified=client_last_modified,
    )
    metadata_json = json.dumps(metadata, ensure_ascii=False)

    db = get_db()
    try:
        db.execute("BEGIN IMMEDIATE")
        db.execute(
            """
            INSERT INTO evidence (
                id, original_filename, stored_filename, file_size, mime_type,
                sha256_hash, case_reference, custodian, description,
                client_last_modified, metadata_json, uploaded_at,
                integrity_status, last_verified_at, last_verified_hash
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'INTACT', ?, ?)
            """,
            (
                evidence_id,
                original_filename,
                stored_filename,
                file_size,
                mime_type,
                sha256_hex,
                case_reference,
                custodian,
                description,
                client_last_modified,
                metadata_json,
                uploaded_at,
                uploaded_at,
                sha256_hex,
            ),
        )
        append_event(
            db,
            evidence_id=evidence_id,
            event_type="EVIDENCE_UPLOADED",
            actor=actor,
            description=f"Evidence file '{original_filename}' uploaded and hashed with SHA-256.",
            details={
                "original_filename": original_filename,
                "file_size": file_size,
                "mime_type": mime_type,
                "sha256": sha256_hex,
                "case_reference": case_reference or None,
            },
            occurred_at=uploaded_at,
        )
        append_event(
            db,
            evidence_id=evidence_id,
            event_type="METADATA_EXTRACTED",
            actor="System",
            description=f"File metadata extracted (MIME: {mime_type}).",
            details={
                "mime_type": mime_type,
                "format_sections": sorted((metadata.get("format_specific") or {}).keys()),
                "warning_count": len(metadata.get("extraction_warnings") or []),
            },
        )
        db.commit()
    except Exception as exc:
        db.rollback()
        try:
            os.chmod(dest_path, stat.S_IRUSR | stat.S_IWUSR)
        except OSError:
            pass
        dest_path.unlink(missing_ok=True)
        return jsonify({"error": f"Database error while recording evidence: {exc}"}), 500

    return (
        jsonify(
            {
                "id": evidence_id,
                "original_filename": original_filename,
                "file_size": file_size,
                "file_size_human": human_file_size(file_size),
                "mime_type": mime_type,
                "sha256_hash": sha256_hex,
                "case_reference": case_reference,
                "custodian": custodian,
                "description": description,
                "uploaded_at": uploaded_at,
                "integrity_status": "INTACT",
                "metadata": metadata,
            }
        ),
        201,
    )


@bp.get("/evidence/<evidence_id>")
def get_evidence_detail(evidence_id: str):
    row = _get_evidence_or_404(evidence_id)
    if row is None:
        return jsonify({"error": "Evidence record not found."}), 404

    db = get_db()
    try:
        metadata = json.loads(row["metadata_json"])
    except (ValueError, TypeError):
        metadata = {}

    ts_rows = db.execute(
        "SELECT * FROM timestamps WHERE evidence_id = ? ORDER BY requested_at DESC",
        (evidence_id,),
    ).fetchall()
    sig_rows = db.execute(
        "SELECT * FROM signatures WHERE evidence_id = ? ORDER BY signed_at DESC",
        (evidence_id,),
    ).fetchall()
    events = get_evidence_events(db, evidence_id)
    chain_verification = verify_evidence_chain(events, expected_evidence_id=evidence_id)

    return jsonify(
        {
            "evidence": {
                "id": row["id"],
                "original_filename": row["original_filename"],
                "file_size": row["file_size"],
                "file_size_human": human_file_size(row["file_size"]),
                "mime_type": row["mime_type"],
                "sha256_hash": row["sha256_hash"],
                "case_reference": row["case_reference"],
                "custodian": row["custodian"],
                "description": row["description"],
                "client_last_modified": row["client_last_modified"],
                "uploaded_at": row["uploaded_at"],
                "integrity_status": row["integrity_status"],
                "last_verified_at": row["last_verified_at"],
                "last_verified_hash": row["last_verified_hash"],
            },
            "metadata": metadata,
            "timestamps": [_serialize_timestamp_row(r) for r in ts_rows],
            "signatures": [serialize_signature_row(r) for r in sig_rows],
            "custody": {
                "verification": chain_verification,
                "events": events,
            },
            "default_tsa_url": current_app.config["TSA_URL"],
        }
    )


@bp.get("/evidence/<evidence_id>/download")
def download_original_evidence(evidence_id: str):
    row = _get_evidence_or_404(evidence_id)
    if row is None:
        return jsonify({"error": "Evidence record not found."}), 404
    try:
        path = _safe_evidence_path(row["stored_filename"])
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    if not path.exists():
        return jsonify({"error": "Stored original evidence file is missing on disk."}), 404

    return send_file(
        path,
        as_attachment=True,
        download_name=row["original_filename"],
        mimetype=row["mime_type"] or "application/octet-stream",
    )


@bp.post("/evidence/<evidence_id>/verify")
def verify_single_evidence(evidence_id: str):
    row = _get_evidence_or_404(evidence_id)
    if row is None:
        return jsonify({"error": "Evidence record not found."}), 404

    payload = request.get_json(silent=True) or {}
    actor = (payload.get("actor") or row["custodian"] or "System").strip() or "System"
    checked_at = utc_now_iso()
    db = get_db()

    try:
        path = _safe_evidence_path(row["stored_filename"])
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    if not path.exists():
        status = "MISSING"
        live_hash = None
        live_size = None
        hash_matches = False
        event_type = "FILE_MISSING"
        desc = "Stored original evidence file is missing from disk during integrity check."
    else:
        live_hash, live_size = sha256_file(path)
        size_matches = int(row["file_size"]) == live_size
        hash_matches = compare_hashes(row["sha256_hash"], live_hash) and size_matches
        if hash_matches:
            status = "INTACT"
            event_type = "HASH_VERIFIED"
            desc = "Stored evidence file SHA-256 hash and byte size match the original record."
        else:
            status = "TAMPERED"
            event_type = "TAMPERING_DETECTED"
            desc = (
                f"TAMPERING DETECTED: Stored file differs from original record "
                f"(recorded: {row['sha256_hash'][:16]}..., live: {live_hash[:16]}...)."
            )

    db.execute("BEGIN IMMEDIATE")
    db.execute(
        """
        UPDATE evidence
        SET integrity_status = ?, last_verified_at = ?, last_verified_hash = ?
        WHERE id = ?
        """,
        (status, checked_at, live_hash, evidence_id),
    )
    append_event(
        db,
        evidence_id=evidence_id,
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
    db.commit()

    return jsonify(
        {
            "evidence_id": evidence_id,
            "status": status,
            "hash_matches": hash_matches,
            "recorded_sha256": row["sha256_hash"],
            "live_sha256": live_hash,
            "recorded_size": int(row["file_size"]),
            "live_size": live_size,
            "checked_at": checked_at,
        }
    )


@bp.post("/evidence/<evidence_id>/timestamp")
def create_timestamp(evidence_id: str):
    row = _get_evidence_or_404(evidence_id)
    if row is None:
        return jsonify({"error": "Evidence record not found."}), 404

    payload = request.get_json(silent=True) or {}
    actor = (payload.get("actor") or row["custodian"] or "Unspecified Examiner").strip()
    tsa_url_raw = (payload.get("tsa_url") or current_app.config["TSA_URL"] or "").strip()

    try:
        tsa_url = validate_tsa_url(tsa_url_raw)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    # Hash check before timestamping: refuse to timestamp a tampered/missing file as intact.
    path = _safe_evidence_path(row["stored_filename"])
    if not path.exists():
        return jsonify({"error": "Cannot timestamp: stored evidence file is missing on disk."}), 409
    live_hash, _ = sha256_file(path)
    if not compare_hashes(row["sha256_hash"], live_hash):
        return (
            jsonify(
                {
                    "error": (
                        "Cannot timestamp: stored evidence file hash no longer matches "
                        "the original recorded SHA-256 hash."
                    )
                }
            ),
            409,
        )

    db = get_db()
    requested_at = utc_now_iso()
    try:
        tsq_bytes, tsr_bytes, nonce_str = request_timestamp(
            row["sha256_hash"],
            tsa_url,
            timeout=current_app.config["TSA_TIMEOUT"],
        )
    except Exception as exc:
        db.execute("BEGIN IMMEDIATE")
        append_event(
            db,
            evidence_id=evidence_id,
            event_type="TIMESTAMP_FAILED",
            actor=actor,
            description=f"RFC 3161 timestamp request to {tsa_url} failed.",
            details={"tsa_url": tsa_url, "error": str(exc)},
            occurred_at=requested_at,
        )
        db.commit()
        return jsonify({"error": str(exc)}), 502

    verification = verify_timestamp_response(
        tsr_bytes,
        row["sha256_hash"],
        expected_nonce=nonce_str,
        tsq_bytes=tsq_bytes,
        ca_file_path=current_app.config.get("TSA_CA_FILE"),
        use_default_trust=True,
    )

    if not verification["crypto_valid"]:
        db.execute("BEGIN IMMEDIATE")
        append_event(
            db,
            evidence_id=evidence_id,
            event_type="TIMESTAMP_FAILED",
            actor=actor,
            description=f"TSA response from {tsa_url} failed RFC 3161 cryptographic verification.",
            details={
                "tsa_url": tsa_url,
                "status": verification.get("status"),
                "errors": verification.get("errors"),
            },
            occurred_at=requested_at,
        )
        db.commit()
        return (
            jsonify(
                {
                    "error": "TSA returned a response that failed RFC 3161 verification.",
                    "verification": verification,
                }
            ),
            502,
        )

    ts_id = str(uuid.uuid4())
    timestamps_dir = Path(current_app.config["TIMESTAMPS_DIR"]).resolve()
    tsq_filename = f"{ts_id}.tsq"
    tsr_filename = f"{ts_id}.tsr"
    (timestamps_dir / tsq_filename).write_bytes(tsq_bytes)
    (timestamps_dir / tsr_filename).write_bytes(tsr_bytes)

    try:
        db.execute("BEGIN IMMEDIATE")
        db.execute(
            """
            INSERT INTO timestamps (
                id, evidence_id, tsa_url, hash_algorithm, imprint_hash, nonce,
                tsq_filename, tsr_filename, gen_time, serial_number, policy_oid,
                signer_subject, signer_issuer, signer_cert_fingerprint,
                status, crypto_valid, ca_trust_status, verification_details_json,
                requested_at, last_verified_at
            ) VALUES (?, ?, ?, 'SHA-256', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                ts_id,
                evidence_id,
                tsa_url,
                row["sha256_hash"],
                nonce_str,
                tsq_filename,
                tsr_filename,
                verification.get("gen_time"),
                verification.get("serial_number"),
                verification.get("policy_oid"),
                verification.get("signer_subject"),
                verification.get("signer_issuer"),
                verification.get("signer_cert_fingerprint"),
                verification.get("status"),
                1 if verification["crypto_valid"] else 0,
                verification.get("ca_trust_status"),
                json.dumps(verification, ensure_ascii=False),
                requested_at,
                verification.get("verified_at"),
            ),
        )
        append_event(
            db,
            evidence_id=evidence_id,
            event_type="TIMESTAMP_OBTAINED",
            actor=actor,
            description=(
                f"RFC 3161 timestamp granted by {tsa_url} "
                f"(gen_time: {verification.get('gen_time')}, CA trust: {verification.get('ca_trust_status')})."
            ),
            details={
                "timestamp_id": ts_id,
                "tsa_url": tsa_url,
                "gen_time": verification.get("gen_time"),
                "serial_number": verification.get("serial_number"),
                "policy_oid": verification.get("policy_oid"),
                "ca_trust_status": verification.get("ca_trust_status"),
            },
            occurred_at=requested_at,
        )
        db.commit()
    except Exception as exc:
        db.rollback()
        (timestamps_dir / tsq_filename).unlink(missing_ok=True)
        (timestamps_dir / tsr_filename).unlink(missing_ok=True)
        return jsonify({"error": f"Failed to save timestamp token: {exc}"}), 500

    saved_row = db.execute("SELECT * FROM timestamps WHERE id = ?", (ts_id,)).fetchone()
    return jsonify(_serialize_timestamp_row(saved_row)), 201


@bp.post("/evidence/<evidence_id>/timestamps/<ts_id>/verify")
def verify_saved_timestamp(evidence_id: str, ts_id: str):
    row = _get_evidence_or_404(evidence_id)
    if row is None:
        return jsonify({"error": "Evidence record not found."}), 404

    db = get_db()
    ts_row = db.execute(
        "SELECT * FROM timestamps WHERE id = ? AND evidence_id = ?", (ts_id, evidence_id)
    ).fetchone()
    if ts_row is None:
        return jsonify({"error": "Timestamp record not found."}), 404

    timestamps_dir = Path(current_app.config["TIMESTAMPS_DIR"]).resolve()
    tsr_path = (timestamps_dir / ts_row["tsr_filename"]).resolve()
    tsq_path = (timestamps_dir / ts_row["tsq_filename"]).resolve()
    if timestamps_dir not in tsr_path.parents or not tsr_path.exists():
        return jsonify({"error": "Stored .tsr token file is missing on disk."}), 404

    tsr_bytes = tsr_path.read_bytes()
    tsq_bytes = (
        tsq_path.read_bytes()
        if timestamps_dir in tsq_path.parents and tsq_path.exists()
        else None
    )

    ca_pem_bytes = None
    if request.files.get("ca_file"):
        ca_pem_bytes = request.files["ca_file"].read(5 * 1024 * 1024)
    elif request.is_json:
        ca_pem_str = (request.get_json(silent=True) or {}).get("ca_pem")
        if ca_pem_str:
            ca_pem_bytes = str(ca_pem_str).encode("utf-8")

    verification = verify_timestamp_response(
        tsr_bytes,
        row["sha256_hash"],
        expected_nonce=ts_row["nonce"],
        tsq_bytes=tsq_bytes,
        ca_pem_bytes=ca_pem_bytes,
        ca_file_path=current_app.config.get("TSA_CA_FILE") if not ca_pem_bytes else None,
        use_default_trust=True,
    )

    actor = "System"
    if request.is_json:
        actor = ((request.get_json(silent=True) or {}).get("actor") or "System").strip()

    db.execute("BEGIN IMMEDIATE")
    db.execute(
        """
        UPDATE timestamps
        SET crypto_valid = ?, ca_trust_status = ?, verification_details_json = ?, last_verified_at = ?
        WHERE id = ?
        """,
        (
            1 if verification["crypto_valid"] else 0,
            verification["ca_trust_status"],
            json.dumps(verification, ensure_ascii=False),
            verification["verified_at"],
            ts_id,
        ),
    )
    append_event(
        db,
        evidence_id=evidence_id,
        event_type="TIMESTAMP_VERIFIED",
        actor=actor,
        description=(
            f"Re-verified RFC 3161 timestamp {ts_id[:8]}: "
            f"crypto={'VALID' if verification['crypto_valid'] else 'INVALID'}, "
            f"CA trust={verification['ca_trust_status']}."
        ),
        details={
            "timestamp_id": ts_id,
            "crypto_valid": verification["crypto_valid"],
            "ca_trust_status": verification["ca_trust_status"],
            "errors": verification["errors"],
        },
        occurred_at=verification["verified_at"],
    )
    db.commit()

    return jsonify({"timestamp_id": ts_id, "verification": verification})


@bp.get("/evidence/<evidence_id>/timestamps/<ts_id>/download")
def download_timestamp_tsr(evidence_id: str, ts_id: str):
    db = get_db()
    ts_row = db.execute(
        "SELECT * FROM timestamps WHERE id = ? AND evidence_id = ?", (ts_id, evidence_id)
    ).fetchone()
    if ts_row is None:
        return jsonify({"error": "Timestamp record not found."}), 404
    timestamps_dir = Path(current_app.config["TIMESTAMPS_DIR"]).resolve()
    tsr_path = (timestamps_dir / ts_row["tsr_filename"]).resolve()
    if timestamps_dir not in tsr_path.parents or not tsr_path.exists():
        return jsonify({"error": "Stored .tsr file is missing."}), 404
    return send_file(
        tsr_path,
        as_attachment=True,
        download_name=f"timestamp-{ts_id[:8]}.tsr",
        mimetype="application/timestamp-reply",
    )


@bp.post("/evidence/<evidence_id>/sign")
def sign_evidence_item(evidence_id: str):
    row = _get_evidence_or_404(evidence_id)
    if row is None:
        return jsonify({"error": "Evidence record not found."}), 404

    payload = request.get_json(silent=True) or {}
    signer_label = (payload.get("signer_label") or "").strip() or None
    actor = (payload.get("actor") or signer_label or row["custodian"] or "Unspecified Examiner").strip()

    # Refuse to sign a file whose stored bytes no longer match the recorded SHA-256.
    path = _safe_evidence_path(row["stored_filename"])
    if not path.exists():
        return jsonify({"error": "Cannot sign: stored evidence file is missing on disk."}), 409
    live_hash, _ = sha256_file(path)
    if not compare_hashes(row["sha256_hash"], live_hash):
        return (
            jsonify(
                {
                    "error": (
                        "Cannot sign: stored evidence file hash does not match the "
                        "original recorded SHA-256 hash."
                    )
                }
            ),
            409,
        )

    db = get_db()
    keys_dir = Path(current_app.config["KEYS_DIR"]).resolve()
    passphrase = current_app.config.get("KEY_PASSPHRASE")

    try:
        db.execute("BEGIN IMMEDIATE")
        head_hash = get_latest_event_hash(db, evidence_id)
        sig_record = sign_evidence(
            db,
            keys_dir,
            evidence_row=row,
            custody_head_hash=head_hash,
            signer_label=signer_label,
            passphrase=passphrase,
            auto_create_key=True,
        )
        append_event(
            db,
            evidence_id=evidence_id,
            event_type="EVIDENCE_SIGNED",
            actor=actor,
            description=(
                f"Evidence signed with Ed25519 key {sig_record['key_fingerprint'][:16]}... "
                f"(signer: {sig_record['signer_label']})."
            ),
            details={
                "signature_id": sig_record["id"],
                "algorithm": sig_record["algorithm"],
                "key_fingerprint": sig_record["key_fingerprint"],
                "signer_label": sig_record["signer_label"],
                "custody_head_hash_bound": head_hash,
            },
            occurred_at=sig_record["signed_at"],
        )
        db.commit()
    except Exception as exc:
        db.rollback()
        return jsonify({"error": f"Failed to sign evidence: {exc}"}), 400

    return jsonify(sig_record), 201


@bp.post("/evidence/<evidence_id>/signatures/<sig_id>/verify")
def verify_saved_signature(evidence_id: str, sig_id: str):
    row = _get_evidence_or_404(evidence_id)
    if row is None:
        return jsonify({"error": "Evidence record not found."}), 404

    db = get_db()
    sig_row = db.execute(
        "SELECT * FROM signatures WHERE id = ? AND evidence_id = ?", (sig_id, evidence_id)
    ).fetchone()
    if sig_row is None:
        return jsonify({"error": "Signature record not found."}), 404

    trusted_pem = None
    actor = "System"
    if request.is_json:
        body = request.get_json(silent=True) or {}
        trusted_pem = (body.get("trusted_public_key_pem") or "").strip() or None
        actor = (body.get("actor") or "System").strip() or "System"
    elif request.files.get("trusted_public_key"):
        trusted_pem = request.files["trusted_public_key"].read(128 * 1024).decode(
            "utf-8", errors="replace"
        )

    result = verify_signature_record(
        signed_payload_json=sig_row["signed_payload_json"],
        signature_b64=sig_row["signature_b64"],
        public_key_pem=sig_row["public_key_pem"],
        expected_sha256=row["sha256_hash"],
        expected_key_fingerprint=sig_row["key_fingerprint"],
        trusted_public_key_pem=trusted_pem,
    )
    checked_at = utc_now_iso()

    db.execute("BEGIN IMMEDIATE")
    db.execute(
        "UPDATE signatures SET last_verified_at = ?, last_verified_valid = ? WHERE id = ?",
        (checked_at, 1 if result["valid"] else 0, sig_id),
    )
    append_event(
        db,
        evidence_id=evidence_id,
        event_type="SIGNATURE_VERIFIED",
        actor=actor,
        description=(
            f"Signature {sig_id[:8]} verified: {'VALID' if result['valid'] else 'INVALID'}."
        ),
        details={
            "signature_id": sig_id,
            "valid": result["valid"],
            "trusted_key_supplied": bool(trusted_pem),
            "trusted_key_match": result["trusted_key_match"],
            "errors": result["errors"],
        },
        occurred_at=checked_at,
    )
    db.commit()

    return jsonify({"signature_id": sig_id, "checked_at": checked_at, "verification": result})


@bp.get("/evidence/<evidence_id>/custody")
def get_custody_log(evidence_id: str):
    row = _get_evidence_or_404(evidence_id)
    if row is None:
        return jsonify({"error": "Evidence record not found."}), 404
    db = get_db()
    events = get_evidence_events(db, evidence_id)
    verification = verify_evidence_chain(events, expected_evidence_id=evidence_id)
    return jsonify({"evidence_id": evidence_id, "verification": verification, "events": events})
