from __future__ import annotations

from flask import Blueprint, current_app, jsonify

from ..config import TOOLKIT_VERSION
from ..db import get_db
from ..services.custody import verify_global_chain
from ..services.hashing import human_file_size
from ..services.signing import get_active_key_row

bp = Blueprint("dashboard", __name__)


@bp.get("/health")
def health():
    return jsonify(
        {
            "status": "ok",
            "toolkit": "Evidence Chain",
            "version": TOOLKIT_VERSION,
        }
    )


@bp.get("/dashboard")
def dashboard_overview():
    db = get_db()

    counts = db.execute(
        """
        SELECT
            COUNT(*) AS total_evidence,
            COALESCE(SUM(file_size), 0) AS total_bytes,
            COALESCE(SUM(CASE WHEN integrity_status = 'INTACT' THEN 1 ELSE 0 END), 0) AS intact_count,
            COALESCE(SUM(CASE WHEN integrity_status = 'TAMPERED' THEN 1 ELSE 0 END), 0) AS tampered_count,
            COALESCE(SUM(CASE WHEN integrity_status = 'MISSING' THEN 1 ELSE 0 END), 0) AS missing_count
        FROM evidence
        """
    ).fetchone()

    timestamped_count = db.execute(
        "SELECT COUNT(DISTINCT evidence_id) AS cnt FROM timestamps WHERE crypto_valid = 1"
    ).fetchone()["cnt"]
    signed_count = db.execute(
        "SELECT COUNT(DISTINCT evidence_id) AS cnt FROM signatures"
    ).fetchone()["cnt"]
    total_timestamps = db.execute("SELECT COUNT(*) AS cnt FROM timestamps").fetchone()["cnt"]
    total_signatures = db.execute("SELECT COUNT(*) AS cnt FROM signatures").fetchone()["cnt"]
    total_custody_events = db.execute("SELECT COUNT(*) AS cnt FROM custody_events").fetchone()["cnt"]

    recent_rows = db.execute(
        """
        SELECT e.id, e.original_filename, e.file_size, e.mime_type, e.sha256_hash,
               e.case_reference, e.custodian, e.uploaded_at, e.integrity_status, e.last_verified_at,
               (SELECT COUNT(*) FROM timestamps t WHERE t.evidence_id = e.id AND t.crypto_valid = 1) AS timestamp_count,
               (SELECT COUNT(*) FROM signatures s WHERE s.evidence_id = e.id) AS signature_count
        FROM evidence e
        ORDER BY e.uploaded_at DESC
        LIMIT 10
        """
    ).fetchall()

    recent_evidence = [
        {
            "id": r["id"],
            "original_filename": r["original_filename"],
            "file_size": r["file_size"],
            "file_size_human": human_file_size(r["file_size"]),
            "mime_type": r["mime_type"],
            "sha256_hash": r["sha256_hash"],
            "case_reference": r["case_reference"],
            "custodian": r["custodian"],
            "uploaded_at": r["uploaded_at"],
            "integrity_status": r["integrity_status"],
            "last_verified_at": r["last_verified_at"],
            "timestamp_count": r["timestamp_count"],
            "signature_count": r["signature_count"],
        }
        for r in recent_rows
    ]

    custody_check = verify_global_chain(db)
    active_key = get_active_key_row(db)

    return jsonify(
        {
            "metrics": {
                "total_evidence": counts["total_evidence"],
                "total_bytes": counts["total_bytes"],
                "total_size_human": human_file_size(counts["total_bytes"]),
                "intact_count": counts["intact_count"],
                "tampered_count": counts["tampered_count"],
                "missing_count": counts["missing_count"],
                "timestamped_evidence_count": timestamped_count,
                "signed_evidence_count": signed_count,
                "total_timestamps": total_timestamps,
                "total_signatures": total_signatures,
                "total_custody_events": total_custody_events,
            },
            "system": {
                "toolkit_version": TOOLKIT_VERSION,
                "tsa_url": current_app.config["TSA_URL"],
                "tsa_ca_file_configured": bool(current_app.config.get("TSA_CA_FILE")),
                "tsa_ca_file": current_app.config.get("TSA_CA_FILE"),
                "signing_key": {
                    "configured": active_key is not None,
                    "fingerprint": active_key["fingerprint"] if active_key else None,
                    "label": active_key["label"] if active_key else None,
                    "algorithm": active_key["algorithm"] if active_key else None,
                    "is_encrypted": bool(active_key["is_encrypted"]) if active_key else False,
                    "created_at": active_key["created_at"] if active_key else None,
                },
                "custody_ledger": custody_check,
            },
            "recent_evidence": recent_evidence,
        }
    )


@bp.get("/custody/verify")
def verify_ledger():
    db = get_db()
    return jsonify(verify_global_chain(db))
