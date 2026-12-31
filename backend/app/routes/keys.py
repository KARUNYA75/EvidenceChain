from __future__ import annotations

import io
from pathlib import Path

from flask import Blueprint, current_app, jsonify, request, send_file

from ..db import get_db
from ..services.signing import generate_signing_key, get_active_key_row, list_keys

bp = Blueprint("keys", __name__)


@bp.get("/keys")
def get_keys():
    db = get_db()
    keys = list_keys(db)
    active = next((k for k in keys if k["is_active"]), None)
    return jsonify({"active_key": active, "keys": keys})


@bp.post("/keys/generate")
def create_key():
    payload = request.get_json(silent=True) or {}
    label = (payload.get("label") or "Evidence Chain Local Signing Key").strip()
    passphrase = current_app.config.get("KEY_PASSPHRASE")
    keys_dir = Path(current_app.config["KEYS_DIR"]).resolve()

    db = get_db()
    try:
        db.execute("BEGIN IMMEDIATE")
        key_info = generate_signing_key(
            db, keys_dir, label=label, passphrase=passphrase, set_active=True
        )
        db.commit()
    except Exception as exc:
        db.rollback()
        return jsonify({"error": f"Failed to generate Ed25519 signing key: {exc}"}), 500

    return jsonify(key_info), 201


@bp.get("/keys/active/public")
def download_active_public_key():
    db = get_db()
    row = get_active_key_row(db)
    if row is None:
        return jsonify({"error": "No active signing key exists yet."}), 404
    pem_bytes = row["public_key_pem"].encode("ascii")
    return send_file(
        io.BytesIO(pem_bytes),
        as_attachment=True,
        download_name=f"evidence-chain-pubkey-{row['fingerprint'][:16]}.pem",
        mimetype="application/x-pem-file",
    )


@bp.get("/keys/<fingerprint>/public")
def download_public_key(fingerprint: str):
    db = get_db()
    row = db.execute(
        "SELECT * FROM signing_keys WHERE fingerprint = ?", (fingerprint,)
    ).fetchone()
    if row is None:
        return jsonify({"error": "Signing key not found."}), 404
    pem_bytes = row["public_key_pem"].encode("ascii")
    return send_file(
        io.BytesIO(pem_bytes),
        as_attachment=True,
        download_name=f"evidence-chain-pubkey-{row['fingerprint'][:16]}.pem",
        mimetype="application/x-pem-file",
    )
