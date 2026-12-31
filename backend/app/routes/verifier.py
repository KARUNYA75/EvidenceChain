from __future__ import annotations

import tempfile
from pathlib import Path

from flask import Blueprint, current_app, jsonify, request

from ..services.verifier import verify_bundle_zip

bp = Blueprint("verifier", __name__)


@bp.post("/verify/bundle")
def verify_uploaded_bundle():
    """Completely stateless independent verifier: does not read or modify SQLite."""
    if "bundle" not in request.files:
        return jsonify({"error": "No 'bundle' ZIP file was provided."}), 400
    bundle_file = request.files["bundle"]
    if not bundle_file or not bundle_file.filename:
        return jsonify({"error": "Please select an Evidence Bundle (.zip) file to verify."}), 400

    trusted_pubkey_pem: str | None = None
    if request.files.get("trusted_public_key"):
        trusted_pubkey_pem = (
            request.files["trusted_public_key"].read(128 * 1024).decode("utf-8", errors="replace").strip()
            or None
        )
    elif request.form.get("trusted_public_key_pem"):
        trusted_pubkey_pem = request.form.get("trusted_public_key_pem", "").strip() or None

    tsa_ca_pem_bytes: bytes | None = None
    if request.files.get("tsa_ca_cert"):
        tsa_ca_pem_bytes = request.files["tsa_ca_cert"].read(5 * 1024 * 1024) or None
    elif request.form.get("tsa_ca_pem"):
        pem_str = request.form.get("tsa_ca_pem", "").strip()
        tsa_ca_pem_bytes = pem_str.encode("utf-8") if pem_str else None

    tmp = tempfile.NamedTemporaryFile(prefix="evichain_verify_", suffix=".zip", delete=False)
    tmp_path = Path(tmp.name)
    tmp.close()

    max_bytes = current_app.config.get("MAX_BUNDLE_UPLOAD_BYTES", 200 * 1024 * 1024)
    total = 0
    try:
        with open(tmp_path, "wb") as out_fh:
            while True:
                chunk = bundle_file.stream.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    tmp_path.unlink(missing_ok=True)
                    return jsonify({"error": "Bundle exceeds maximum verification size limit."}), 413
                out_fh.write(chunk)

        result = verify_bundle_zip(
            tmp_path,
            trusted_public_key_pem=trusted_pubkey_pem,
            tsa_ca_pem_bytes=tsa_ca_pem_bytes,
            use_default_tsa_trust=True,
        )
        result["uploaded_bundle_filename"] = bundle_file.filename
        return jsonify(result)
    finally:
        tmp_path.unlink(missing_ok=True)
