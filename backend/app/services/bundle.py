from __future__ import annotations

import json
import sqlite3
import tempfile
import zipfile
from pathlib import Path
from typing import Any

from ..config import BUNDLE_SCHEMA_VERSION, TOOLKIT_VERSION
from .custody import get_evidence_events
from .hashing import sanitize_filename, sha256_file, utc_now_iso


def _build_readme(evidence_row: sqlite3.Row, safe_name: str, bundle_created_at: str) -> str:
    return f"""Evidence Chain — Self-Contained Evidence Bundle
================================================
Toolkit Version: {TOOLKIT_VERSION}
Bundle Schema:   {BUNDLE_SCHEMA_VERSION}
Created (UTC):   {bundle_created_at}

Evidence Item
-------------
Evidence ID:     {evidence_row['id']}
Original Name:   {evidence_row['original_filename']}
Stored Path:     evidence/{safe_name}
File Size:       {evidence_row['file_size']} bytes
MIME Type:       {evidence_row['mime_type']}
SHA-256 Hash:    {evidence_row['sha256_hash']}
Uploaded (UTC):  {evidence_row['uploaded_at']}

Bundle Contents
---------------
- manifest.json            SHA-256 inventory of every file inside this bundle
- evidence/{safe_name}
                           Verbatim original evidence bytes
- metadata.json            Extracted file metadata
- chain_of_custody.json    Tamper-evident hash-chained custody events
- timestamps/              Raw RFC 3161 .tsq requests, .tsr tokens, and JSON details
- signatures/              Ed25519 signature records and public key PEM files
- README.txt               This verification guide

Independent Verification
------------------------
1. Verify via the Evidence Chain web interface on the "Independent Verifier" page.
2. Verify completely offline using the standalone CLI tool (no server required):
       python verify_bundle.py <path-to-this-bundle.zip>
   Optionally pass trusted external anchors:
       python verify_bundle.py <bundle.zip> --trusted-pubkey <pubkey.pem> --tsa-ca <ca.pem>
3. Manual SHA-256 check of the extracted evidence file:
   Windows PowerShell:
       Get-FileHash "evidence\\{safe_name}" -Algorithm SHA256
   Linux / macOS:
       sha256sum "evidence/{safe_name}"
   Expected digest: {evidence_row['sha256_hash']}
"""


def create_evidence_bundle(
    conn: sqlite3.Connection,
    *,
    evidence_row: sqlite3.Row,
    uploads_dir: Path,
    timestamps_dir: Path,
) -> tuple[Path, str, str, int]:
    """Build a verifiable ZIP evidence bundle on disk as a temp file.

    Returns (temp_zip_path, download_filename, bundle_sha256_hex, bundle_size_bytes).
    Caller is responsible for unlinking temp_zip_path after sending it.
    """
    evidence_id = str(evidence_row["id"])
    safe_name = sanitize_filename(evidence_row["original_filename"])
    evidence_path = (uploads_dir / evidence_row["stored_filename"]).resolve()
    if uploads_dir.resolve() not in evidence_path.parents or not evidence_path.exists():
        raise FileNotFoundError(
            f"Original stored evidence file is missing for evidence ID {evidence_id}."
        )

    bundle_created_at = utc_now_iso()
    custody_events = get_evidence_events(conn, evidence_id)
    custody_head_hash = custody_events[-1]["event_hash"] if custody_events else None

    ts_rows = conn.execute(
        "SELECT * FROM timestamps WHERE evidence_id = ? ORDER BY requested_at ASC",
        (evidence_id,),
    ).fetchall()
    sig_rows = conn.execute(
        "SELECT * FROM signatures WHERE evidence_id = ? ORDER BY signed_at ASC",
        (evidence_id,),
    ).fetchall()

    try:
        metadata_obj = json.loads(evidence_row["metadata_json"])
    except (ValueError, TypeError):
        metadata_obj = {}

    tmp = tempfile.NamedTemporaryFile(
        prefix="evichain_bundle_", suffix=".zip", delete=False
    )
    tmp_path = Path(tmp.name)
    tmp.close()

    file_entries: list[dict[str, Any]] = []

    def add_bytes(zf: zipfile.ZipFile, arcname: str, data: bytes) -> None:
        from .hashing import sha256_bytes

        zf.writestr(arcname, data)
        file_entries.append(
            {
                "path": arcname,
                "size": len(data),
                "sha256": sha256_bytes(data),
            }
        )

    def add_file(zf: zipfile.ZipFile, arcname: str, src_path: Path) -> None:
        digest, size = sha256_file(src_path)
        zf.write(src_path, arcname=arcname)
        file_entries.append(
            {
                "path": arcname,
                "size": size,
                "sha256": digest,
            }
        )

    try:
        with zipfile.ZipFile(tmp_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            evidence_arcname = f"evidence/{safe_name}"
            add_file(zf, evidence_arcname, evidence_path)

            metadata_bytes = json.dumps(metadata_obj, indent=2, ensure_ascii=False).encode("utf-8")
            add_bytes(zf, "metadata.json", metadata_bytes)

            custody_doc = {
                "evidence_id": evidence_id,
                "event_count": len(custody_events),
                "head_hash": custody_head_hash,
                "events": custody_events,
            }
            add_bytes(
                zf,
                "chain_of_custody.json",
                json.dumps(custody_doc, indent=2, ensure_ascii=False).encode("utf-8"),
            )

            timestamp_manifest: list[dict[str, Any]] = []
            for ts in ts_rows:
                ts_id = str(ts["id"])
                tsq_path = (timestamps_dir / ts["tsq_filename"]).resolve()
                tsr_path = (timestamps_dir / ts["tsr_filename"]).resolve()
                tsq_arc = f"timestamps/timestamp_{ts_id}.tsq"
                tsr_arc = f"timestamps/timestamp_{ts_id}.tsr"
                meta_arc = f"timestamps/timestamp_{ts_id}.json"

                if timestamps_dir.resolve() in tsq_path.parents and tsq_path.exists():
                    add_file(zf, tsq_arc, tsq_path)
                else:
                    tsq_arc = ""
                if timestamps_dir.resolve() in tsr_path.parents and tsr_path.exists():
                    add_file(zf, tsr_arc, tsr_path)
                else:
                    raise FileNotFoundError(
                        f"Stored timestamp token file missing for timestamp ID {ts_id}."
                    )

                ts_info = {
                    "id": ts_id,
                    "evidence_id": evidence_id,
                    "tsa_url": ts["tsa_url"],
                    "hash_algorithm": ts["hash_algorithm"],
                    "imprint_hash": ts["imprint_hash"],
                    "nonce": ts["nonce"],
                    "tsq_file": tsq_arc or None,
                    "tsr_file": tsr_arc,
                    "gen_time": ts["gen_time"],
                    "serial_number": ts["serial_number"],
                    "policy_oid": ts["policy_oid"],
                    "signer_subject": ts["signer_subject"],
                    "signer_issuer": ts["signer_issuer"],
                    "signer_cert_fingerprint": ts["signer_cert_fingerprint"],
                    "status": ts["status"],
                    "requested_at": ts["requested_at"],
                }
                add_bytes(
                    zf,
                    meta_arc,
                    json.dumps(ts_info, indent=2, ensure_ascii=False).encode("utf-8"),
                )
                timestamp_manifest.append(
                    {
                        "id": ts_id,
                        "metadata_file": meta_arc,
                        "tsq_file": tsq_arc or None,
                        "tsr_file": tsr_arc,
                    }
                )

            signature_manifest: list[dict[str, Any]] = []
            written_pubkeys: set[str] = set()
            for sig in sig_rows:
                sig_id = str(sig["id"])
                fp = str(sig["key_fingerprint"])
                pub_arc = f"signatures/public_key_{fp[:16]}.pem"
                if pub_arc not in written_pubkeys:
                    add_bytes(zf, pub_arc, sig["public_key_pem"].encode("ascii"))
                    written_pubkeys.add(pub_arc)

                sig_arc = f"signatures/signature_{sig_id}.json"
                sig_info = {
                    "id": sig_id,
                    "evidence_id": evidence_id,
                    "key_fingerprint": fp,
                    "algorithm": sig["algorithm"],
                    "signer_label": sig["signer_label"],
                    "signed_payload_json": sig["signed_payload_json"],
                    "signature_b64": sig["signature_b64"],
                    "public_key_file": pub_arc,
                    "public_key_pem": sig["public_key_pem"],
                    "custody_head_hash": sig["custody_head_hash"],
                    "signed_at": sig["signed_at"],
                }
                add_bytes(
                    zf,
                    sig_arc,
                    json.dumps(sig_info, indent=2, ensure_ascii=False).encode("utf-8"),
                )
                signature_manifest.append(
                    {
                        "id": sig_id,
                        "signature_file": sig_arc,
                        "public_key_file": pub_arc,
                        "key_fingerprint": fp,
                    }
                )

            readme_bytes = _build_readme(evidence_row, safe_name, bundle_created_at).encode("utf-8")
            add_bytes(zf, "README.txt", readme_bytes)

            manifest = {
                "schema_version": BUNDLE_SCHEMA_VERSION,
                "toolkit": "Evidence Chain",
                "toolkit_version": TOOLKIT_VERSION,
                "created_at": bundle_created_at,
                "evidence": {
                    "id": evidence_id,
                    "original_filename": evidence_row["original_filename"],
                    "bundle_path": evidence_arcname,
                    "file_size": int(evidence_row["file_size"]),
                    "mime_type": evidence_row["mime_type"],
                    "sha256": evidence_row["sha256_hash"],
                    "case_reference": evidence_row["case_reference"],
                    "custodian": evidence_row["custodian"],
                    "description": evidence_row["description"],
                    "uploaded_at": evidence_row["uploaded_at"],
                },
                "custody": {
                    "file": "chain_of_custody.json",
                    "event_count": len(custody_events),
                    "head_hash": custody_head_hash,
                },
                "metadata_file": "metadata.json",
                "timestamps": timestamp_manifest,
                "signatures": signature_manifest,
                "files": sorted(file_entries, key=lambda x: x["path"]),
            }
            zf.writestr(
                "manifest.json",
                json.dumps(manifest, indent=2, ensure_ascii=False).encode("utf-8"),
            )

        bundle_sha256, bundle_size = sha256_file(tmp_path)
        download_name = f"evidence-bundle-{evidence_id[:8]}.zip"
        return tmp_path, download_name, bundle_sha256, bundle_size
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
