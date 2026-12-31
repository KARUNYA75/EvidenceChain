from __future__ import annotations

import json
import posixpath
import stat
import zipfile
from pathlib import Path
from typing import Any

from .custody import verify_evidence_chain
from .hashing import compare_hashes, sha256_bytes, utc_now_iso
from .signing import verify_signature_record
from .timestamping import verify_timestamp_response

MAX_ARCHIVE_ENTRIES = 500
MAX_SINGLE_ENTRY_BYTES = 250 * 1024 * 1024
MAX_TOTAL_UNCOMPRESSED_BYTES = 500 * 1024 * 1024


def _is_safe_arcname(name: str) -> bool:
    if not name or "\x00" in name or "\\" in name:
        return False
    if name.startswith("/") or (len(name) >= 2 and name[1] == ":"):
        return False
    normalized = posixpath.normpath(name)
    if normalized.startswith("../") or normalized == ".." or normalized.startswith("/"):
        return False
    return True


def _is_symlink(info: zipfile.ZipInfo) -> bool:
    mode = info.external_attr >> 16
    return stat.S_ISLNK(mode)


def _read_entry_bounded(zf: zipfile.ZipFile, info: zipfile.ZipInfo, max_bytes: int) -> bytes:
    total = 0
    chunks: list[bytes] = []
    with zf.open(info, "r") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(
                    f"Archive entry '{info.filename}' exceeds safety limit ({max_bytes} bytes)."
                )
            chunks.append(chunk)
    return b"".join(chunks)


def _hash_entry_stream(zf: zipfile.ZipFile, info: zipfile.ZipInfo, max_bytes: int) -> tuple[str, int]:
    import hashlib

    digest = hashlib.sha256()
    total = 0
    with zf.open(info, "r") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(
                    f"Archive entry '{info.filename}' exceeds safety limit ({max_bytes} bytes)."
                )
            digest.update(chunk)
    return digest.hexdigest(), total


def verify_bundle_zip(
    zip_path: Path | str,
    *,
    trusted_public_key_pem: str | None = None,
    tsa_ca_pem_bytes: bytes | None = None,
    use_default_tsa_trust: bool = True,
) -> dict[str, Any]:
    """Independently and statelessly verify an Evidence Chain ZIP bundle."""
    verified_at = utc_now_iso()
    checks: list[dict[str, Any]] = []
    timestamp_results: list[dict[str, Any]] = []
    signature_results: list[dict[str, Any]] = []
    custody_result: dict[str, Any] | None = None
    manifest_summary: dict[str, Any] | None = None
    evidence_summary: dict[str, Any] | None = None
    warnings: list[str] = []
    errors: list[str] = []

    def add_check(name: str, status: str, detail: str) -> None:
        checks.append({"name": name, "status": status, "detail": detail})
        if status == "FAIL":
            errors.append(f"{name}: {detail}")
        elif status == "WARN":
            warnings.append(f"{name}: {detail}")

    def finalize() -> dict[str, Any]:
        if any(c["status"] == "FAIL" for c in checks):
            verdict = "FAILED"
        elif any(c["status"] == "WARN" for c in checks):
            verdict = "VERIFIED_WITH_WARNINGS"
        else:
            verdict = "VERIFIED"
        return {
            "verdict": verdict,
            "verified_at": verified_at,
            "checks": checks,
            "evidence": evidence_summary,
            "manifest": manifest_summary,
            "custody": custody_result,
            "timestamps": timestamp_results,
            "signatures": signature_results,
            "errors": errors,
            "warnings": warnings,
            "summary": {
                "passed": sum(1 for c in checks if c["status"] == "PASS"),
                "warnings": sum(1 for c in checks if c["status"] == "WARN"),
                "failed": sum(1 for c in checks if c["status"] == "FAIL"),
            },
        }

    bundle_path = Path(zip_path)
    if not bundle_path.exists():
        add_check("Archive readability", "FAIL", "Bundle file does not exist.")
        return finalize()

    try:
        bundle_digest_hex, bundle_size_bytes = _hash_file_local(bundle_path)
    except OSError as exc:
        add_check("Archive readability", "FAIL", f"Could not read bundle file: {exc}")
        return finalize()

    if not zipfile.is_zipfile(bundle_path):
        add_check("Archive format", "FAIL", "Uploaded file is not a valid ZIP archive.")
        return finalize()

    try:
        zf = zipfile.ZipFile(bundle_path, "r")
    except Exception as exc:
        add_check("Archive format", "FAIL", f"Failed to open ZIP archive: {exc}")
        return finalize()

    with zf:
        entries = zf.infolist()
        if len(entries) > MAX_ARCHIVE_ENTRIES:
            add_check(
                "Archive safety",
                "FAIL",
                f"Bundle contains {len(entries)} entries (max allowed: {MAX_ARCHIVE_ENTRIES}).",
            )
            return finalize()

        seen_names: set[str] = set()
        info_by_name: dict[str, zipfile.ZipInfo] = {}
        total_declared = 0
        for info in entries:
            if info.is_dir():
                continue
            if not _is_safe_arcname(info.filename):
                add_check(
                    "Archive safety",
                    "FAIL",
                    f"Unsafe entry path detected inside archive: '{info.filename}'.",
                )
                return finalize()
            if _is_symlink(info):
                add_check(
                    "Archive safety",
                    "FAIL",
                    f"Symbolic link entry is forbidden inside bundle: '{info.filename}'.",
                )
                return finalize()
            if info.filename in seen_names:
                add_check(
                    "Archive safety",
                    "FAIL",
                    f"Duplicate entry path detected inside bundle: '{info.filename}'.",
                )
                return finalize()
            if info.file_size > MAX_SINGLE_ENTRY_BYTES:
                add_check(
                    "Archive safety",
                    "FAIL",
                    f"Entry '{info.filename}' exceeds max size limit.",
                )
                return finalize()
            total_declared += info.file_size
            if total_declared > MAX_TOTAL_UNCOMPRESSED_BYTES:
                add_check(
                    "Archive safety",
                    "FAIL",
                    "Bundle total uncompressed size exceeds safety limit.",
                )
                return finalize()
            if (
                info.file_size > 10 * 1024 * 1024
                and info.compress_size > 0
                and (info.file_size / info.compress_size) > 100
            ):
                add_check(
                    "Archive safety",
                    "FAIL",
                    f"Entry '{info.filename}' has a suspicious compression ratio.",
                )
                return finalize()
            seen_names.add(info.filename)
            info_by_name[info.filename] = info

        add_check(
            "Archive format & safety",
            "PASS",
            f"Valid ZIP archive with {len(info_by_name)} safe files (bundle SHA-256: {bundle_digest_hex}).",
        )

        # 1. Load and validate manifest.json.
        if "manifest.json" not in info_by_name:
            add_check("Manifest presence", "FAIL", "Required manifest.json is missing from bundle.")
            return finalize()

        try:
            manifest_bytes = _read_entry_bounded(
                zf, info_by_name["manifest.json"], 10 * 1024 * 1024
            )
            manifest = json.loads(manifest_bytes.decode("utf-8"))
            if not isinstance(manifest, dict):
                raise ValueError("manifest.json must be a JSON object.")
        except Exception as exc:
            add_check("Manifest parsing", "FAIL", f"Failed to parse manifest.json: {exc}")
            return finalize()

        manifest_summary = {
            "schema_version": manifest.get("schema_version"),
            "toolkit": manifest.get("toolkit"),
            "toolkit_version": manifest.get("toolkit_version"),
            "created_at": manifest.get("created_at"),
            "bundle_sha256": bundle_digest_hex,
            "bundle_size": bundle_size_bytes,
            "listed_file_count": len(manifest.get("files") or []),
        }

        ev_meta = manifest.get("evidence")
        if not isinstance(ev_meta, dict) or not ev_meta.get("sha256") or not ev_meta.get("bundle_path"):
            add_check(
                "Manifest structure",
                "FAIL",
                "manifest.json is missing required evidence metadata (bundle_path or sha256).",
            )
            return finalize()

        evidence_summary = ev_meta
        expected_ev_sha256 = str(ev_meta["sha256"]).lower()
        evidence_arcname = str(ev_meta["bundle_path"])
        add_check(
            "Manifest structure",
            "PASS",
            f"Schema v{manifest.get('schema_version')} for evidence ID {ev_meta.get('id')}.",
        )

        # 2. Verify every file listed in manifest.json AND detect unexpected extra files.
        listed_files = manifest.get("files")
        if not isinstance(listed_files, list) or not listed_files:
            add_check("Bundle file inventory", "FAIL", "manifest.json has an empty or invalid 'files' list.")
            return finalize()

        listed_paths: set[str] = set()
        inventory_errors: list[str] = []
        computed_file_hashes: dict[str, tuple[str, int]] = {}

        for entry in listed_files:
            if not isinstance(entry, dict) or "path" not in entry or "sha256" not in entry:
                inventory_errors.append("Invalid entry inside manifest 'files' array.")
                continue
            path = str(entry["path"])
            listed_paths.add(path)
            if path not in info_by_name:
                inventory_errors.append(f"Listed file missing from bundle: {path}")
                continue
            try:
                digest, size = _hash_entry_stream(zf, info_by_name[path], MAX_SINGLE_ENTRY_BYTES)
                computed_file_hashes[path] = (digest, size)
            except Exception as exc:
                inventory_errors.append(f"Could not read/hash '{path}': {exc}")
                continue
            if not compare_hashes(str(entry["sha256"]), digest):
                inventory_errors.append(
                    f"SHA-256 mismatch for '{path}': manifest={entry['sha256']}, actual={digest}."
                )
            if "size" in entry and int(entry["size"]) != size:
                inventory_errors.append(
                    f"Byte size mismatch for '{path}': manifest={entry['size']}, actual={size}."
                )

        unexpected_files = sorted(set(info_by_name.keys()) - listed_paths - {"manifest.json"})
        if unexpected_files:
            inventory_errors.append(
                f"Unexpected files not listed in manifest.json: {', '.join(unexpected_files)}"
            )

        if inventory_errors:
            add_check("Bundle file inventory", "FAIL", " | ".join(inventory_errors))
        else:
            add_check(
                "Bundle file inventory",
                "PASS",
                f"All {len(listed_paths)} files match their manifest SHA-256 digests and byte sizes.",
            )

        # 3. Verify original evidence file hash & size against manifest.evidence.
        if evidence_arcname not in info_by_name:
            add_check(
                "Evidence file integrity",
                "FAIL",
                f"Evidence file '{evidence_arcname}' is missing from bundle.",
            )
        else:
            ev_pair = computed_file_hashes.get(evidence_arcname)
            if ev_pair is None:
                ev_pair = _hash_entry_stream(zf, info_by_name[evidence_arcname], MAX_SINGLE_ENTRY_BYTES)
            ev_digest, ev_size = ev_pair
            expected_size = ev_meta.get("file_size")
            if not compare_hashes(expected_ev_sha256, ev_digest):
                add_check(
                    "Evidence file integrity",
                    "FAIL",
                    f"TAMPERING DETECTED: Evidence SHA-256 mismatch (manifest={expected_ev_sha256}, actual={ev_digest}).",
                )
            elif expected_size is not None and int(expected_size) != ev_size:
                add_check(
                    "Evidence file integrity",
                    "FAIL",
                    f"Evidence size mismatch (manifest={expected_size}, actual={ev_size}).",
                )
            else:
                add_check(
                    "Evidence file integrity",
                    "PASS",
                    f"Original evidence matches SHA-256 {ev_digest} ({ev_size} bytes).",
                )

        # 4. Verify Chain of Custody hash chain.
        custody_meta = manifest.get("custody") or {}
        custody_file = str(custody_meta.get("file") or "chain_of_custody.json")
        if custody_file not in info_by_name:
            add_check("Chain of custody", "FAIL", f"Missing custody file '{custody_file}'.")
        else:
            try:
                custody_obj = json.loads(
                    _read_entry_bounded(zf, info_by_name[custody_file], 25 * 1024 * 1024).decode(
                        "utf-8"
                    )
                )
                events = custody_obj.get("events")
                if not isinstance(events, list):
                    raise ValueError("'events' field must be a list.")
                expected_head = custody_meta.get("head_hash") or custody_obj.get("head_hash")
                custody_result = verify_evidence_chain(
                    events,
                    expected_evidence_id=str(ev_meta.get("id") or "") or None,
                    expected_head_hash=expected_head,
                )
                if custody_result["valid"]:
                    add_check(
                        "Chain of custody",
                        "PASS",
                        f"Verified {custody_result['event_count']} hash-chained events (head: {custody_result['head_hash']}).",
                    )
                else:
                    add_check(
                        "Chain of custody",
                        "FAIL",
                        " | ".join(custody_result["errors"]),
                    )
            except Exception as exc:
                add_check("Chain of custody", "FAIL", f"Failed to verify custody log: {exc}")

        # 5. Verify RFC 3161 timestamps.
        manifest_timestamps = manifest.get("timestamps") or []
        if not manifest_timestamps:
            add_check(
                "RFC 3161 timestamps",
                "WARN",
                "No RFC 3161 timestamp tokens are included in this bundle.",
            )
        else:
            for idx, ts_ref in enumerate(manifest_timestamps, start=1):
                ts_id = ts_ref.get("id") or f"#{idx}"
                tsr_file = ts_ref.get("tsr_file")
                tsq_file = ts_ref.get("tsq_file")
                meta_file = ts_ref.get("metadata_file")
                expected_nonce = None
                tsa_url = None
                if meta_file and meta_file in info_by_name:
                    try:
                        ts_meta = json.loads(
                            _read_entry_bounded(zf, info_by_name[meta_file], 2 * 1024 * 1024).decode(
                                "utf-8"
                            )
                        )
                        expected_nonce = ts_meta.get("nonce")
                        tsa_url = ts_meta.get("tsa_url")
                    except Exception:
                        pass

                if not tsr_file or tsr_file not in info_by_name:
                    add_check(
                        f"RFC 3161 timestamp ({str(ts_id)[:8]})",
                        "FAIL",
                        f"Missing .tsr token file '{tsr_file}'.",
                    )
                    continue

                tsr_bytes = _read_entry_bounded(zf, info_by_name[tsr_file], 5 * 1024 * 1024)
                tsq_bytes = None
                if tsq_file and tsq_file in info_by_name:
                    tsq_bytes = _read_entry_bounded(zf, info_by_name[tsq_file], 1 * 1024 * 1024)

                ts_res = verify_timestamp_response(
                    tsr_bytes,
                    expected_ev_sha256,
                    expected_nonce=expected_nonce,
                    tsq_bytes=tsq_bytes,
                    ca_pem_bytes=tsa_ca_pem_bytes,
                    use_default_trust=use_default_tsa_trust,
                )
                ts_res["id"] = ts_id
                ts_res["tsa_url"] = tsa_url
                timestamp_results.append(ts_res)

                if not ts_res["crypto_valid"]:
                    add_check(
                        f"RFC 3161 timestamp ({str(ts_id)[:8]})",
                        "FAIL",
                        " | ".join(ts_res["errors"]) or "Timestamp cryptographic check failed.",
                    )
                elif ts_res["ca_trust_status"] != "TRUSTED":
                    add_check(
                        f"RFC 3161 timestamp ({str(ts_id)[:8]})",
                        "WARN",
                        f"Cryptographically valid at {ts_res['gen_time']}, but CA chain status is "
                        f"{ts_res['ca_trust_status']}. {ts_res['ca_trust_detail']}",
                    )
                else:
                    add_check(
                        f"RFC 3161 timestamp ({str(ts_id)[:8]})",
                        "PASS",
                        f"Cryptographically valid and CA-trusted at {ts_res['gen_time']} "
                        f"(serial {ts_res['serial_number']}).",
                    )

        # 6. Verify digital signatures.
        manifest_signatures = manifest.get("signatures") or []
        if not manifest_signatures:
            if trusted_public_key_pem:
                add_check(
                    "Digital signatures",
                    "FAIL",
                    "A trusted public key was supplied, but this bundle contains no digital signatures.",
                )
            else:
                add_check(
                    "Digital signatures",
                    "WARN",
                    "No digital signatures are included in this bundle.",
                )
        else:
            for idx, sig_ref in enumerate(manifest_signatures, start=1):
                sig_id = sig_ref.get("id") or f"#{idx}"
                sig_file = sig_ref.get("signature_file")
                if not sig_file or sig_file not in info_by_name:
                    add_check(
                        f"Digital signature ({str(sig_id)[:8]})",
                        "FAIL",
                        f"Missing signature file '{sig_file}'.",
                    )
                    continue

                try:
                    sig_doc = json.loads(
                        _read_entry_bounded(zf, info_by_name[sig_file], 2 * 1024 * 1024).decode(
                            "utf-8"
                        )
                    )
                except Exception as exc:
                    add_check(
                        f"Digital signature ({str(sig_id)[:8]})",
                        "FAIL",
                        f"Failed to parse signature JSON: {exc}",
                    )
                    continue

                pub_pem = sig_doc.get("public_key_pem")
                pub_file = sig_ref.get("public_key_file") or sig_doc.get("public_key_file")
                if not pub_pem and pub_file and pub_file in info_by_name:
                    pub_pem = _read_entry_bounded(zf, info_by_name[pub_file], 128 * 1024).decode(
                        "utf-8"
                    )
                elif pub_pem and pub_file and pub_file in info_by_name:
                    pem_from_file = _read_entry_bounded(
                        zf, info_by_name[pub_file], 128 * 1024
                    ).decode("utf-8")
                    if pem_from_file.strip() != str(pub_pem).strip():
                        add_check(
                            f"Digital signature ({str(sig_id)[:8]})",
                            "FAIL",
                            f"Embedded public_key_pem in {sig_file} differs from {pub_file}.",
                        )
                        continue

                sig_res = verify_signature_record(
                    signed_payload_json=str(sig_doc.get("signed_payload_json", "")),
                    signature_b64=str(sig_doc.get("signature_b64", "")),
                    public_key_pem=str(pub_pem or ""),
                    expected_sha256=expected_ev_sha256,
                    expected_key_fingerprint=sig_doc.get("key_fingerprint"),
                    trusted_public_key_pem=trusted_public_key_pem,
                )
                sig_res["id"] = sig_id
                sig_res["signer_label"] = sig_doc.get("signer_label")
                sig_res["signed_at"] = sig_doc.get("signed_at")
                signature_results.append(sig_res)

                # Optional check: verify signature's recorded custody_head_hash actually exists in custody events.
                sig_head = sig_doc.get("custody_head_hash")
                head_note = ""
                if sig_head and custody_result and custody_result.get("valid"):
                    custody_hashes = {
                        str(ev.get("event_hash", "")).lower()
                        for ev in (
                            json.loads(
                                _read_entry_bounded(
                                    zf, info_by_name[custody_file], 25 * 1024 * 1024
                                ).decode("utf-8")
                            ).get("events")
                            or []
                        )
                    }
                    if sig_head.lower() not in custody_hashes:
                        sig_res["valid"] = False
                        sig_res["errors"].append(
                            f"custody_head_hash ({sig_head}) referenced by signature is absent from chain_of_custody.json."
                        )
                    else:
                        head_note = " Custody chain checkpoint matched."

                if not sig_res["valid"]:
                    add_check(
                        f"Digital signature ({str(sig_id)[:8]})",
                        "FAIL",
                        " | ".join(sig_res["errors"]),
                    )
                elif sig_res["trusted_key_match"] is None:
                    add_check(
                        f"Digital signature ({str(sig_id)[:8]})",
                        "WARN",
                        f"Ed25519 signature valid for embedded key {sig_res['computed_key_fingerprint'][:16]}...{head_note} "
                        "Supply a trusted public key PEM to confirm signer identity.",
                    )
                else:
                    add_check(
                        f"Digital signature ({str(sig_id)[:8]})",
                        "PASS",
                        f"Ed25519 signature valid and matches trusted key {sig_res['computed_key_fingerprint'][:16]}...{head_note}",
                    )

    return finalize()


def _hash_file_local(path: Path) -> tuple[str, int]:
    from .hashing import sha256_file

    return sha256_file(path)
