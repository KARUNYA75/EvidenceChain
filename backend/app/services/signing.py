from __future__ import annotations

import base64
import os
import sqlite3
import stat
import uuid
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .hashing import canonical_json, compare_hashes, sha256_bytes, utc_now_iso

SIGNATURE_ALGORITHM = "Ed25519"
SIGNED_PAYLOAD_VERSION = "1.0"


def public_key_fingerprint(public_key: Ed25519PublicKey) -> str:
    spki_der = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return sha256_bytes(spki_der)


def public_key_to_pem(public_key: Ed25519PublicKey) -> str:
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")


def load_public_key_pem(pem_bytes: bytes | str) -> tuple[Any, str]:
    raw = pem_bytes.encode("utf-8") if isinstance(pem_bytes, str) else pem_bytes
    pub = serialization.load_pem_public_key(raw)
    if not isinstance(pub, Ed25519PublicKey):
        raise ValueError("Unsupported public key type; only Ed25519 keys are supported.")
    spki_der = pub.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return pub, sha256_bytes(spki_der)


def _restrict_file_permissions(path: Path) -> None:
    try:
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass


def generate_signing_key(
    conn: sqlite3.Connection,
    keys_dir: Path,
    *,
    label: str = "Evidence Chain Local Signing Key",
    passphrase: str | None = None,
    set_active: bool = True,
) -> dict[str, Any]:
    """Generate a genuine Ed25519 keypair and persist it cleanly."""
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    fingerprint = public_key_fingerprint(public_key)
    pub_pem = public_key_to_pem(public_key)

    keys_dir.mkdir(parents=True, exist_ok=True)
    private_filename = f"ed25519_{fingerprint[:16]}.pem"
    private_path = keys_dir / private_filename

    if passphrase:
        enc = serialization.BestAvailableEncryption(passphrase.encode("utf-8"))
        is_encrypted = 1
    else:
        enc = serialization.NoEncryption()
        is_encrypted = 0

    priv_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=enc,
    )
    private_path.write_bytes(priv_pem)
    _restrict_file_permissions(private_path)

    created_at = utc_now_iso()
    clean_label = (label or "Evidence Chain Local Signing Key").strip()

    if set_active:
        conn.execute("UPDATE signing_keys SET is_active = 0 WHERE is_active = 1")
    conn.execute(
        """
        INSERT INTO signing_keys (
            fingerprint, label, algorithm, public_key_pem,
            private_key_filename, is_encrypted, is_active, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            fingerprint,
            clean_label,
            SIGNATURE_ALGORITHM,
            pub_pem,
            private_filename,
            is_encrypted,
            1 if set_active else 0,
            created_at,
        ),
    )

    return {
        "fingerprint": fingerprint,
        "label": clean_label,
        "algorithm": SIGNATURE_ALGORITHM,
        "public_key_pem": pub_pem,
        "is_encrypted": bool(is_encrypted),
        "is_active": set_active,
        "created_at": created_at,
    }


def get_active_key_row(conn: sqlite3.Connection) -> sqlite3.Row | None:
    return conn.execute(
        "SELECT * FROM signing_keys WHERE is_active = 1 ORDER BY created_at DESC LIMIT 1"
    ).fetchone()


def list_keys(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    rows = conn.execute(
        "SELECT fingerprint, label, algorithm, public_key_pem, is_encrypted, is_active, created_at "
        "FROM signing_keys ORDER BY is_active DESC, created_at DESC"
    ).fetchall()
    return [
        {
            "fingerprint": r["fingerprint"],
            "label": r["label"],
            "algorithm": r["algorithm"],
            "public_key_pem": r["public_key_pem"],
            "is_encrypted": bool(r["is_encrypted"]),
            "is_active": bool(r["is_active"]),
            "created_at": r["created_at"],
        }
        for r in rows
    ]


def ensure_active_key(
    conn: sqlite3.Connection,
    keys_dir: Path,
    *,
    passphrase: str | None = None,
) -> sqlite3.Row:
    row = get_active_key_row(conn)
    if row is not None:
        return row
    generate_signing_key(conn, keys_dir, passphrase=passphrase, set_active=True)
    row = get_active_key_row(conn)
    assert row is not None
    return row


def _load_private_key(
    key_row: sqlite3.Row,
    keys_dir: Path,
    passphrase: str | None = None,
) -> Ed25519PrivateKey:
    priv_name = key_row["private_key_filename"]
    if not priv_name:
        raise ValueError("Selected signing key has no local private key stored.")
    priv_path = (keys_dir / priv_name).resolve()
    if keys_dir.resolve() not in priv_path.parents:
        raise ValueError("Invalid private key path.")
    if not priv_path.exists():
        raise FileNotFoundError(
            f"Signing private key file '{priv_name}' is missing from {keys_dir}."
        )
    pwd_bytes = passphrase.encode("utf-8") if passphrase else None
    priv_key = serialization.load_pem_private_key(priv_path.read_bytes(), password=pwd_bytes)
    if not isinstance(priv_key, Ed25519PrivateKey):
        raise ValueError("Stored private key is not an Ed25519 key.")
    return priv_key


def build_signed_payload(
    *,
    evidence_id: str,
    original_filename: str,
    sha256_hash: str,
    file_size: int,
    signer_label: str,
    public_key_fp: str,
    custody_head_hash: str | None,
    signed_at: str,
) -> str:
    payload = {
        "schema_version": SIGNED_PAYLOAD_VERSION,
        "algorithm": SIGNATURE_ALGORITHM,
        "evidence_id": evidence_id,
        "original_filename": original_filename,
        "sha256": sha256_hash.lower(),
        "file_size": file_size,
        "signer_label": signer_label,
        "public_key_fingerprint": public_key_fp.lower(),
        "custody_head_hash": custody_head_hash.lower() if custody_head_hash else None,
        "signed_at": signed_at,
    }
    return canonical_json(payload)


def sign_evidence(
    conn: sqlite3.Connection,
    keys_dir: Path,
    *,
    evidence_row: sqlite3.Row,
    custody_head_hash: str | None,
    signer_label: str | None = None,
    passphrase: str | None = None,
    auto_create_key: bool = False,
) -> dict[str, Any]:
    """Sign an evidence item's canonical integrity payload using Ed25519."""
    key_row = get_active_key_row(conn)
    if key_row is None:
        if not auto_create_key:
            raise ValueError(
                "No active Ed25519 signing key is configured. Generate a signing key first."
            )
        key_row = ensure_active_key(conn, keys_dir, passphrase=passphrase)

    if key_row["is_encrypted"] and not passphrase:
        raise ValueError(
            "The active signing key is encrypted. Provide EVIDENCE_CHAIN_KEY_PASSPHRASE."
        )

    private_key = _load_private_key(key_row, keys_dir, passphrase=passphrase)
    pub_fp = public_key_fingerprint(private_key.public_key())
    if not compare_hashes(pub_fp, key_row["fingerprint"]):
        raise ValueError("Loaded private key does not match the recorded public key fingerprint.")

    signed_at = utc_now_iso()
    effective_label = (signer_label or key_row["label"]).strip() or key_row["label"]
    payload_json = build_signed_payload(
        evidence_id=evidence_row["id"],
        original_filename=evidence_row["original_filename"],
        sha256_hash=evidence_row["sha256_hash"],
        file_size=int(evidence_row["file_size"]),
        signer_label=effective_label,
        public_key_fp=pub_fp,
        custody_head_hash=custody_head_hash,
        signed_at=signed_at,
    )
    signature_bytes = private_key.sign(payload_json.encode("utf-8"))
    signature_b64 = base64.b64encode(signature_bytes).decode("ascii")
    sig_id = str(uuid.uuid4())

    conn.execute(
        """
        INSERT INTO signatures (
            id, evidence_id, key_fingerprint, algorithm, signer_label,
            signed_payload_json, signature_b64, public_key_pem,
            custody_head_hash, signed_at, last_verified_at, last_verified_valid
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            sig_id,
            evidence_row["id"],
            pub_fp,
            SIGNATURE_ALGORITHM,
            effective_label,
            payload_json,
            signature_b64,
            key_row["public_key_pem"],
            custody_head_hash,
            signed_at,
            signed_at,
            1,
        ),
    )

    return {
        "id": sig_id,
        "evidence_id": evidence_row["id"],
        "key_fingerprint": pub_fp,
        "algorithm": SIGNATURE_ALGORITHM,
        "signer_label": effective_label,
        "signed_payload_json": payload_json,
        "signature_b64": signature_b64,
        "public_key_pem": key_row["public_key_pem"],
        "custody_head_hash": custody_head_hash,
        "signed_at": signed_at,
        "last_verified_at": signed_at,
        "last_verified_valid": True,
    }


def verify_signature_record(
    *,
    signed_payload_json: str,
    signature_b64: str,
    public_key_pem: str,
    expected_sha256: str,
    expected_key_fingerprint: str | None = None,
    trusted_public_key_pem: str | None = None,
) -> dict[str, Any]:
    """Pure cryptographic Ed25519 signature verifier (used by API and offline CLI)."""
    import json

    errors: list[str] = []
    warnings: list[str] = []
    signature_valid = False
    payload_hash_matches = False
    fingerprint_matches = False
    trusted_key_match: bool | None = None
    computed_fp = None
    payload_obj = None

    try:
        pub_key, computed_fp = load_public_key_pem(public_key_pem)
    except Exception as exc:
        errors.append(f"Invalid embedded public key PEM: {exc}")
        return {
            "valid": False,
            "signature_valid": False,
            "payload_hash_matches": False,
            "fingerprint_matches": False,
            "trusted_key_match": False if trusted_public_key_pem else None,
            "computed_key_fingerprint": None,
            "payload": None,
            "errors": errors,
            "warnings": warnings,
        }

    try:
        payload_obj = json.loads(signed_payload_json)
    except ValueError as exc:
        errors.append(f"Signed payload is not valid JSON: {exc}")

    if isinstance(payload_obj, dict):
        payload_sha = str(payload_obj.get("sha256", ""))
        if compare_hashes(expected_sha256, payload_sha):
            payload_hash_matches = True
        else:
            errors.append(
                f"Signed payload SHA-256 ({payload_sha}) does not match evidence SHA-256 ({expected_sha256})."
            )

        payload_fp = str(payload_obj.get("public_key_fingerprint", ""))
        check_fp = expected_key_fingerprint or payload_fp
        if check_fp and compare_hashes(check_fp, computed_fp):
            fingerprint_matches = True
        elif check_fp:
            errors.append(
                f"Embedded public key fingerprint ({computed_fp}) does not match recorded fingerprint ({check_fp})."
            )
        else:
            fingerprint_matches = True

    try:
        sig_bytes = base64.b64decode(signature_b64, validate=True)
        pub_key.verify(sig_bytes, signed_payload_json.encode("utf-8"))
        signature_valid = True
    except InvalidSignature:
        errors.append("Cryptographic Ed25519 signature verification failed.")
    except Exception as exc:
        errors.append(f"Signature decoding/verification error: {exc}")

    if trusted_public_key_pem:
        try:
            _trusted_pub, trusted_fp = load_public_key_pem(trusted_public_key_pem)
            trusted_key_match = compare_hashes(trusted_fp, computed_fp)
            if not trusted_key_match:
                errors.append(
                    f"Embedded signing key fingerprint ({computed_fp}) does NOT match "
                    f"the supplied trusted public key ({trusted_fp})."
                )
        except Exception as exc:
            trusted_key_match = False
            errors.append(f"Supplied trusted public key PEM is invalid: {exc}")
    else:
        warnings.append(
            "Verified against the embedded public key only. Supply an independently trusted "
            "public key PEM to guard against key substitution."
        )

    valid = (
        signature_valid
        and payload_hash_matches
        and fingerprint_matches
        and (trusted_key_match is not False)
        and len(errors) == 0
    )
    return {
        "valid": valid,
        "signature_valid": signature_valid,
        "payload_hash_matches": payload_hash_matches,
        "fingerprint_matches": fingerprint_matches,
        "trusted_key_match": trusted_key_match,
        "computed_key_fingerprint": computed_fp,
        "payload": payload_obj,
        "errors": errors,
        "warnings": warnings,
    }


def serialize_signature_row(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "evidence_id": row["evidence_id"],
        "key_fingerprint": row["key_fingerprint"],
        "algorithm": row["algorithm"],
        "signer_label": row["signer_label"],
        "signed_payload_json": row["signed_payload_json"],
        "signature_b64": row["signature_b64"],
        "public_key_pem": row["public_key_pem"],
        "custody_head_hash": row["custody_head_hash"],
        "signed_at": row["signed_at"],
        "last_verified_at": row["last_verified_at"],
        "last_verified_valid": (
            bool(row["last_verified_valid"])
            if row["last_verified_valid"] is not None
            else None
        ),
    }
