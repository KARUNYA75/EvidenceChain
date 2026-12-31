#!/usr/bin/env python3
"""Standalone offline CLI verifier for Evidence Chain ZIP bundles.

Verifies an exported evidence bundle completely independently without running
the Flask server or touching SQLite.

Usage:
    python verify_bundle.py <bundle.zip> [--trusted-pubkey key.pem] [--tsa-ca ca.pem] [--json]
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

# Reuse the pure cryptographic verifier module directly (no Flask / SQLite imported).
BACKEND_DIR = Path(__file__).resolve().parent / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.services.verifier import verify_bundle_zip  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Independently verify an Evidence Chain ZIP bundle offline."
    )
    parser.add_argument("bundle", type=Path, help="Path to evidence-bundle-*.zip")
    parser.add_argument(
        "--trusted-pubkey",
        type=Path,
        default=None,
        help="Optional path to a trusted Ed25519 public key PEM file.",
    )
    parser.add_argument(
        "--tsa-ca",
        type=Path,
        default=None,
        help="Optional path to a trusted TSA root/intermediate CA certificate PEM file.",
    )
    parser.add_argument(
        "--no-default-ca",
        action="store_true",
        help="Do not fall back to the certifi Mozilla root bundle for TSA chain validation.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="output_json",
        help="Print the full verification result as JSON.",
    )
    args = parser.parse_args()

    trusted_pubkey_pem = (
        args.trusted_pubkey.read_text(encoding="utf-8") if args.trusted_pubkey else None
    )
    tsa_ca_pem_bytes = args.tsa_ca.read_bytes() if args.tsa_ca else None

    result = verify_bundle_zip(
        args.bundle,
        trusted_public_key_pem=trusted_pubkey_pem,
        tsa_ca_pem_bytes=tsa_ca_pem_bytes,
        use_default_tsa_trust=not args.no_default_ca,
    )

    if args.output_json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print("=" * 68)
        print(f"Evidence Chain Independent Verifier — Verdict: {result['verdict']}")
        print("=" * 68)
        ev = result.get("evidence")
        if ev:
            print(f"Evidence ID : {ev.get('id')}")
            print(f"Filename    : {ev.get('original_filename')}")
            print(f"SHA-256     : {ev.get('sha256')}")
            print(f"File Size   : {ev.get('file_size')} bytes")
        print("-" * 68)
        for check in result["checks"]:
            print(f"[{check['status']:4s}] {check['name']}: {check['detail']}")
        print("-" * 68)
        s = result["summary"]
        print(f"Summary: {s['passed']} passed, {s['warnings']} warnings, {s['failed']} failed")

    return 0 if result["verdict"] != "FAILED" else 1


if __name__ == "__main__":
    raise SystemExit(main())
