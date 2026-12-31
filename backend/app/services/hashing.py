from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, BinaryIO

CHUNK_SIZE = 65536


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def canonical_json(data: Any) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_stream(stream: BinaryIO) -> tuple[str, int]:
    digest = hashlib.sha256()
    total = 0
    while True:
        chunk = stream.read(CHUNK_SIZE)
        if not chunk:
            break
        digest.update(chunk)
        total += len(chunk)
    return digest.hexdigest(), total


def sha256_file(path: Path | str) -> tuple[str, int]:
    with open(path, "rb") as fh:
        return sha256_stream(fh)


def compare_hashes(expected: str, actual: str) -> bool:
    if not expected or not actual:
        return False
    return hmac.compare_digest(expected.strip().lower(), actual.strip().lower())


def is_valid_sha256_hex(value: str) -> bool:
    return bool(re.fullmatch(r"[0-9a-fA-F]{64}", (value or "").strip()))


def human_file_size(num_bytes: int) -> str:
    value = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(value) < 1024.0 or unit == "TB":
            if unit == "B":
                return f"{int(value)} B"
            return f"{value:.2f} {unit}"
        value /= 1024.0
    return f"{num_bytes} B"


def sanitize_filename(filename: str) -> str:
    # Strip any directory segments (POSIX and Windows separators).
    raw = (filename or "evidence.bin").replace("\\", "/").split("/")[-1]
    # Remove control characters and characters invalid on Windows/POSIX filesystems.
    cleaned = re.sub(r'[\x00-\x1f\x7f<>:"/\\|?*]+', "_", raw).strip(" .")
    if not cleaned:
        cleaned = "evidence.bin"
    # Avoid Windows reserved device names.
    stem, ext = os.path.splitext(cleaned)
    reserved = {
        "CON", "PRN", "AUX", "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
    if stem.upper() in reserved:
        stem = f"file_{stem}"
    # Cap length while preserving extension.
    max_len = 180
    if len(stem) + len(ext) > max_len:
        ext = ext[:20]
        stem = stem[: max_len - len(ext)]
    return f"{stem}{ext}"
