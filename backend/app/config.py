from __future__ import annotations

import os
from pathlib import Path

try:
    from dotenv import load_dotenv

    load_dotenv(Path(__file__).resolve().parent.parent / ".env")
except ImportError:
    pass


BACKEND_ROOT = Path(__file__).resolve().parent.parent
PROJECT_ROOT = BACKEND_ROOT.parent

TOOLKIT_VERSION = "1.0.0"
BUNDLE_SCHEMA_VERSION = "1.0"


class Config:
    DATA_DIR = Path(
        os.environ.get("EVIDENCE_CHAIN_DATA_DIR") or (BACKEND_ROOT / "data")
    ).resolve()
    UPLOADS_DIR = DATA_DIR / "uploads"
    TIMESTAMPS_DIR = DATA_DIR / "timestamps"
    KEYS_DIR = DATA_DIR / "keys"
    DB_PATH = DATA_DIR / "evidence_chain.db"

    MAX_CONTENT_LENGTH = int(os.environ.get("MAX_CONTENT_LENGTH", str(100 * 1024 * 1024)))
    MAX_BUNDLE_UPLOAD_BYTES = int(
        os.environ.get("MAX_BUNDLE_UPLOAD_BYTES", str(200 * 1024 * 1024))
    )

    CORS_ORIGINS = [
        origin.strip()
        for origin in os.environ.get(
            "CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173"
        ).split(",")
        if origin.strip()
    ]

    TSA_URL = os.environ.get("EVIDENCE_CHAIN_TSA_URL", "http://timestamp.digicert.com").strip()
    TSA_TIMEOUT = int(os.environ.get("EVIDENCE_CHAIN_TSA_TIMEOUT", "20"))
    TSA_CA_FILE = os.environ.get("EVIDENCE_CHAIN_TSA_CA_FILE", "").strip() or None

    KEY_PASSPHRASE = os.environ.get("EVIDENCE_CHAIN_KEY_PASSPHRASE", "") or None

    @classmethod
    def ensure_dirs(cls, data_dir: Path | None = None) -> dict[str, Path]:
        base = Path(data_dir).resolve() if data_dir else cls.DATA_DIR
        paths = {
            "data": base,
            "uploads": base / "uploads",
            "timestamps": base / "timestamps",
            "keys": base / "keys",
            "db": base / "evidence_chain.db",
        }
        for key in ("data", "uploads", "timestamps", "keys"):
            paths[key].mkdir(parents=True, exist_ok=True)
        return paths
