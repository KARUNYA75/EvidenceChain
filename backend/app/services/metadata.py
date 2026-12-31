from __future__ import annotations

import io
import json
import mimetypes
import os
import wave
import zipfile
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from PIL import ExifTags, Image

from .hashing import human_file_size, sanitize_filename

try:
    from pypdf import PdfReader
except ImportError:
    PdfReader = None

MAX_TEXT_INSPECT_BYTES = 5 * 1024 * 1024
MAX_XML_PROP_BYTES = 512 * 1024


def _sniff_mime_type(path: Path, safe_name: str) -> str:
    try:
        with open(path, "rb") as fh:
            head = fh.read(64)
    except OSError:
        head = b""

    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if head.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if head.startswith((b"GIF87a", b"GIF89a")):
        return "image/gif"
    if len(head) >= 12 and head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "image/webp"
    if len(head) >= 12 and head[:4] == b"RIFF" and head[8:12] == b"WAVE":
        return "audio/wav"
    if len(head) >= 12 and head[:4] == b"RIFF" and head[8:12] == b"AVI ":
        return "video/x-msvideo"
    if head.startswith((b"II*\x00", b"MM\x00*")):
        return "image/tiff"
    if head.startswith(b"BM"):
        return "image/bmp"
    if head.startswith(b"%PDF-"):
        return "application/pdf"
    if head.startswith(b"\x1f\x8b"):
        return "application/gzip"
    if head.startswith(b"SQLite format 3\x00"):
        return "application/vnd.sqlite3"
    if head.startswith(b"PK\x03\x04") or head.startswith(b"PK\x05\x06"):
        ext = os.path.splitext(safe_name)[1].lower()
        ooxml_map = {
            ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            ".pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
            ".odt": "application/vnd.oasis.opendocument.text",
            ".ods": "application/vnd.oasis.opendocument.spreadsheet",
        }
        return ooxml_map.get(ext, "application/zip")
    if head.startswith(b"MZ"):
        return "application/x-dosexec"
    if head.startswith(b"\x7fELF"):
        return "application/x-elf"
    if len(head) >= 12 and head[4:8] == b"ftyp":
        return "video/mp4"
    if head.startswith((b"ID3", b"\xff\xfb", b"\xff\xf3", b"\xff\xf2")):
        return "audio/mpeg"
    if head.startswith(b"OggS"):
        return "application/ogg"
    if head.startswith(b"fLaC"):
        return "audio/flac"

    guessed, _ = mimetypes.guess_type(safe_name)
    if guessed:
        return guessed

    # Heuristic check for UTF-8 plain text when no magic bytes matched.
    if head:
        try:
            head.decode("utf-8")
            if b"\x00" not in head:
                return "text/plain"
        except UnicodeDecodeError:
            pass

    return "application/octet-stream"


def _json_safe(value: Any) -> Any:
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    if isinstance(value, bytes):
        if len(value) <= 64:
            return f"0x{value.hex()}"
        return f"0x{value[:64].hex()}... ({len(value)} bytes)"
    if isinstance(value, (list, tuple)):
        return [_json_safe(v) for v in value[:50]]
    if isinstance(value, dict):
        return {str(k): _json_safe(v) for k, v in list(value.items())[:100]}
    # Handles PIL IFDRational and similar types.
    try:
        return float(value)
    except (TypeError, ValueError):
        return str(value)


def _gps_to_decimal(coords: Any, ref: str | None) -> float | None:
    try:
        if not coords or len(coords) != 3:
            return None
        deg = float(coords[0])
        minute = float(coords[1])
        sec = float(coords[2])
        decimal = deg + (minute / 60.0) + (sec / 3600.0)
        if ref and ref.upper() in ("S", "W"):
            decimal = -decimal
        return round(decimal, 7)
    except (TypeError, ValueError, ZeroDivisionError):
        return None


def _extract_image_metadata(path: Path) -> dict[str, Any]:
    info: dict[str, Any] = {}
    with Image.open(path) as img:
        info["format"] = img.format
        info["mode"] = img.mode
        info["width_px"] = img.width
        info["height_px"] = img.height
        info["frames"] = getattr(img, "n_frames", 1)
        if "dpi" in img.info:
            info["dpi"] = _json_safe(img.info["dpi"])

        exif_data: dict[str, Any] = {}
        raw_exif = img.getexif()
        if raw_exif:
            for tag_id, val in raw_exif.items():
                tag_name = ExifTags.TAGS.get(tag_id, f"Tag_{tag_id}")
                if tag_name == "GPSInfo":
                    continue
                exif_data[str(tag_name)] = _json_safe(val)

            # Extract GPS sub-IFD safely if present.
            try:
                gps_ifd = raw_exif.get_ifd(ExifTags.IFD.GPSInfo)
                if gps_ifd:
                    gps_decoded: dict[str, Any] = {}
                    for gps_id, gps_val in gps_ifd.items():
                        gps_name = ExifTags.GPSTAGS.get(gps_id, f"GPS_{gps_id}")
                        gps_decoded[str(gps_name)] = _json_safe(gps_val)
                    lat = _gps_to_decimal(gps_ifd.get(2), gps_ifd.get(1))
                    lon = _gps_to_decimal(gps_ifd.get(4), gps_ifd.get(3))
                    if lat is not None and lon is not None:
                        gps_decoded["decimal_latitude"] = lat
                        gps_decoded["decimal_longitude"] = lon
                    exif_data["GPSInfo"] = gps_decoded
            except Exception:
                pass

            # Extract Exif sub-IFD (DateTimeOriginal, Camera settings, etc.).
            try:
                exif_ifd = raw_exif.get_ifd(ExifTags.IFD.Exif)
                if exif_ifd:
                    for tag_id, val in exif_ifd.items():
                        tag_name = ExifTags.TAGS.get(tag_id, f"ExifTag_{tag_id}")
                        if tag_name not in exif_data:
                            exif_data[str(tag_name)] = _json_safe(val)
            except Exception:
                pass

        if exif_data:
            info["exif"] = exif_data
    return info


def _extract_pdf_metadata(path: Path) -> dict[str, Any]:
    if PdfReader is None:
        return {"note": "pypdf is not installed; PDF metadata extraction skipped."}
    reader = PdfReader(str(path))
    info: dict[str, Any] = {
        "page_count": len(reader.pages),
        "is_encrypted": bool(reader.is_encrypted),
        "pdf_header": getattr(reader, "pdf_header", None),
    }
    if not reader.is_encrypted and reader.metadata:
        doc_info: dict[str, str] = {}
        for key, value in reader.metadata.items():
            clean_key = str(key).lstrip("/")
            if value is not None:
                doc_info[clean_key] = str(value)
        if doc_info:
            info["document_info"] = doc_info
    return info


def _extract_zip_metadata(path: Path) -> dict[str, Any]:
    info: dict[str, Any] = {}
    with zipfile.ZipFile(path, "r") as zf:
        entries = zf.infolist()
        total_uncompressed = sum(e.file_size for e in entries)
        total_compressed = sum(e.compress_size for e in entries)
        info["entry_count"] = len(entries)
        info["total_uncompressed_bytes"] = total_uncompressed
        info["total_compressed_bytes"] = total_compressed
        info["sample_entries"] = [e.filename for e in entries[:25]]
        if len(entries) > 25:
            info["truncated_entries_remaining"] = len(entries) - 25

        # Safely extract Office OOXML core properties if present.
        if "docProps/core.xml" in zf.namelist():
            core_entry = zf.getinfo("docProps/core.xml")
            if core_entry.file_size <= MAX_XML_PROP_BYTES:
                raw_xml = zf.read(core_entry)
                # Reject DTD/entity declarations to mitigate XXE/billion-laughs.
                lower_xml = raw_xml.lower()
                if b"<!doctype" not in lower_xml and b"<!entity" not in lower_xml:
                    root = ET.fromstring(raw_xml)
                    props: dict[str, str] = {}
                    for child in root:
                        tag = child.tag.split("}")[-1]
                        if child.text and child.text.strip():
                            props[tag] = child.text.strip()
                    if props:
                        info["ooxml_core_properties"] = props
    return info


def _extract_wav_metadata(path: Path) -> dict[str, Any]:
    with wave.open(str(path), "rb") as wf:
        frames = wf.getnframes()
        rate = wf.getframerate()
        duration = round(frames / rate, 3) if rate else None
        return {
            "channels": wf.getnchannels(),
            "sample_width_bytes": wf.getsampwidth(),
            "sample_rate_hz": rate,
            "frame_count": frames,
            "duration_seconds": duration,
        }


def _extract_text_metadata(path: Path, file_size: int, ext: str) -> dict[str, Any]:
    if file_size > MAX_TEXT_INSPECT_BYTES:
        return {
            "note": f"File exceeds {human_file_size(MAX_TEXT_INSPECT_BYTES)} text inspection cap."
        }
    raw = path.read_bytes()
    if b"\x00" in raw:
        return {}
    try:
        text = raw.decode("utf-8")
        encoding = "utf-8"
    except UnicodeDecodeError:
        try:
            text = raw.decode("utf-8-sig")
            encoding = "utf-8-sig"
        except UnicodeDecodeError:
            text = raw.decode("latin-1")
            encoding = "latin-1"

    newline_style = "none"
    if "\r\n" in text:
        newline_style = "CRLF"
    elif "\n" in text:
        newline_style = "LF"
    elif "\r" in text:
        newline_style = "CR"

    lines = text.splitlines()
    info: dict[str, Any] = {
        "encoding_detected": encoding,
        "line_count": len(lines),
        "word_count": len(text.split()),
        "char_count": len(text),
        "newline_style": newline_style,
    }
    if ext == ".json":
        try:
            parsed = json.loads(text)
            info["json_valid"] = True
            info["json_root_type"] = type(parsed).__name__
            if isinstance(parsed, dict):
                info["json_top_level_keys"] = len(parsed)
            elif isinstance(parsed, list):
                info["json_top_level_items"] = len(parsed)
        except ValueError:
            info["json_valid"] = False
    return info


def extract_metadata(
    path: Path,
    *,
    original_filename: str,
    file_size: int,
    uploaded_at: str,
    client_last_modified: str | None = None,
) -> tuple[str, dict[str, Any]]:
    """Extract genuine file metadata from an uploaded evidence file."""
    safe_name = sanitize_filename(original_filename)
    ext = os.path.splitext(safe_name)[1].lower()
    mime_detected = _sniff_mime_type(path, safe_name)
    mime_ext, _ = mimetypes.guess_type(safe_name)

    metadata: dict[str, Any] = {
        "file": {
            "original_filename": original_filename,
            "safe_filename": safe_name,
            "extension": ext or "(none)",
            "file_size_bytes": file_size,
            "file_size_human": human_file_size(file_size),
            "mime_type_detected": mime_detected,
            "mime_type_by_extension": mime_ext or "unknown",
            "uploaded_at_utc": uploaded_at,
        },
        "client_reported": {
            "last_modified": client_last_modified or None,
            "source_note": "Client-reported browser metadata; not independently verified.",
        },
        "format_specific": {},
        "extraction_warnings": [],
    }

    try:
        if mime_detected.startswith("image/") or ext in {
            ".png", ".jpg", ".jpeg", ".gif", ".webp", ".tif", ".tiff", ".bmp"
        }:
            metadata["format_specific"]["image"] = _extract_image_metadata(path)
        elif mime_detected == "application/pdf" or ext == ".pdf":
            metadata["format_specific"]["pdf"] = _extract_pdf_metadata(path)
        elif mime_detected in {
            "application/zip",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            "application/vnd.openxmlformats-officedocument.presentationml.presentation",
            "application/vnd.oasis.opendocument.text",
            "application/vnd.oasis.opendocument.spreadsheet",
        } or ext in {".zip", ".docx", ".xlsx", ".pptx", ".odt", ".ods"}:
            metadata["format_specific"]["archive"] = _extract_zip_metadata(path)
        elif mime_detected == "audio/wav" or ext == ".wav":
            metadata["format_specific"]["audio"] = _extract_wav_metadata(path)
        elif mime_detected.startswith("text/") or ext in {
            ".txt", ".log", ".csv", ".json", ".xml", ".md", ".yaml", ".yml", ".ini", ".cfg"
        }:
            text_info = _extract_text_metadata(path, file_size, ext)
            if text_info:
                metadata["format_specific"]["text"] = text_info
    except Exception as exc:
        metadata["extraction_warnings"].append(
            f"Format-specific metadata extraction failed ({type(exc).__name__}): {exc}"
        )

    return mime_detected, metadata
